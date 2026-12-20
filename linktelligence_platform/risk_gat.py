"""Topology risk v2. One shared encoder for synthetic training and inference."""
import networkx as nx
import torch
from torch import nn
from torch_geometric.data import Data
from torch_geometric.nn import GATConv, global_max_pool, global_mean_pool

BACKBONE = {"router", "switch", "l3_switch", "firewall"}
SIGNALS = ("spof", "redundancy", "load")
CONTROLS = ("protection", "segmentation")
VERSION = "risk-v2.0"


def policy(spof, redundancy, load, protection, segmentation):
    # Correlated failures of equipment and links count as one availability domain.
    points = 2 * spof + (redundancy and not spof) + 2 * load + 2 * protection + segmentation
    return 0 if not points else 1 if points == 1 else 2 if points <= 3 else 3


def encode(nodes, edges, controls):
    """Model the transport graph. Access links contribute to capacity only."""
    core = [n["id"] for n in nodes if n["type"] in BACKBONE]
    graph = nx.Graph()
    graph.add_nodes_from(core)
    peak = 0.
    for e in edges:
        u, v = e["source"], e["target"]
        utilization = min(1., e["throughput"] / e["bandwidth"])
        peak = max(peak, utilization)
        if u in graph and v in graph:
            graph.add_edge(u, v)
    if len(core) < 3 or not nx.is_connected(graph):
        return None
    # Structural features are computed once. Only aggregate outputs leave this module.
    cuts = set(nx.articulation_points(graph))
    bridges = {frozenset(pair) for pair in nx.bridges(graph)}
    idx = {node: i for i, node in enumerate(core)}
    features, arcs, attrs = [], [], []
    for u in core:
        features.append([graph.degree(u) / (len(core)-1), float(u in cuts),
                         sum(frozenset((u, v)) in bridges for v in graph[u]) / graph.degree(u)])
        for v in graph[u]:
            arcs.append([idx[u], idx[v]])
            attrs.append([graph.degree(v) / (len(core)-1), float(frozenset((u, v)) in bridges)])
    flags = [bool(cuts), bool(bridges), peak >= 0.9]
    return Data(x=torch.tensor(features, dtype=torch.float32),
                edge_index=torch.tensor(arcs).t().contiguous(),
                edge_attr=torch.tensor(attrs, dtype=torch.float32),
                context=torch.tensor([[peak, *controls]], dtype=torch.float32),
                flags=torch.tensor([flags], dtype=torch.float32),
                level=torch.tensor([policy(*flags, *controls)]))


class RiskGAT(nn.Module):
    def __init__(self):
        super().__init__()
        self.first = GATConv(3, 8, heads=2, edge_dim=2)
        self.second = GATConv(16, 8, heads=2, edge_dim=2, concat=False)
        self.structure = nn.Sequential(nn.Linear(16, 12), nn.ReLU(), nn.Linear(12, 2))
        self.traffic = nn.Linear(1, 1)
        self.level = nn.Sequential(nn.Linear(5, 16), nn.ReLU(), nn.Linear(16, 4))

    def forward(self, data):
        x = self.first(data.x, data.edge_index, data.edge_attr).relu()
        x = self.second(x, data.edge_index, data.edge_attr).relu()
        pooling = torch.cat([global_mean_pool(x, data.batch), global_max_pool(x, data.batch)], 1)
        load = self.traffic((data.context[:, :1] - 0.9) * 50)
        signals = torch.cat([self.structure(pooling), load], 1)
        return signals, self.level(torch.cat([signals.sigmoid(), data.context[:, 1:]], 1))
