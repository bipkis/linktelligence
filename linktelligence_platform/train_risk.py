"""Run python -m linktelligence_platform.train_risk to regenerate risk_v2.json."""
import json
import random
from pathlib import Path
import networkx as nx
import torch
from torch.nn import functional as F
from torch_geometric.data import Batch
from .risk_gat import encode, RiskGAT, VERSION


def sample(rng, index):
    count = rng.randint(5, 100)
    size = rng.randint(4, min(count - 1, 24))
    family = index % 6
    if family == 0:
        g = nx.star_graph(size-1)
    elif family == 1:
        g = nx.random_labeled_tree(size, seed=rng)
    elif family == 2:
        g = nx.cycle_graph(size)
    elif family == 3:
        g = nx.wheel_graph(size)
    elif family == 4:
        g = nx.path_graph(size)
        for _ in range(size):
            g.add_edge(*rng.sample(range(size), 2))
    else:
        # Two rings sharing one transit device, with no single cut link.
        size = max(5, size)
        split = (size + 1) // 2
        g = nx.cycle_graph(split)
        nx.add_cycle(g, [0, *range(split, size)])
    nodes = [{"id": i, "type": "switch" if i < size else "host"} for i in range(count)]
    pairs = list(g.edges) + [(rng.randrange(size), i) for i in range(size, count)]
    peak = rng.randint(900, 1000) if rng.random() < .35 else rng.randint(0, 899)
    edges = [dict(source=u, target=v, bandwidth=1000, throughput=rng.randint(0, peak))
             for u, v in pairs]
    rng.choice(edges)["throughput"] = peak
    return encode(nodes, edges, [rng.random() < .3, rng.random() < .3])


def fit():
    torch.set_num_threads(2)
    torch.manual_seed(42)
    rng = random.Random(42)
    data = [sample(rng, i) for i in range(20000)]
    rng.shuffle(data)
    train = [Batch.from_data_list(data[i:i+200]) for i in range(0, 14000, 200)]
    val = Batch.from_data_list(data[14000:17000])
    test = Batch.from_data_list(data[17000:])
    model = RiskGAT()
    opt = torch.optim.Adam(model.parameters(), lr=.008)

    def loss(batch):
        flags, levels = model(batch)
        return F.binary_cross_entropy_with_logits(flags, batch.flags) + F.cross_entropy(levels, batch.level)

    best = float("inf")
    for epoch in range(1, 41):
        model.train()
        rng.shuffle(train)
        for batch in train:
            opt.zero_grad()
            loss(batch).backward()
            opt.step()
        model.eval()
        with torch.no_grad():
            metric = loss(val).item()
        if metric < best:
            best, step = metric, epoch
            weights = {k: v.tolist() for k,v in model.state_dict().items()}
        print(epoch, metric, flush=True)
        if epoch - step >= 6:
            break
    model.load_state_dict({k: torch.tensor(v) for k,v in weights.items()})
    with torch.no_grad():
        signals, levels = model(test)
        pred = levels.argmax(1)
        confusion = torch.bincount(test.level * 4 + pred, minlength=16).view(4,4)
        scores = 2 * confusion.diag() / (confusion.sum(0) + confusion.sum(1))
        metrics = dict(best_epoch=step, test_n=len(pred), confusion=confusion.tolist(),
                       accuracy=(test.level==pred).float().mean().item(),
                       macro_f1=scores.mean().item(),
                       signal_accuracy=((signals>=0)==test.flags.bool()).float().mean(0).tolist())
    print(metrics)
    output = dict(version=VERSION, metrics=metrics, weights=weights)
    Path(__file__).with_name("risk_v2.json").write_text(json.dumps(output, allow_nan=False, indent=1)+"\n")


if __name__ == "__main__":
    fit()
