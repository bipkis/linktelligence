# GNN prototype

This directory contains the graph neural network and backward-compatible FastAPI inference endpoint.

## Model pipeline

- Graph input: nodes with one of seven supported types (router, switch, printer, host, firewall, ids_ips, l3_switch).
- Edges: source, target, bandwidth and throughput.
- Feature generation: shared build_graph_data() transforms topology into PyTorch Geometric tensors used both by training and inference.
- Model: edge-aware GAT with graph-level heads for topology score, bottleneck probability and a three-class topology security label.
- Diagnostics: topology_analysis.py and heuristics.py provide deterministic, human-readable rules and are returned separately from model output.

The classifier's security head reflects the two topology-rule categories represented by the training labels. It is not a general vulnerability detector. CVEs and package findings are handled by the separate CVE Researcher module and unified asset registry.

## Running locally

Install requirements, then:

    cd gnn_prototype
    python server.py

The server expects best_model.pt alongside server.py. Legacy inference remains available at POST /api/analyze and the demo topology at GET /api/sample.

For the integrated deployment, use the root Docker Compose configuration and see README_PLATFORM.md.
