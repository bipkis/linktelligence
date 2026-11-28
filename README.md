# Linktelligence

GNN-based LAN topology analysis with local topology discovery and vulnerability assessment.

## Platform deployment

See [README_PLATFORM.md](README_PLATFORM.md) for the unified architecture, Dockerfiles, Docker Compose deployment, dashboard, collector and host-agent setup.

## Components

- [GNN prototype](gnn_prototype/README.md) — graph neural network and FastAPI inference.
- [LAN collector](lan_collector/README.md) — topology discovery and graph generation.
- [CVE Researcher](cve_researcher/README.md) — Nmap/Nuclei external assessment and Grype host agent.
- [Unified platform API and storage](linktelligence_platform/) — assets, topology snapshots and vulnerability correlation.

## Quick start

    cp .env.example .env
    # Replace API keys with independent high-entropy secrets.
    docker compose --env-file .env config
    docker compose --env-file .env up --build -d

Open http://127.0.0.1:8080 and enter the admin API key.

The network scanner denies all targets until CVE_ALLOWED_CIDRS is explicitly configured. Only scan infrastructure you own or are authorized to assess.
