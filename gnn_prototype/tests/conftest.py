"""Pytest configuration for the GNN prototype test suite.

The prototype modules (server, dataset, model, etc.) are imported as
top-level modules by the existing tests. Add the prototype directory to
sys.path so collection works when pytest is launched from the repository root.
"""
from pathlib import Path
import sys

GNN_PROJECT_ROOT = Path(__file__).resolve().parents[1]
project_root = str(GNN_PROJECT_ROOT)

if project_root not in sys.path:
    sys.path.insert(0, project_root)
