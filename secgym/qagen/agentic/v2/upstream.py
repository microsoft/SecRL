# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Explicit pinned-checkout reuse. No vendoring, gateway construction or live entry point."""

import importlib
from pathlib import Path
import subprocess
import sys
from types import ModuleType

UPSTREAM_COMMIT = "6321239e94eb23b357eb50890108162bda339b01"


def load_upstream(checkout: Path) -> dict[str, ModuleType]:
    if sys.version_info < (3, 11):
        raise RuntimeError("pinned Excytin declares Python>=3.11; SecRL's Python>=3.10 core remains supported")
    checkout = checkout.resolve()
    root, head = subprocess.run(
        ["git", "--no-pager", "-C", str(checkout), "rev-parse", "--show-toplevel", "HEAD"],
        check=True, text=True, capture_output=True,
    ).stdout.splitlines()
    if Path(root).resolve() != checkout or not (checkout / "src/excytin2/__init__.py").is_file():
        raise ValueError("upstream checkout must be the root of the pinned ExCyTIn source tree")
    if head != UPSTREAM_COMMIT:
        raise ValueError("upstream checkout is not the approved baseline")
    subprocess.run(["git", "--no-pager", "-C", str(checkout), "diff", "--quiet", "--no-ext-diff",
                    "HEAD", "--", "src", "configs"], check=True, capture_output=True)
    if any(module is not None and getattr(module, "__file__", None)
           and not Path(module.__file__).resolve().is_relative_to(checkout / "src")
           for name, module in sys.modules.items() if name == "excytin2" or name.startswith("excytin2.")):
        raise ValueError("a different upstream package is already loaded")
    sys.path.insert(0, str(checkout / "src"))
    try:
        return {key: importlib.import_module("excytin2." + name) for key, name in {
            "questions": "questions.generate", "framing": "explore.framing", "gates": "pipeline.gates",
            "agent": "explore.agent", "refute": "explore.refute", "principles": "explore.principles",
            "builder": "cases.builder", "settings": "settings",
            "identity": "entities.resolve", "seeds": "cases.seeds", "expand": "cases.expand",
            "graph": "graph.build_edges", "tools": "explore.tools", "plan": "explore.plan",
            "brainstorm": "explore.brainstorm", "ground": "explore.ground",
            "pipeline": "pipeline.cli", "context": "pipeline.context",
            "stage_map": "pipeline.stages.map", "stage_scout": "pipeline.stages.scout",
            "stage_leads": "pipeline.stages.leads", "stage_explore": "pipeline.stages.explore",
            "stage_validate": "pipeline.stages.validate", "stage_salvage": "pipeline.stages.salvage",
            "stage_finalize": "pipeline.stages.finalize", "adapters": "pipeline.adapters",
            "lead_coverage": "pipeline.lead_coverage", "graph_extra": "graph.build_extra",
        }.items()}
    finally:
        sys.path.remove(str(checkout / "src"))


def load_dataset_dedup(checkout: Path) -> dict[str, ModuleType]:
    load_upstream(checkout)
    checkout = checkout.resolve()
    subprocess.run(["git", "--no-pager", "-C", str(checkout), "diff", "--quiet", "--no-ext-diff",
                    "HEAD", "--", "dataset_dedup"], check=True, capture_output=True)
    if any(module is not None and getattr(module, "__file__", None)
           and not Path(module.__file__).resolve().is_relative_to(checkout / "dataset_dedup")
           for name, module in sys.modules.items() if name == "dataset_dedup" or name.startswith("dataset_dedup.")):
        raise ValueError("a different independent dataset_dedup component is already loaded")
    sys.path.insert(0, str(checkout))
    try:
        return {name:importlib.import_module("dataset_dedup."+name)
                for name in ("adapters","schemas","review","grouping","storage","config")}
    finally:
        sys.path.remove(str(checkout))
