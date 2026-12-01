# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Explicit immutable native DuckDB preparations; no model/cache or implicit rebuild."""

import hashlib
import json
import os
import stat
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated
from uuid import uuid4

import duckdb
from pydantic import Field

from ...snapshot.contracts import Contract, Digest
from ...snapshot.ledger import file_sha256
from ..generation.upstream import UPSTREAM_COMMIT, load_upstream
from ..protocol import json_digest
from ..runtime.artifacts import locked_run
from ..runtime.budget import ResourceExhausted
from ..runtime.io import publish
from .lifecycle import FileOwnership, source_identity

BASE_FILES = ("source.duckdb", "graph.duckdb", "graph_extra.duckdb", "native-graph-capabilities.json")
WINDOW_FILES = ("window.duckdb", "context.json")


class PreparedRef(Contract):
    path: Path
    manifest_sha256: Digest
    manifest_bytes: Annotated[int, Field(gt=0, le=1024*1024)]


class PreparedSourceRef(Contract):
    base: PreparedRef
    window: PreparedRef


def base_binding(source):
    from ...snapshot import contracts, ledger, query, sources
    from ..runtime import io
    from . import bridge, lifecycle, sql

    # These are manifest keys, not paths. Bind each to the actual installed producer.
    producers = {
        "prepared.py": __file__, "source.py": bridge.__file__, "runtime.py": io.__file__,
        "lifecycle.py": lifecycle.__file__, "native_sql.py": sql.__file__, "../ledger.py": ledger.__file__,
        "../query.py": query.__file__, "../sources.py": sources.__file__, "../contracts.py": contracts.__file__,
    }
    modules = source.modules
    public = source.lease.public_catalog.signature[0]
    return {
        "source": source_identity(source.verifier).model_dump(mode="json"),
        "public_database": public,
        "tables": source.verifier.tables, "allowed_literals": sorted(source.verifier.allowed_literals),
        "upstream_commit": UPSTREAM_COMMIT, "duckdb": duckdb.__version__,
        "adapter": {name: file_sha256(Path(path)) for name, path in producers.items()},
        "specs": [item for item in modules["graph"].SPECS
                  if (item["etype"], item["tbl"]) in set(source.spec_keys)],
        "macros": modules["graph"].MACROS, "extra_sources": modules["graph_extra"].SOURCES,
        "account_sources": modules["identity"].ACCOUNT_SOURCES,
        "row_limit": source.row_limit, "edge_limit": source.edge_limit,
        "build": {"threads": 1, "memory_limit": "512MB"},
    }


def window_binding(source, base):
    settings = source.modules["settings"].get_settings()
    return {"base": base.model_dump(mode="json"), "scope": source.scope.model_dump(mode="json"),
            "window": source.window.model_dump(mode="json"), "start": source._prepared_start,
            "map": settings.explore.map.model_dump(mode="json"),
            "slots": settings.explore.slots.model_dump(mode="json"),
            "tools": settings.explore.tools.model_dump(mode="json")}


def _read(ledger, path, size, expected=None, *, collect=False):
    operation = ledger.next_id("prepared-read")
    ledger.reserve(operation, "prepared_data_verification", {"bytes_read": size})
    used, parts, sha = 0, [], hashlib.sha256()
    try:
        if path.stat().st_size != size:
            raise ValueError("prepared artifact differs from its declared size")
        with path.open("rb") as stream:
            while used < size:
                if ledger.remaining_seconds <= 0:
                    raise ResourceExhausted("prepared-data verification reached the run deadline")
                data = stream.read(min(size-used, 1024*1024))
                if not data:
                    raise ValueError("prepared artifact ended before its declared size")
                used += len(data)
                sha.update(data)
                if collect:
                    parts.append(data)
        if expected is not None and sha.hexdigest() != expected:
            raise ValueError("prepared artifact content digest differs")
    except BaseException:
        ledger.settle(operation, {"bytes_read": used}, failed=True)
        raise
    ledger.settle(operation, {"bytes_read": used})
    return sha.hexdigest(), b"".join(parts) if collect else None


def _safe_root(path):
    if path != path.absolute() or path != path.resolve():
        raise ValueError("prepared bundle must use an exact absolute non-symlink path")
    for parent in (path, *path.parents):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise ValueError("prepared bundle parent is not a real directory")


class PreparedSourceLease:
    """Hash once on acquisition; retain file identities, never share mutable connections."""

    def __init__(self, ledger, base: PreparedRef, window: PreparedRef | None = None):
        self.ledger, self.base_ref, self.window_ref = ledger, base, window
        self.stack, self.closed, self._files = ExitStack(), False, []
        self.owner = ledger.next_id("prepared-source-lease")
        ledger.session_opening(self.owner, "prepared-source-lease")
        ledger.session_opened(self.owner)
        try:
            self.base = self._load(base, "base", BASE_FILES)
            self.window = self._load(window, "window", WINDOW_FILES) if window is not None else None
            self._signature = json_digest([self.base, self.window, getattr(self,"context",None), base.model_dump(mode="json"),
                                          window.model_dump(mode="json") if window else None])
        except BaseException:
            self.close()
            raise

    @property
    def reference(self):
        if self.window_ref is None:
            raise ValueError("prepared runtime requires an explicitly bound scope window")
        return PreparedSourceRef(base=self.base_ref, window=self.window_ref)

    def _load(self, ref, kind, names):
        _safe_root(ref.path)
        manifest_path = ref.path / "manifest.json"
        if ref.path.stat().st_mode & 0o222 or manifest_path.stat().st_mode & 0o222:
            raise ValueError("prepared bundle is not sealed read-only")
        initial = FileOwnership((manifest_path,))
        self._files.append(initial)
        self.stack.callback(initial.close)
        _, payload = _read(self.ledger, manifest_path, ref.manifest_bytes, ref.manifest_sha256, collect=True)
        initial.check()
        data = json.loads(payload)
        if set(data) != {"version", "kind", "binding", "inventory", "metadata"} or (
            data["version"] != "secrl-prepared-duckdb-v1" or data["kind"] != kind
            or set(data["inventory"]) != set(names)
            or {p.name for p in ref.path.iterdir()} != {*names, "manifest.json"}
        ):
            raise ValueError("unsealed or foreign prepared bundle inventory")
        ownership = FileOwnership((manifest_path, *(ref.path / name for name in names)))
        self._files.append(ownership)
        self.stack.callback(ownership.close)
        for name, item in data["inventory"].items():
            path = ref.path / name
            if set(item) != {"bytes", "sha256"} or type(item["bytes"]) is not int or item["bytes"] < 0:
                raise ValueError("invalid prepared artifact inventory")
            if path.stat().st_size != item["bytes"] or path.stat().st_mode & 0o222:
                raise ValueError("prepared artifact is not sealed read-only at the declared size")
            _, payload = _read(self.ledger, path, item["bytes"], item["sha256"],
                               collect=kind == "window" and name == "context.json")
            if kind == "window" and name == "context.json":
                self.context = json.loads(payload)
        ownership.check()
        return data

    def check(self):
        if self.closed:
            raise ValueError("prepared source lease is closed")
        if self.ledger._closed or self.ledger.remaining_seconds<=0:
            raise ResourceExhausted("prepared verification owner is no longer within its finite active lifetime")
        for ref in (self.base_ref,self.window_ref):
            if ref is not None:
                _safe_root(ref.path)
                if ref.path.stat().st_mode & 0o222 or (ref.path/"manifest.json").stat().st_mode & 0o222:
                    raise ValueError("active prepared bundle is no longer sealed read-only")
        actual = json_digest([self.base, self.window, getattr(self,"context",None), self.base_ref.model_dump(mode="json"),
                              self.window_ref.model_dump(mode="json") if self.window_ref else None])
        if actual != self._signature:
            raise ValueError("active prepared manifest/reference was substituted")
        for ownership in self._files:
            ownership.check()

    def require(self, source):
        self.check()
        if json_digest(self.base["binding"]) != json_digest(base_binding(source)):
            raise ValueError("prepared base differs from the actual source/builder/spec identity")
        if self.window is not None and json_digest(self.window["binding"]) != json_digest(window_binding(source, self.base_ref)):
            raise ValueError("prepared window differs from its source/scope/time/start/config identity")
        if source.root.is_relative_to(self.base_ref.path) or (
            self.window_ref is not None and source.root.is_relative_to(self.window_ref.path)
        ):
            raise ValueError("per-run mutable output cannot be inside an immutable prepared bundle")

    def close(self):
        if not self.closed:
            self.ledger.start_cleanup(self.owner)
            try:
                self.stack.close()
            except BaseException as error:
                self.ledger.session_closed(self.owner, error=type(error).__name__)
                raise
            self.ledger.session_closed(self.owner)
            self.closed = True


def export_context(source):
    im, native = source.incident_map, source._base_tools
    domains = {key: {name: value for name, value in entry.items() if name != "_nodes"}
               for key, entry in im.domains.items()}
    return {"map": {"number": im.number, "t0": im.t0, "t1": im.t1, "seeds": im.seeds,
                    "domains": domains, "adjacency": [[a, b, count] for (a, b), count in im.adjacency.items()],
                    "text": im.text, "containment": im.containment, "depth": im.depth, "rare_days": im.rare_days},
            "native": {"n": native.n, "seeds": sorted(native.seeds), "map_text": native.map_text, "scope": native.scope},
            "start": {"context": source.start.context, "node": source.start.node, "public_hash": source.start.public_hash,
                      "citations": [citation.model_dump(mode="json") for citation in source.start.citations],
                      **({"kind":source.start.kind} if source.start.kind!="file" else {})}}


def restore_map(modules, context):
    data = deepcopy(context["map"])
    data["t0"], data["t1"] = (datetime.fromisoformat(data[key]) for key in ("t0", "t1"))
    data["adjacency"] = {(a, b): count for a, b, count in data["adjacency"]}
    for domain in data["domains"].values():
        for anchor in domain.get("anchors",[]):
            anchor[2]=datetime.fromisoformat(anchor[2])
    return modules["plan"].IncidentMap(**data)


def _seal(ledger, stage, destination, kind, binding, names, metadata):
    inventory = {name: {"bytes": (stage/name).stat().st_size,
                        "sha256": _read(ledger, stage/name, (stage/name).stat().st_size)[0]} for name in names}
    manifest = {"version": "secrl-prepared-duckdb-v1", "kind": kind, "binding": binding,
                "inventory": inventory, "metadata": metadata}
    publish(ledger, stage/"manifest.json", manifest)
    if {p.name for p in stage.iterdir()} != {*names, "manifest.json"}:
        raise ValueError("prepared publication contains unexpected mutable files")
    for path in stage.iterdir():
        path.chmod(0o400)
    if destination.exists():
        raise ValueError("prepared destination already exists; expected identity is required, not silent adoption")
    operation=ledger.next_id("prepared-publication")
    ledger.reserve(operation,"publication",{"publication_ops":1})
    try:
        os.rename(stage, destination)
        destination.chmod(0o500)
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as error:
        ledger.unknown(operation,{"error":str(error),"destination":str(destination)})
        raise
    ledger.settle(operation,{"publication_ops":1},detail={"path":str(destination),"atomic_directory_publication":True})
    return PreparedRef(path=destination, manifest_sha256=_read(
        ledger, destination/"manifest.json", (destination/"manifest.json").stat().st_size)[0],
        manifest_bytes=(destination/"manifest.json").stat().st_size)


def prepare_source(session, checkout, store, scope, window, *, spec_keys, row_limit, edge_limit,
                   bulk_limits, alert_id=None, supplied_ioc=None, hypothesis=None, base=None):
    """One explicit accounted build, or window-only build over an active verified base."""
    from .bridge import OwnedSourceBridge
    store = store.absolute()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    _safe_root(store)
    ledger = session.ledger
    with locked_run(store):
        (store/"bases").mkdir(mode=0o700, exist_ok=True)
        (store/"windows").mkdir(mode=0o700, exist_ok=True)
        stage = store/(".preparation-"+uuid4().hex)
        candidate=SimpleNamespace(modules=load_upstream(checkout),lease=session.source,verifier=session.verifier,
            spec_keys=spec_keys,row_limit=row_limit,edge_limit=edge_limit,scope=scope,window=window,root=stage,
            _prepared_start={"alert_id":alert_id,"supplied_ioc":supplied_ioc,"hypothesis":hypothesis})
        if base is None:
            if (store/"bases"/json_digest(base_binding(candidate))).exists():
                raise ValueError("existing prepared base requires an explicit expected reference; no rebuild")
        else:
            if base.window_ref is not None:
                raise ValueError("window preparation requires a base-only lease")
            base.require(candidate)
            if (store/"windows"/json_digest(window_binding(candidate,base.base_ref))).exists():
                raise ValueError("existing prepared window requires its explicit expected reference; no rebuild")
        source = OwnedSourceBridge(checkout, session.verifier, stage, scope, window,
            spec_keys=spec_keys, row_limit=row_limit, edge_limit=edge_limit, alert_id=alert_id,
            supplied_ioc=supplied_ioc, hypothesis=hypothesis, native_complete=True,
            resource_ledger=ledger, source_lease=session.source, bulk_limits=bulk_limits, prepared=base)
        try:
            binding = base_binding(source)
            context = json.loads(json.dumps(export_context(source), default=str))
            capability = {"unavailable_display_attributes": source.graph_attribute_unavailability}
            window_stage = store/(".window-"+uuid4().hex)
            window_stage.mkdir(mode=0o700)
            base_ref = base.base_ref if base is not None else None
            source.close()
            os.rename(stage/"window.duckdb", window_stage/"window.duckdb")
            publish(ledger, window_stage/"context.json", context)
            if base is None:
                spill = stage/"spill"
                if spill.exists():
                    spill.rmdir()
                base_ref = _seal(ledger, stage, store/"bases"/json_digest(binding), "base", binding, BASE_FILES, capability)
            else:
                # This staging directory contains only its small run-local capability publication.
                # It is retained as build evidence, never imported as part of the shared bundle.
                base.require(source)
            window_key = window_binding(source, base_ref)
            window_ref = _seal(ledger, window_stage, store/"windows"/json_digest(window_key),
                               "window", window_key, WINDOW_FILES, {})
            return PreparedSourceRef(base=base_ref, window=window_ref)
        finally:
            source.close()
