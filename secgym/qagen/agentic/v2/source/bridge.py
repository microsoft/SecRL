# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Owned public-source mirrors and scope-bound adapters for the pinned upstream graph."""

import inspect
import json
import re
import sqlite3
from collections import Counter
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import RLock
from types import MappingProxyType, SimpleNamespace
from typing import Literal

import duckdb

from ...snapshot.contracts import PublicCitation, PublicScope, TimeWindow
from ...snapshot.ledger import attach_readonly
from ...snapshot.query import QueryFailure, QueryLimits, QueryResult, scalar_value
from ...snapshot.sources import quote_identifier
from ...evidence.verifier import EvidenceVerifier
from ..evaluation.solver import agent_query_failure
from ..generation.upstream import load_upstream
from ..runtime.artifacts import immutable_json
from ..runtime.io import MeteredDuckDB, publish
from .lifecycle import CatalogOwnership, FileOwnership, OwnershipAcquisitionError, VerifiedSourceLease

_SETTINGS_LOCK = RLock()


def _public_ordinal_view(table):
    relation=f"public_source.main.{quote_identifier(table)}"
    # Keep wide values outside the ordinal window, including through native mem views.
    return (f"CREATE VIEW {quote_identifier(table)} AS SELECT ordinal._rid,public_values.* FROM "
            f"(SELECT row_number() OVER (ORDER BY _record_id) AS _rid,_record_id FROM {relation}) AS ordinal "
            f"JOIN {relation} AS public_values ON ordinal._record_id=public_values._record_id")


@contextmanager
def owned_settings(settings, changes):
    """Upstream settings are process-global; lease only synchronous owned-build settings."""
    with _SETTINGS_LOCK:
        original = [(section, name, getattr(section, name)) for section, name, _ in changes]
        try:
            for section, name, value in changes:
                setattr(section, name, value)
            yield
        finally:
            for section, name, value in original:
                setattr(section, name, value)


class _CheckedBuildConnection:
    def __init__(self, connection):
        self.connection, self.errors = connection, []

    def execute(self, query, *args, **kwargs):
        try:
            return self.connection.execute(query, *args, **kwargs)
        except duckdb.Error as error:
            self.errors.append(str(error))
            raise

    def __getattr__(self, name):
        return getattr(self.connection, name)


class _MeteredCursor:
    def __init__(self, connection, counts):
        self.connection, self.counts = connection, counts

    def execute(self, query, *args, **kwargs):
        self.counts["graph_sql"] += 1
        return self.connection.execute(query, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.connection, name)


@dataclass(frozen=True)
class LegitimateStart:
    scope: PublicScope
    window: TimeWindow
    context: str
    node: str
    public_hash: str | None
    citations: tuple[PublicCitation, ...]
    kind: Literal["file","alert"] = "file"

    def __post_init__(self):
        if self.kind=="file":
            if self.public_hash is None or self.node!="file:"+self.public_hash:
                raise ValueError("file start differs from its actual public hash")
        elif self.kind!="alert" or self.public_hash is not None or not self.node.startswith("alert:") or not self.citations:
            raise ValueError("public alert start requires its actual alert identity and citations, not a hash")

    def binding(self) -> dict[str,object]:
        return {"kind":self.kind,"node":self.node,"context":self.context,
                "citations":[citation.model_dump(mode="json") for citation in self.citations]}


class NativeStartCapabilityError(ValueError):
    pass


class _PublicReferences(Mapping):
    """Resolve native numeric references on demand against immutable public views, not a copied ID inventory."""

    def __init__(self,source):
        self.source=source
        self._cache={}

    def __len__(self):
        return sum(info["rows"] for info in self.source.verifier.tables.values())

    def __iter__(self):
        for table in self.source.tables:
            for rid in range(1,self.source.verifier.tables[table]["rows"]+1):
                yield f"{table}#{rid}"

    def __getitem__(self,ref):
        match=re.fullmatch(r"([A-Za-z_][A-Za-z_0-9]*)#([1-9][0-9]*)",ref) if isinstance(ref,str) else None
        if match is None or match[1] not in self.source.verifier.tables:
            raise KeyError(ref)
        if int(match[2])>self.source.verifier.tables[match[1]]["rows"]:
            raise KeyError(ref)
        if ref not in self._cache:
            with self.source._integrity_lock:
                self.source.lease.check()
                row=self.source.con.execute(
                    f"SELECT _record_id FROM t.main.{quote_identifier(match[1])} WHERE _rid=?",[int(match[2])]
                ).fetchone()
                if row is None:
                    raise ValueError("native reference differs from the verified public source inventory")
                self._cache[ref]=PublicCitation(table=match[1],record_id=row[0])
        return self._cache[ref]

    def start_refs(self,citations):
        refs=[]
        for citation in citations:
            row=self.source.con.execute(
                f"SELECT _rid FROM t.main.{quote_identifier(citation.table)} WHERE _record_id=?",
                [citation.record_id]).fetchone()
            if row is None:
                raise ValueError("public start citation is absent from its immutable native view")
            refs.append(f"{citation.table}#{row[0]}")
        return refs


class OwnedSourceBridge:
    graph_attribute_unavailability = ()

    def __init__(self, checkout: Path, verifier: EvidenceVerifier, root: Path, scope: PublicScope,
                 window: TimeWindow, *, spec_keys: tuple[tuple[str, str], ...], row_limit: int, edge_limit: int,
                 alert_id: str | None = None, supplied_ioc: str | None = None, hypothesis: str | None = None,
                 native_complete: bool = False,resource_ledger=None,source_lease=None,bulk_limits:QueryLimits|None=None,
                 prepared=None):
        self.ledger=resource_ledger if resource_ledger is not None else getattr(verifier.engine.connection,"ledger",None)
        if self.ledger is not None and (source_lease is None or source_lease.engine is not verifier.engine):
            raise ValueError("accounted native materialization requires the existing verified source lease")
        if self.ledger is not None and getattr(verifier.engine.connection,"ledger",None) is not self.ledger:
            raise ValueError("native source queries must use the same lifetime ledger as materialization")
        if self.ledger is not None and native_complete and bulk_limits is None:
            raise ValueError("native preparation requires explicit bulk query limits, separate from model display limits")
        self.bulk_engine=verifier.engine.with_limits(bulk_limits) if bulk_limits is not None else verifier.engine
        self._supplied_lease=source_lease
        self.reuse_public_views=self.ledger is not None and native_complete
        self._public_database=None
        if self.reuse_public_views:
            databases=[row for row in source_lease.public_catalog.signature[0] if row[1]]
            if len(databases)!=1 or not databases[0][1] or not databases[0][2]:
                raise ValueError("native public views require the exact verified read-only public database")
            self._public_database=Path(databases[0][1])
        self._owns_lease=source_lease is None
        self._connections,self._handles=[],[]
        self._database_publications=set()
        self._artifact_ownership=self.lease=self.con=None
        self._root_session=None
        self._close_started=False
        self._close_error=None
        self._materialization_operation=None
        self._materialization_settled=False
        self._materialization_usage={"bytes_read":0,"bytes_written":0}
        self.prepared=prepared
        self._prepared_start={"alert_id":alert_id,"supplied_ioc":supplied_ioc,"hypothesis":hypothesis}
        self.materialized_payloads={}
        if self.ledger is not None:
            self._root_session=self.ledger.next_id("native-source-owner")
            self.ledger.session_opening(self._root_session,"native-source-owner")
            self.ledger.session_opened(self._root_session)
        try:
            self._initialize(checkout,verifier,root,scope,window,spec_keys=spec_keys,row_limit=row_limit,
                edge_limit=edge_limit,alert_id=alert_id,supplied_ioc=supplied_ioc,hypothesis=hypothesis,
                native_complete=native_complete)
            if self.ledger is not None:
                def runtime_timeout(connection):
                    connection.timeout_ms=verifier.engine.limits.timeout_ms
                    for child in connection._children:
                        runtime_timeout(child)
                for connection in self._connections:
                    runtime_timeout(connection)
            if self._materialization_operation is not None:
                self._materialization_settled=True
                self.ledger.settle(self._materialization_operation,self._materialization_usage,
                    detail={"scope":"derived native tables, canonical UTF-8 JSON row payload; pager/OS writes excluded"})
        except BaseException as primary:
            accounting_error=None
            if self._materialization_operation is not None and not self._materialization_settled:
                try:
                    self.ledger.unknown(self._materialization_operation,{"error":str(primary),"partial_materialization":True},
                                        partial=self._materialization_usage)
                except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                    accounting_error=error
            try:
                self.close()
            except (OSError,ValueError,RuntimeError,duckdb.Error,sqlite3.Error) as cleanup:
                raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,
                    owned_files_started=True,cleanup_error=cleanup) from primary
            if accounting_error is not None:
                raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,
                    owned_files_started=True,cleanup_error=accounting_error) from primary
            raise

    def _initialize(self,checkout,verifier,root,scope,window,*,spec_keys,row_limit,edge_limit,
                    alert_id,supplied_ioc,hypothesis,native_complete):
        self.modules = load_upstream(checkout)
        self.verifier, self.scope, self.window = verifier, scope, window
        self.row_limit, self.edge_limit = row_limit, edge_limit
        self.native_complete = native_complete
        self.root = root.resolve()
        if row_limit <= 0 or edge_limit <= 0:
            raise ValueError("owned source bounds must be explicit positive limits")
        self.root.mkdir(parents=True,mode=0o700,exist_ok=True)
        if any(self.root.iterdir()):
            raise ValueError("owned bridge output must be a new empty directory")
        self._handles, self._source_rows, self._windows = [], {}, {}
        self.meter = Counter()
        self._catalogs = []
        self._integrity_lock=RLock()
        self.operational_error=None
        self.lease=self._supplied_lease
        self._artifact_ownership = self._catalog_ownership = None
        self.con = None
        self.tables = tuple(sorted(verifier.tables))
        required = set(self.modules["graph"].PROC_TABLES) | {
            "DeviceInfo", "DeviceLogonEvents", "SecurityIncident", "SecurityAlert", "AlertEvidence",
            "SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs",
        }
        if required - set(self.tables):
            raise ValueError(f"owned upstream lookup schema is incomplete: {sorted(required-set(self.tables))}")
        for table, *fields in self.modules["identity"].ACCOUNT_SOURCES:
            if table in verifier.tables and verifier.tables[table]["rows"]:
                columns = {column["name"] for column in verifier.tables[table]["columns"]}
                missing = {field for field in fields if field is not None} - columns
                if missing:
                    raise ValueError(f"populated source lacks upstream identity fields: {table}: {sorted(missing)}")
        self.spec_keys=spec_keys
        if self.prepared is not None:
            self._initialize_prepared()
            return
        source_path, graph_path = self.root / "source.duckdb", self.root / "graph.duckdb"
        references = {}
        with self._connect(str(source_path),config={"threads":1,"memory_limit":"512MB"}) as source:
            for table in self.tables:
                info = verifier.tables[table]
                if native_complete and info["rows"] > row_limit:
                    raise ValueError(f"complete native source exceeds the configured per-table row bound: {table}")
                if self.reuse_public_views:
                    definition=_public_ordinal_view(table)
                    self._payload("source-view-definition",[(definition,)])
                    source.execute(definition)
                    continue
                result = (self._read_complete_table(table,info) if native_complete else
                          verifier.engine.execute(f"SELECT * FROM {quote_identifier(table)} ORDER BY _record_id"))
                if len(result.rows) != info["rows"] or len(result.rows) > row_limit:
                    raise ValueError("owned mirror requires the complete declared table, never a partial frame")
                columns = tuple(column["name"] for column in info["columns"])
                if result.columns != columns:
                    raise ValueError("source columns differ from the serving declaration")
                if not native_complete:
                    self._payload("source-materialization",result.rows)
                types = {column["name"]: str(duckdb.sqltype(column["type"])) for column in info["columns"]}
                definitions = ",".join(f"{quote_identifier(name)} {types[name]}" for name in columns)
                source.execute(f"CREATE TABLE {quote_identifier(table)}(_rid BIGINT,{definitions})")
                rows = []
                for rid, row in enumerate(result.rows, 1):
                    public = dict(zip(columns, row))
                    citation = PublicCitation(table=table, record_id=public["_record_id"])
                    if self.ledger is None or not native_complete:
                        _, verified = verifier.record_values(citation)
                        if public != verified:
                            raise ValueError("source content/provenance changed while creating the owned mirror")
                    for name, value in public.items():
                        if value is not None and "TIMESTAMP" in types[name]:
                            timestamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                            if not window.start <= timestamp <= window.end:
                                raise ValueError("declared full-tenant bounds exclude an available source timestamp")
                    references[f"{table}#{rid}"] = citation
                    rows.append((rid, *row))
                if rows:
                    if native_complete:
                        width=self.bulk_engine.limits.max_rows
                        row_types=("BIGINT",*(types[column] for column in columns))
                        query=f"INSERT INTO {quote_identifier(table)} SELECT "+",".join(
                            f"unnest(CAST(? AS {kind}[]))" for kind in row_types)
                        for offset in range(0,len(rows),width):
                            batch=rows[offset:offset+width]
                            source.execute(query,[[row[index] for row in batch] for index in range(len(row_types))])
                    else:
                        source.executemany(f"INSERT INTO {quote_identifier(table)} VALUES ({','.join('?' for _ in range(len(columns)+1))})", rows)
                self._source_rows[table] = tuple(rows)
        self.references = _PublicReferences(self) if self.reuse_public_views else MappingProxyType(references)
        self._reference_bindings = self.references if self.reuse_public_views else dict(references)
        settings = self.modules["settings"].get_settings()
        selected = [spec for spec in self.modules["graph"].SPECS if (spec["etype"], spec["tbl"]) in set(spec_keys)]
        if {(spec["etype"], spec["tbl"]) for spec in selected} != set(spec_keys):
            raise ValueError("unknown or incomplete upstream edge-spec selection")
        self.spec_keys = spec_keys
        if native_complete:
            required_specs = {(s["etype"],s["tbl"]) for s in self.modules["graph"].SPECS
                              if s["tbl"] in verifier.tables and verifier.tables[s["tbl"]]["rows"]}
            if set(spec_keys) != required_specs:
                raise ValueError("complete native graph requires every applicable spec, not the diagnostic subset")
        selected=self._adapt_graph_attributes(selected)
        capability_path=self.root/"native-graph-capabilities.json" if native_complete else None
        if capability_path is not None:
            metadata={"unavailable_display_attributes":self.graph_attribute_unavailability}
            if self.ledger is None:
                immutable_json(capability_path,metadata)
            else:
                publish(self.ledger,capability_path,metadata)
        with self._connect(str(graph_path),config={"threads":1,"memory_limit":"512MB"}) as graph:
            attach_readonly(graph, source_path, "t")
            for macro in self.modules["graph"].MACROS:
                graph.execute(macro)
            self._validate_graph_bindings(graph,selected)
            if self.reuse_public_views:
                usage=self.ledger.snapshot()["usage"]
                bounds={key:self.ledger.limits.caps[key]-usage[key]["spent"]-usage[key]["reserved"]
                        for key in ("bytes_read","bytes_written")}
                operation=self.ledger.next_id("native-derived-materialization")
                self.ledger.reserve(operation,"native_derived_materialization",bounds)
                self._materialization_operation=operation
            with self._connect(str(source_path),read_only=True) as source:
                accounts = self.modules["identity"].resolve_accounts(source)
                hosts = self.modules["identity"].resolve_hosts(source)
            self.modules["identity"].write_alias_tables(graph, accounts, hosts)
            build = _CheckedBuildConnection(graph)
            changes = [(settings.paths, "duck_tmp", self.root / "spill"),
                       (settings.duckdb, "build_memory_limit", "512MB")]
            with owned_settings(settings, changes):
                self.modules["graph"].build_edges(build, selected)
            if build.errors:
                raise ValueError("upstream graph build reported source errors: " + "; ".join(build.errors))
            if graph.execute("SELECT COUNT(*) FROM edges").fetchone()[0] > edge_limit:
                raise ValueError("owned graph exceeds its explicit edge bound")
        extra_path = None
        if native_complete:
            extra_path = self.root / "graph_extra.duckdb"
            extra = self.modules["graph_extra"]
            original_sources = extra.SOURCES
            original_connect=extra.duckdb
            with owned_settings(settings,[(settings.paths,"tenant_db",source_path),
                                           (settings.paths,"graph_db",graph_path),(settings.paths,"extra_db",extra_path)]):
                try:
                    extra.duckdb=SimpleNamespace(connect=self._connect)
                    extra.SOURCES = [s for s in original_sources if s[0] in verifier.tables and verifier.tables[s[0]]["rows"]]
                    extra.build()
                finally:
                    extra.SOURCES = original_sources
                    extra.duckdb=original_connect
        try:
            self.con = self._connect(config={"threads":1,"memory_limit":"512MB"})
            attach_readonly(self.con, source_path, "t")
            attach_readonly(self.con, graph_path, "g")
            if extra_path is not None:
                attach_readonly(self.con,extra_path,"gx")
            if self.reuse_public_views:
                self._publication(self.root/"window.duckdb")
                self.con.execute("ATTACH '"+str(self.root/"window.duckdb").replace("'","''")+"' AS mem")
            else:
                self.con.execute("ATTACH ':memory:' AS mem")
            self.con.execute("USE g")
            self.con.execute("SET search_path='g.main,mem.main,t.main'")
            # SecRL's reviewed projection is already sanitized; never restore dropped adjudication columns.
            for table in ("SecurityIncident", "AzureDiagnostics"):
                if table in self.tables:
                    self.con.execute(f"CREATE VIEW mem.main.{quote_identifier(table)} AS SELECT * FROM t.main.{quote_identifier(table)}")
            self._graph_rows=None if self.reuse_public_views else self.con.execute("SELECT * FROM g.edges ORDER BY ALL").fetchall()
            if self.reuse_public_views:
                relations=self.con.execute(
                    "SELECT database_name,schema_name,table_name FROM duckdb_tables() "
                    "WHERE database_name IN ('g','gx') AND NOT internal ORDER BY ALL").fetchall()
                for database,schema,table in relations:
                    self._relation_payload(".".join(map(quote_identifier,(database,schema,table))),"graph-materialization")
            else:
                self._payload("graph-materialization",self._graph_rows)
            self.case, self.start, native = self._start(alert_id, supplied_ioc, hypothesis)
            self._check_legitimate_start(native)
            self._base_tools = native
            self._native_scope = native.scope
            for name in (native.win,native.win+"_deg"):
                self._windows[name]=None if self.reuse_public_views else self.con.execute(f"SELECT * FROM {name} ORDER BY ALL").fetchall()
                if not self.reuse_public_views:
                    self._payload("window-materialization",self._windows[name])
            window_path = self._freeze_windows()
            artifacts = ((source_path,graph_path,window_path) + ((extra_path,) if extra_path is not None else ())
                         + ((capability_path,) if capability_path is not None else ()))
            for path in artifacts:
                path.chmod(0o400)
            if self.lease is None:
                self.lease = VerifiedSourceLease(verifier)
            self._artifact_ownership = FileOwnership(artifacts)
            self._catalog_ownership = CatalogOwnership(self.con)
            self.audit_source()
        except (ValueError, KeyError, duckdb.Error):
            raise

    def _initialize_prepared(self):
        from .prepared import restore_map
        if not self.native_complete or not self.reuse_public_views:
            raise ValueError("prepared reuse requires the complete accounted native public source")
        self.prepared.require(self)
        base=self.prepared.base_ref.path
        self.graph_attribute_unavailability=tuple(
            self.prepared.base["metadata"]["unavailable_display_attributes"])
        capability=self.root/"native-graph-capabilities.json"
        publish(self.ledger,capability,{"unavailable_display_attributes":self.graph_attribute_unavailability})
        self.references=_PublicReferences(self)
        self._reference_bindings=self.references
        self.con=self._connect(config={"threads":1,"memory_limit":"512MB"})
        for path,alias in ((base/"source.duckdb","t"),(base/"graph.duckdb","g"),(base/"graph_extra.duckdb","gx")):
            attach_readonly(self.con,path,alias)
        if self.prepared.window_ref is not None:
            window_path=self.prepared.window_ref.path/"window.duckdb"
            attach_readonly(self.con,window_path,"mem")
        else:
            window_path=self.root/"window.duckdb"
            self._publication(window_path)
            self.con.execute("ATTACH '"+str(window_path).replace("'","''")+"' AS mem")
            usage=self.ledger.snapshot()["usage"]
            bounds={key:self.ledger.limits.caps[key]-usage[key]["spent"]-usage[key]["reserved"]
                    for key in ("bytes_read","bytes_written")}
            self._materialization_operation=self.ledger.next_id("native-window-materialization")
            self.ledger.reserve(self._materialization_operation,"native_window_materialization",bounds)
            for table in ("SecurityIncident","AzureDiagnostics"):
                if table in self.tables:
                    self.con.execute(f"CREATE VIEW mem.main.{quote_identifier(table)} AS SELECT * FROM t.main.{quote_identifier(table)}")
        self.con.execute("USE g")
        self.con.execute("SET search_path='g.main,mem.main,t.main'")
        self._graph_rows=None
        if self.prepared.window_ref is not None:
            context=self.prepared.context
            self.incident_map=restore_map(self.modules,context)
            self.case=(self.modules["seeds"].load_incident(self.con,self.scope.incident_id)
                       if self.scope.mode=="incident" else
                       SimpleNamespace(number=None,title=self._prepared_start["hypothesis"],alerts=[]))
            entry=context["native"]
            native=self.modules["tools"].GraphTools(self.con,entry["n"],self.window.start,self.window.end,
                set(entry["seeds"]),entry["map_text"],entry["scope"])
            self._handles.append(native.cur)
            entry=context["start"]
            self.start=LegitimateStart(self.scope,self.window,entry["context"],entry["node"],entry["public_hash"],
                tuple(PublicCitation.model_validate(item) for item in entry["citations"]),entry.get("kind","file"))
        else:
            self.case,self.start,native=self._start(**self._prepared_start)
        self._check_legitimate_start(native)
        self._base_tools=native
        self._native_scope=native.scope
        self._windows={native.win:None,native.win+"_deg":None}
        if self.prepared.window_ref is None:
            self._freeze_windows()
            window_path.chmod(0o400)
        capability.chmod(0o400)
        self._artifact_ownership=FileOwnership((base/"source.duckdb",base/"graph.duckdb",
            base/"graph_extra.duckdb",window_path,capability))
        self._catalog_ownership=CatalogOwnership(self.con)
        self.check_integrity()

    def _adapt_graph_attributes(self,specs):
        selected=[]
        unavailable=[]
        for original in specs:
            spec=dict(original)
            if (spec["etype"],spec["tbl"])==("RISK_EVENT","AADUserRiskEvents") and not any(
                column["name"].casefold()=="riskstate" for column in self.verifier.tables[spec["tbl"]]["columns"]
            ):
                if spec.get("a3")!="RiskState" or any(
                    re.search(r"\bRiskState\b",str(value),re.I) for key,value in spec.items() if key!="a3"
                ):
                    raise ValueError("missing RiskState is not solely the pinned RISK_EVENT display attribute")
                spec["a3"]="CAST(NULL AS VARCHAR)"
                unavailable.append({"table":spec["tbl"],"etype":spec["etype"],"attribute":"a3",
                    "source_field":"RiskState","reason":"public_source_column_absent",
                    "meaning":"unavailable display attribute, not an observed null or risk-state fact"})
            selected.append(spec)
        self.graph_attribute_unavailability=tuple(unavailable)
        return selected

    def _validate_graph_bindings(self,graph,specs):
        native=self.modules["graph"]
        # Empty derived-relation schemas let DuckDB bind native expressions without running lookups or scans.
        with graph.cursor() as binding:
            schemas={"alias_host":"canon VARCHAR","app_names":"appid VARCHAR,name VARCHAR",
                     "ae_ctx":"AlertId VARCHAR,akey VARCHAR,host VARCHAR",
                     "alert_ent":",".join(f"{quote_identifier(name)} "+
                         ("BIGINT" if name=="_rid" else "TIMESTAMPTZ" if name in ("ts","created") else "VARCHAR")
                         for name in native.ALERT_ENT_COLS),
                     "edges_raw":"etype VARCHAR,src VARCHAR,dst VARCHAR,ts TIMESTAMPTZ,tbl VARCHAR,rid BIGINT,a1 VARCHAR,a2 VARCHAR,a3 VARCHAR",
                     "tenant_nodes":"k VARCHAR"}
            schemas.update({f"r_{table}":"_rid BIGINT,_ipct TIMESTAMPTZ" for table in native.PROC_TABLES})
            for name,columns in schemas.items():
                binding.execute(f"CREATE TEMP TABLE {quote_identifier(name)}({columns})")
            for spec in specs:
                join=f'JOIN "r_{spec["tbl"]}" USING (_rid)' if spec["tbl"] in native.PROC_TABLES else ""
                join+=" "+spec.get("join","")
                relation=spec.get("from_",f't.{quote_identifier(spec["tbl"])}')
                where="WHERE "+spec["where"] if spec.get("where") else ""
                fields=[spec["src"],spec["dst"],f"CAST({spec['ts']} AS TIMESTAMPTZ)","_rid",
                        *(spec.get(name,"NULL") for name in ("a1","a2","a3"))]
                self.meter["graph_schema_binding_checks"]+=1
                try:
                    if spec.get("pre"):
                        binding.execute("EXPLAIN "+spec["pre"]).fetchall()
                    binding.execute(f"EXPLAIN SELECT {','.join(fields)} FROM {relation} x {join} {where}").fetchall()
                except duckdb.Error as error:
                    raise ValueError(f"native graph schema binding failed: {spec['etype']}/{spec['tbl']}: {error}") from error

    def _publication(self,path):
        if self.ledger is None or path in self._database_publications:
            return
        identity=self.ledger.next_id("native-database-publication")
        self.ledger.reserve(identity,"publication",{"publication_ops":1})
        self.ledger.settle(identity,{"publication_ops":1},detail={"path":str(path),"scope":"logical derived database creation; pager bytes excluded"})
        self._database_publications.add(path)

    def _payload(self,kind,rows):
        if self.ledger is None:
            return
        size=sum(len(json.dumps(row,default=str,allow_nan=False).encode()) for row in rows)
        identity=self.ledger.next_id(kind)
        bounds={"bytes_read":size,"bytes_written":size}
        self.ledger.reserve(identity,kind,bounds)
        self.ledger.settle(identity,bounds,detail={"scope":"logical materialized row payload, not DB pager/OS writes"})

    def _relation_payload(self,relation,kind):
        size=self.con.execute(
            f"SELECT coalesce(sum(octet_length(encode(CAST(to_json(r) AS VARCHAR)))),0) FROM {relation} r"
        ).fetchone()[0]
        self._materialization_usage["bytes_read"]+=int(size)
        self._materialization_usage["bytes_written"]+=int(size)
        self.materialized_payloads[relation]={"kind":kind,"bytes":int(size)}

    def _connect(self,database=":memory:",**kwargs):
        if self.ledger is None:
            result=duckdb.connect(database,**kwargs)
        else:
            if database!=":memory:":
                path=Path(database).resolve()
                if not path.is_relative_to(self.root):
                    raise ValueError("native derived database must remain under its private source root")
                self._publication(path)
            config={**kwargs.pop("config",{}),"threads":1,"memory_limit":"512MB",
                    "temp_directory":str(self.root/"spill"),
                    "max_temp_directory_size":str(self.ledger.limits.caps["bytes_written"])+"B"}
            result=MeteredDuckDB(self.ledger,self.ledger.next_id("native-database"),
                timeout_ms=self.bulk_engine.limits.timeout_ms,database=database,config=config,**kwargs)
        self._connections.append(result)
        if self._public_database is not None:
            attach_readonly(result,self._public_database,"public_source")
        return result

    def _read_complete_table(self,table,info):
        columns=tuple(column["name"] for column in info["columns"])
        rows=[]
        last=None
        page_rows=self.bulk_engine.limits.max_rows
        while len(rows)<info["rows"]:
            if self.lease is not None:
                self.lease.check()
            predicate="" if last is None else " WHERE _record_id>'"+last.replace("'","''")+"'"
            page=self.bulk_engine.execute(
                f"SELECT * FROM {quote_identifier(table)}{predicate} ORDER BY _record_id LIMIT {page_rows}"
            )
            if page.columns!=columns or not page.rows:
                raise ValueError(f"complete native source paging differs from sealed inventory: {table}")
            if self.lease is not None:
                self.lease.check()
            self._payload("source-page-materialization",page.rows)
            current=page.rows[-1][columns.index("_record_id")]
            if not isinstance(current,str) or (last is not None and current<=last):
                raise ValueError("native source record cursor did not advance")
            rows.extend(page.rows)
            last=current
        return QueryResult(columns,tuple(rows))

    def _start(self, alert_id, supplied_ioc, hypothesis):
        M = self.modules
        bounds = f"{self.window.start.isoformat()} through {self.window.end.isoformat()}"
        kind: Literal["file","alert"] = "file"
        if self.scope.mode == "incident":
            if supplied_ioc is not None or hypothesis is not None:
                raise ValueError("incident starts derive their clue from the selected native alert")
            case = M["seeds"].load_incident(self.con, self.scope.incident_id)
            alerts = [alert for alert in case.alerts if alert.alert_id == alert_id]
            if len(alerts) != 1:
                raise ValueError("selected alert is not uniquely linked to the declared incident")
            hashes = {entity.get("image_sha256") for entity in alerts[0].entities if entity["kind"] == "process"}
            hashes.discard(None)
            if len(hashes) != 1 and not self.native_complete:
                raise ValueError("owned incident-start adapter requires one native process-image hash; other starts remain unsupported")
            public_hash = next(iter(hashes)) if len(hashes)==1 else None
            if public_hash is None:
                kind="alert"
                node="alert:"+alerts[0].alert_id.lower()
            else:
                node="file:"+public_hash
            settings = M["settings"].get_settings()
            first, last = min(alert.start for alert in case.alerts), max(alert.end for alert in case.alerts)
            changes = [(settings.explore.window, "pre_hours", (first-self.window.start).total_seconds()/3600),
                       (settings.explore.window, "post_hours", (self.window.end-last).total_seconds()/3600)]
            with owned_settings(settings, changes):
                self.incident_map, native = M["plan"].build_map(self.con, case)
            self._handles.append(native.cur)
            if (native.t0, native.t1) != (self.window.start, self.window.end):
                raise ValueError("upstream map did not preserve the exact declared full-tenant bounds")
            context = (f"Available Sentinel/Defender-format telemetry snapshot. Search all supplied public records/tables. "
                       f"Incident {self.scope.incident_id}, "
                       f"alert {alert_id} ({alerts[0].name}), supplies executable SHA256 {public_hash}. "
                       f"Configured graph/search bounds {bounds} are processing bounds, not acquisition completeness. "
                       "Investigate its recorded file/process/network activity; the incident is a start, not a row filter.")
            if kind=="alert":
                context=(f"Available Sentinel/Defender-format telemetry snapshot. Search all supplied public records/tables. "
                    f"Incident {self.scope.incident_id}, alert {alert_id} ({alerts[0].name}), is the supplied public start. "
                    f"Configured graph/search bounds {bounds} are processing bounds, not acquisition completeness. "
                    "Investigate its recorded public alert entities and related activity; the incident is a start, not a row filter.")
            incident = self.verifier.engine.execute(
                f"SELECT _record_id FROM SecurityIncident WHERE IncidentNumber={self.scope.incident_id}"
            )
            alert = self.verifier.engine.execute(
                "SELECT _record_id FROM SecurityAlert WHERE SystemAlertId='" + alert_id.replace("'", "''") + "'"
            )
            if len(incident.rows) != 1 or len(alert.rows) != 1:
                raise ValueError("native incident/alert public locators are missing or ambiguous")
            citations = (PublicCitation(table="SecurityIncident", record_id=incident.rows[0][0]),
                         PublicCitation(table="SecurityAlert", record_id=alert.rows[0][0]))
        else:
            if alert_id is not None or not hypothesis or not supplied_ioc:
                raise ValueError("tenant start requires a supplied IOC/hypothesis and no incident/alert")
            public_hash = M["questions"].N.file_hash(supplied_ioc)
            if public_hash != supplied_ioc:
                raise ValueError("tenant IOC must be an explicit canonical source-compatible hash")
            case = SimpleNamespace(number=None, title=hypothesis, alerts=[])
            self.incident_map = None
            M["tools"].GraphTools.materialise(self.con, "tenant", self.window.start, self.window.end)
            native = M["tools"].GraphTools(self.con, "tenant", self.window.start, self.window.end,
                                           {"file:"+public_hash} if self.native_complete else set(),scope="tenant")
            self._handles.append(native.cur)
            summary = self.con.execute("SELECT etype,COUNT(*) FROM g.edges GROUP BY etype ORDER BY etype").fetchall()
            native.map_text = f"TENANT HUNT (no incident). Available snapshot; configured graph/search bounds {bounds}.\nGraph inventory: {summary}"
            if self.native_complete:
                self.con.execute(f"CREATE TABLE mem.rh_tenant AS SELECT *,0 AS hop FROM {native.win} WHERE false")
                domains={}
                map_config=M["settings"].get_settings().explore.map
                rare_days=map_config.rare_days
                for etype,table,src,dst,days,a1,ts in self.con.execute(
                    f"SELECT etype,tbl,src,dst,sig_days,a1,ts FROM {native.win}"
                ).fetchall():
                    domain=M["tools"].domain_of(etype,a1)
                    if domain is not None:
                        entry=domains.setdefault(domain,{"edges":0,"rare":0,"_nodes":set(),"tables":set(),"_anchor":{}})
                        entry["edges"]+=1
                        entry["rare"]+=int(days<=rare_days)
                        entry["_nodes"].update((src,dst))
                        entry["tables"].add(table)
                        if days<=rare_days:
                            for node in (src,dst):
                                if node in native.seeds or node.startswith(("alert:","incident:","sess:")):
                                    continue
                                old=entry["_anchor"].get(node)
                                first=min((days,ts),old[:2]) if old else (days,ts)
                                entry["_anchor"][node]=(*first,(old[2] if old else 0)+1)
                for entry in domains.values():
                    entry["nodes"]=len(entry["_nodes"])
                    entry["tables"]=sorted(entry["tables"])
                    candidates=sorted(entry.pop("_anchor").items(),key=lambda item:(item[1][0],-item[1][2]))[:map_config.anchor_candidates]
                    degrees=dict(self.con.execute(f"SELECT n,deg FROM {native.win}_deg WHERE n IN (SELECT unnest(?::VARCHAR[]))",
                                                 [[node for node,_ in candidates]]).fetchall())
                    entry["anchors"]=[(node,*stats) for node,stats in candidates if degrees.get(node,0)<=map_config.hub][:map_config.anchors]
                adjacency={(a,b):len(domains[a]["_nodes"]&domains[b]["_nodes"])
                           for index,a in enumerate(sorted(domains)) for b in sorted(domains)[index+1:]
                           if domains[a]["_nodes"]&domains[b]["_nodes"]}
                containment=self.con.execute(
                    f"SELECT count(*) FROM {native.win} WHERE etype='EMAIL_REMEDIATED' OR "
                    "(etype='AUDIT' AND regexp_matches(lower(a1),'disable|reset password|revoke|delete|block|remove'))"
                ).fetchone()[0]
                self.incident_map=M["plan"].IncidentMap(
                    number="tenant",t0=self.window.start,t1=self.window.end,
                    seeds={"file:"+public_hash:{"kind":"file","basis":"supplied IOC"}},domains=domains,adjacency=adjacency,
                    text=native.map_text,containment=containment,rare_days=rare_days,
                )
            context = (f"Available Sentinel/Defender-format telemetry snapshot. Search all supplied public records/tables. "
                       f"Configured graph/search bounds {bounds} are processing bounds, not acquisition completeness. "
                       f"Supplied IOC SHA256 {public_hash}. "
                       f"Hunt hypothesis: {hypothesis}. No incident is presumed.")
            citations = ()
            node="file:"+public_hash
        if not self.con.execute(f"SELECT COUNT(*) FROM {native.win}_deg WHERE n=?", [node]).fetchone()[0]:
            if kind=="alert":
                raise NativeStartCapabilityError("selected public alert has no usable source-derived native graph identity")
            raise ValueError("legitimate start has no source-derived graph identity")
        if not self.native_complete:
            native.scope = "available supplied snapshot"
        native.map_text = native.map_text.replace("Investigation window (tools are limited to it):", "Configured graph/search bounds (not acquisition coverage):")
        start = LegitimateStart(self.scope, self.window, context, node, public_hash, citations,kind)
        return case, start, native

    def _check_legitimate_start(self,native):
        if self.native_complete and self.start.node not in native.seeds:
            raise NativeStartCapabilityError("legitimate public start is absent from the actual native tool seeds")
        if self.start.kind=="alert":
            alerts=[alert for alert in self.case.alerts if alert.alert_id==self._prepared_start["alert_id"]]
            if (not self.native_complete or self.scope.mode!="incident" or len(alerts)!=1
                    or self.start.node!="alert:"+alerts[0].alert_id.lower()):
                raise NativeStartCapabilityError("public alert start differs from the selected incident-linked alert")
            if not self.con.execute(f"SELECT COUNT(*) FROM {native.win}_deg WHERE n=?",[self.start.node]).fetchone()[0]:
                raise NativeStartCapabilityError("selected public alert has no usable source-derived native graph identity")

    def close(self):
        if self._close_error is not None:
            raise self._close_error
        errors=[]
        remaining=[]
        for handle in reversed(self._handles):
            try:
                handle.close()
            except (OSError,ValueError,RuntimeError,duckdb.Error,sqlite3.Error) as error:
                errors.append(error)
                remaining.append(handle)
        self._handles=remaining
        if self.con is not None:
            try:
                self.con.close()
            except (OSError,ValueError,RuntimeError,duckdb.Error,sqlite3.Error) as error:
                errors.append(error)
            else:
                self.con=None
        for connection in reversed(self._connections):
            try:
                connection.close()
            except (OSError,ValueError,RuntimeError,duckdb.Error,sqlite3.Error) as error:
                errors.append(error)
        if self._artifact_ownership is not None:
            try:
                self._artifact_ownership.close()
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
            else:
                self._artifact_ownership=None
        if self.lease is not None and self._owns_lease:
            try:
                self.lease.close()
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
            else:
                self.lease=None
        if self._root_session is not None and not self._close_started:
            self._close_started=True
            try:
                self.ledger.start_cleanup(self._root_session)
                self.ledger.session_closed(self._root_session,error="; ".join(str(error) for error in errors) if errors else None)
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
        if errors:
            self._close_error=errors[0]
            raise errors[0]

    def _freeze_windows(self):
        path = self.root / "window.duckdb"
        self._publication(path)
        if self.reuse_public_views:
            names=self.con.execute(
                "SELECT schema_name,table_name FROM duckdb_tables() WHERE database_name='mem' AND NOT internal ORDER BY ALL"
            ).fetchall()
            for schema,table in names:
                self._relation_payload("mem."+quote_identifier(schema)+"."+quote_identifier(table),"window-materialization")
            old=self._base_tools
            for handle in self._handles:
                handle.close()
            self._handles.clear()
            self.con.execute("DETACH mem")
            attach_readonly(self.con,path,"mem")
            self._base_tools=self.modules["tools"].GraphTools(self.con,old.n,old.t0,old.t1,old.seeds,old.map_text,old.scope)
            self._handles.append(self._base_tools.cur)
            return path
        names = self.con.execute(
            "SELECT table_name FROM duckdb_tables() WHERE database_name='mem' "
            "UNION SELECT view_name FROM duckdb_views() WHERE database_name='mem' ORDER BY 1"
        ).fetchall()
        self.con.execute(f"ATTACH '{str(path).replace(chr(39),chr(39)*2)}' AS frozen_window")
        try:
            for (name,) in names:
                self.con.execute(f"CREATE TABLE frozen_window.main.{quote_identifier(name)} AS "
                                 f"SELECT * FROM mem.main.{quote_identifier(name)}")
        finally:
            self.con.execute("DETACH frozen_window")
        old = self._base_tools
        for handle in self._handles:
            handle.close()
        self._handles.clear()
        self.con.execute("DETACH mem")
        attach_readonly(self.con, path, "mem")
        self._base_tools = self.modules["tools"].GraphTools(
            self.con, old.n, old.t0, old.t1, old.seeds, old.map_text, old.scope,
        )
        self._handles.append(self._base_tools.cur)
        return path

    def check_integrity(self,*,verification_ledger=None):
        with self._integrity_lock:
            try:
                if self.con is None:
                    raise ValueError("owned source bridge is closed")
                changed=(self.references is not self._reference_bindings or self.references.source is not self) \
                    if self.reuse_public_views else dict(self.references)!=self._reference_bindings
                if changed:
                    raise ValueError("numeric/public source reference binding was substituted")
                if self.lease is None or self._artifact_ownership is None:
                    raise ValueError("owned source has no active verified snapshot ownership")
                if verification_ledger is None:
                    self.lease.check()
                else:
                    self.lease.check(verification_ledger=verification_ledger)
                if self.prepared is not None:
                    self.prepared.check()
                self._artifact_ownership.check()
                if verification_ledger is None:
                    self._catalog_ownership.check()
                else:
                    self._catalog_ownership.check(verification_ledger=verification_ledger)
                self.meter["integrity_checks"] += 1
            except (ValueError,OSError,RuntimeError,duckdb.Error) as error:
                if self.operational_error is None:
                    self.operational_error=error
                raise

    def audit_source(self):
        """Explicit small-fixture source-boundary audit, not a per-tool validation algorithm."""
        self.check_integrity()
        self.meter["full_source_audits"] += 1
        if self.native_complete:
            for table,info in self.verifier.tables.items():
                count=self.con.execute(f"SELECT count(*) FROM t.main.{quote_identifier(table)}").fetchone()[0]
                if count!=info["rows"]:
                    raise ValueError("complete native mirror differs from the verified source inventory")
            return
        for table, expected in self._source_rows.items():
            actual = self.con.execute(f"SELECT * FROM t.main.{quote_identifier(table)} ORDER BY _rid").fetchall()
            normalized = tuple(tuple(scalar_value(value) for value in row) for row in actual)
            if normalized != expected:
                raise ValueError("numeric/public source identity or content was altered")
            result = self.verifier.engine.execute(f"SELECT * FROM {quote_identifier(table)} ORDER BY _record_id")
            self.meter["original_table_reads"] += 1
            if result.rows != tuple(row[1:] for row in expected):
                raise ValueError("original public source changed after graph derivation")
            if table in ("SecurityIncident", "AzureDiagnostics"):
                if self.con.execute(f"SELECT * FROM mem.main.{quote_identifier(table)} ORDER BY _rid").fetchall() != actual:
                    raise ValueError("upstream sanitized source view was substituted")
        if self.con.execute("SELECT * FROM g.edges ORDER BY ALL").fetchall() != self._graph_rows:
            raise ValueError("source-derived graph was altered")
        for name, expected in self._windows.items():
            if self.con.execute(f"SELECT * FROM {name} ORDER BY ALL").fetchall() != expected:
                raise ValueError("full-tenant graph visibility was narrowed or altered")

    def tools(self):
        self.check_integrity()
        native = self._base_tools.fork()
        self._handles.append(native.cur)
        self.meter["tool_setup_sql"] += 2
        return BoundGraphTools(self, native)

    @contextmanager
    def trusted_uncovered_context(self,connection):
        if self.ledger is None:
            yield
            return
        if (not isinstance(connection,_MeteredCursor) or connection.connection not in self._handles
                or connection.connection.ledger is not self.ledger):
            raise ValueError("trusted native uncovered preparation requires its exact source-owned cursor")
        self.check_integrity()
        with connection.connection.trusted_statement_timeout(
            self.bulk_engine.limits.timeout_ms,phase="native-scout-uncovered-preparation"
        ):
            yield

    @property
    def operation_counts(self):
        catalogs = [self.lease.public_catalog, self.lease.private_catalog, self._catalog_ownership, *self._catalogs]
        return {**self.meter, "metadata_queries": sum(catalog.queries for catalog in catalogs)}

    def assert_tools(self, tools):
        with self._integrity_lock:
            try:
                if not isinstance(tools, BoundGraphTools) or tools.source is not self:
                    raise ValueError("graph tools belong to a different source/scope")
                expected_scope=self._native_scope if getattr(self,"native_complete",False) else "available supplied snapshot"
                if (tools.native.win != self._base_tools.win or tools.native.t0 != self.window.start
                        or tools.native.t1 != self.window.end or tools.native.scope != expected_scope):
                    raise ValueError("graph-tool scope differs from the available snapshot/configured graph bounds")
                self.check_integrity()
                if tools.native.cur is not tools._cursor:
                    raise ValueError("source tool connection ownership changed")
                tools._catalog.check()
            except (ValueError,OSError,RuntimeError,duckdb.Error) as error:
                if self.operational_error is None:
                    self.operational_error=error
                raise

    def path_vocabulary(self, item, tools):
        self.assert_tools(tools)
        paths = [item[name] for name in ("chain", "chain_claimed", "hops_src", "hops") if item.get(name)]
        if not paths or item.get("start_node") != self.start.node:
            raise ValueError("source-bound vocabulary needs a path from the actual legitimate start")
        if item.get("path_spec"):
            raise ValueError("standalone path_spec vocabulary binding remains unsupported in the owned adapter")
        vocabulary, reached_all = set(), set()
        for path in paths:
            if any(hop.get("etype") == "NEAR_TIME" for hop in path if isinstance(hop, dict)):
                raise ValueError("NEAR_TIME source/anchor semantics are unsupported in the ordinary-edge adapter")
            hops, bad = self.modules["ground"].verify_hops(tools, path)
            if bad or len(hops) != len(path) or any(hop["claimed_etype"] or not hop["seen"] for hop in hops):
                raise ValueError("claimed path is not exact source-derived evidence observed by this author role")
            reached = {self.start.node}
            for hop in hops:
                if not reached.intersection((hop["from"], hop["to"])):
                    raise ValueError("source path is disconnected from the legitimate start")
                reached.update((hop["from"], hop["to"]))
            reached_all.update(reached)
            vocabulary.update(self.modules["ground"].chain_vocab(tools, hops))
        if item.get("pivots") and (not isinstance(item["pivots"], list) or not set(item["pivots"]) <= reached_all):
            raise ValueError("intermediate claims are not all bound to the observed source paths")
        return vocabulary

    def author_interface(self, lead):
        protocol = "\n".join(
            name + str(inspect.signature(getattr(self.modules["tools"].GraphTools, "t_"+name)))
            for name in self.modules["tools"].GraphTools.TOOLS
        )
        start_refs=(self.references.start_refs(self.start.citations) if self.reuse_public_views else
                    [ref for ref,citation in self.references.items() if citation in self.start.citations])
        return (
            f"LEGITIMATE PUBLIC START:\n{self.start.context}\n"
            f"Private graph key for that supplied clue: {self.start.node}\n"
            f"NATIVE START CITATIONS (private bindings of the given start, not extra public givens):\n"
            f"{json.dumps([citation.model_dump(mode='json') for citation in self.start.citations])}\n"
            f"NATIVE START REFS:\n{json.dumps(start_refs)}\n"
            "Search all available public snapshot records/tables; the incident is a start, not a private cohort. "
            "Configured graph/search bounds do not assert acquisition completeness. "
            "Tools use ONE JSON action: {\"action\":\"tool\",\"args\":{...}}; finish with {\"final\":...}. "
            "Native graph row refs are private Table#rid. citation(ref) maps an observed ref to a SecRL PublicCitation. "
            "sql(query) returns bounded JSON columns/rows from the same full public source; confirm graph refs with row/edges. "
            "Keep the exact public starting context; do not move discovered intermediates into it. "
            "No mandatory attacker story, hop count, answer-type quota or desired empirical label.\n"
            f"TOOLS:\n{protocol}\ncitation(ref)\n{self.modules['tools'].NODE_DOC}\n"
            f"SELECTED SOURCE LEAD (private candidate, not gold):\n{json.dumps(lead, default=str)}"
        )

    def adapt_messages(self, messages, *, tag=""):
        result = [dict(message) for message in messages]
        for message in result:
            text = message.get("content")
            if not isinstance(text, str):
                continue
            if self.scope.mode == "tenant":
                text = text.replace("INCIDENT None:", "TENANT HUNT (no incident):")
                if text.startswith("INCIDENT:"):
                    text = text.replace("INCIDENT:", "TENANT HUNT (no incident):", 1)
            text = text.replace("INCIDENT WINDOW (the explorer saw only this):", "AVAILABLE SNAPSHOT / CONFIGURED GRAPH BOUNDS:")
            if message["role"] == "system":
                text += (
                    "\nV2 SOURCE SCOPE (overrides only conflicting legacy incident-window wording): "
                    "Public SQL covers all available snapshot records/tables; graph bounds are processing bounds, "
                    "not acquisition completeness. Incident metadata is only the legitimate starting anchor; "
                    "tenant hunts have no incident. The source adapter declares its actual graph capabilities. "
                    "The explicitly configured v2 review policy determines dispositions.\n"
                    + self.start.context
                )
                if self.graph_attribute_unavailability:
                    text+=("\nGRAPH DISPLAY ATTRIBUTE AVAILABILITY:\n"+json.dumps(self.graph_attribute_unavailability)+
                           "\nThese are adapter limitations, not observed nulls or source facts. Public raw columns/rows are unchanged.")
                if tag.startswith(("scout:", "v2-owned-author")):
                    text += (
                        "\nV2 AUTHOR/SCOUT OBJECTIVE (retains native hard-question aspiration; overrides structural/attack mandates only): "
                        "Aspire to hard, multi-hop incident questions within broader SOC/tenant coverage. "
                        "Prefer meaningful source-grounded pivots and corroboration, not generic entity lookups "
                        "chosen for proof/schema ease. Do not add unrelated pivots or artificial constraints just to increase depth. "
                        "Prefer substantive concrete entity findings, preserving genuine plural sets. "
                        "No mandatory attack/root-cause narrative, minimum hops/tables/tool calls or predetermined empirical label. "
                        "The independent 3x3 assessment determines the difficulty band. "
                        "Legacy depth/shortcut scouting diagnostics are advisory lead-queue metadata, not v2 validity or tier gates."
                    )
            message["content"] = text
        return result


class BoundGraphTools:
    def __init__(self, source: OwnedSourceBridge, native):
        self.source, self.native = source, native
        self._catalog = CatalogOwnership(native.cur, bind_search_path=True)
        source._catalogs.append(self._catalog)
        self._cursor = _MeteredCursor(native.cur, source.meter)
        native.cur = self._cursor

    def __getattr__(self, name):
        return getattr(self.native, name)

    def fork(self):
        self.source.assert_tools(self)
        return self.source.tools()

    def _q(self, query, params=None):
        self.source.assert_tools(self)
        return self.native._q(query, params)

    def _record_override(self,name,args,out,*,error=None,error_kind=None):
        entry={"tool":name,"args":args,"chars":len(out)}
        if error is not None:
            entry.update(error_kind=error_kind,error_type=type(error).__name__,
                         error_code=error.code if isinstance(error,QueryFailure) else None,error=str(error)[:500])
        self.calls.append(entry)
        return out

    def _agent_error(self,name,args,error):
        out=f"ERROR: {type(error).__name__} [{error.code}]: {error}"[:500]
        return self._record_override(name,args,out,error=error,error_kind="agent")

    def call(self, name, args):
        overridden=name in ("sql","citation")
        if name=="sql":
            self.source.meter["requested_public_sql"] += 1
        # Ownership errors are recorded and re-raised, never turned into model feedback.
        try:
            self.source.assert_tools(self)
        except (ValueError,OSError,RuntimeError,duckdb.Error) as error:
            if overridden:
                self._record_override(name,args,"",error=error,error_kind="environment")
            raise
        if not overridden:
            return self.native.call(name, args)
        key="query" if name=="sql" else "ref"
        if not isinstance(args,dict) or set(args)!={key} or not isinstance(args[key],str):
            return self._agent_error(name,args,QueryFailure("tool_arguments",f"{name} requires exactly one string {key} argument"))
        if name=="citation":
            ref=args["ref"]
            if ref not in self.shown_refs or ref not in self.source.references:
                return self._agent_error(name,args,QueryFailure("citation_reference","citation must refer to an observed source-bound graph row"))
            return self._record_override(name,args,json.dumps(self.source.references[ref].model_dump(mode="json")))
        try:
            with self.source._integrity_lock:
                result=self.source.verifier.engine.execute(args["query"])
        except QueryFailure as error:
            if agent_query_failure(error):
                return self._agent_error(name,args,error)
            if self.source.operational_error is None:
                self.source.operational_error=error
            self._record_override(name,args,"",error=error,error_kind="environment")
            raise
        except (ValueError,OSError,RuntimeError,duckdb.Error) as error:
            if self.source.operational_error is None:
                self.source.operational_error=error
            self._record_override(name,args,"",error=error,error_kind="environment")
            raise
        return self._record_override(name,args,json.dumps({"columns":result.columns,"rows":result.rows}))
