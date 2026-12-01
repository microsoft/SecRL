# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Thin entry points into the pinned pipeline, not a second quality-gate registry."""

import asyncio
import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, contextmanager, nullcontext
from contextvars import ContextVar
from copy import deepcopy
from typing import Literal, Protocol

import duckdb
import sqlglot
from sqlglot import exp

from ...snapshot.contracts import TypedAnswer
from ...snapshot.query import QueryFailure, QueryLimits
from ...snapshot.sources import quote_identifier
from ..evaluation.checkpoints import CHECKPOINT_PLANNER_POLICY, native_case_number
from ..evaluation.review_policy import exact_review_display, project_review_display
from ..evaluation.solver import SecRLSQLPort, agent_query_failure
from ..gateway.failures import (
    AuthorLengthRewriteLimit,
    AuthorOutputLimit,
    ProviderContentFiltered,
    ProviderRequestCancelled,
    ScoutLengthRewriteLimit,
    ScoutOutputLimit,
)
from ..gateway.framing import length_rewrite_feedback
from ..gateway.spec import AUTHOR_LENGTH_REWRITE_POLICY, SCOUT_LENGTH_REWRITE_POLICY
from ..gateway.teachers import (
    NATIVE_COMPACTION_PREFIX_POLICY,
    NATIVE_SQL_FEEDBACK_POLICY,
    NativeConversationHistory,
    NativeTeacherCache,
    native_json_scope,
    preserve_native_sql_feedback,
    repair_native_json,
)
from ..protocol import json_digest
from ..runtime.io import MeteredDuckDB, MeteredFileIO, _DuckDBResult, native_file_scope, publish
from ..source.bridge import BoundGraphTools, _MeteredCursor
from ..source.lifecycle import OwnershipAcquisitionError
from ..source.sql import NativePublicQueryEngine
from .upstream import load_upstream
from .validation import ValidationOperationalError, _BoundedClient

_SETTINGS_LOCK = asyncio.Lock()
_ANSWER = ContextVar("native_answer_shape",default=None)
_SOURCE_REQUIRED = ContextVar("native_source_derivation",default=False)
_SQL_FEEDBACK = ContextVar("native_sql_feedback_projection",default=False)
_G1_CONVERSATION = ContextVar("native_g1_conversation",default=None)
_AUTHOR_LENGTH_SCOPE = ContextVar("native_author_length_scope",default=None)
_SCOUT_LENGTH_SCOPE = ContextVar("native_scout_length_scope",default=None)
_NATIVE_SLOT_SCOPE = ContextVar("native_measured_slot_scope",default=None)
NATIVE_AUTHOR_COMPLETION_POLICY="native-explore-author-completion-v1"
TENANT_AUTHOR_START_POLICY="native-tenant-author-start-context-v1"
NATIVE_MEASURED_TERMINAL_POLICY="native-measured-outcome-terminal-v1"
_SPLIT_PART_MACRO_SHA256="bbc18478addfcf17d35aac05ab34e7d30ac95a165b9e6060c8b9e7e084a9f5d0"


class NativeReferenceQueryEngine(NativePublicQueryEngine):
    def validate_query(self,query,*,gold=False,allowed_literals=frozenset()):
        tree=super().validate_query(query,gold=gold,allowed_literals=allowed_literals)
        if any(node.this==exp.DataType.Type.INET for node in tree.find_all(exp.DataType)):
            raise QueryFailure("sql_type_capability",
                "INET SQL type is unavailable in the native reference connection; use supported SQL without extension autoload.")
        for path in tuple(tree.find_all(exp.JSONPath)):
            if path.find(exp.JSONPathRecursive):
                # DuckDB supports recursive paths; the pinned dialect renderer omits them.
                literal=sqlglot.parse_one(path.sql(),read="duckdb")
                if not isinstance(literal,exp.Literal) or not literal.is_string:
                    raise ValueError("recursive JSONPath did not render as one SQL string literal")
                path.replace(literal)
        return tree

    def __init__(self,connection,engine,tables,limits,serving_view_id=None,*,_functions=None):
        super().__init__(connection,engine,tables,limits,serving_view_id,_functions=_functions)
        if _functions is None:
            rows=connection.execute(
                "SELECT macro_definition FROM duckdb_functions() WHERE internal AND function_name='split_part' "
                "AND function_type='macro' AND has_side_effects IS NOT TRUE").fetchall()
            if (len(rows)!=1 or not isinstance(rows[0][0],str)
                    or hashlib.sha256(rows[0][0].encode()).hexdigest()!=_SPLIT_PART_MACRO_SHA256
                    or "DATE_TRUNC" not in self._functions):
                raise ValueError("native reference analytics capabilities differ from the pinned reviewed builtins")
            self._functions=self._functions|{"SPLIT_PART","TIMESTAMP_TRUNC"}


class _EvidenceLookupConnection:
    def __init__(self,connection,refs,on_error,*,source=None,target=None):
        self.connection,self.refs,self.on_error=connection,refs,on_error
        self.source,self.target=source,target
        self.failure=None

    def execute(self,query,*args,**kwargs):
        if self.failure is not None:
            raise self.failure
        native_query=query
        native_args=args
        native_kwargs=kwargs
        actual_query,actual_args,actual_kwargs=query,args,kwargs
        try:
            tables=({table for table,_ in self.refs if table in self.source.verifier.tables
                     and table not in self.source.modules["builder"].SANITIZE and table!="AzureDiagnostics"}
                    if self.source is not None and self.source.reuse_public_views else set())
            candidates={f'SELECT * FROM t.main.{quote_identifier(table)} WHERE _rid IN (SELECT unnest(?::BIGINT[]))':table
                        for table in tables}
            if query in candidates:
                if (kwargs or len(args)!=1 or not isinstance(args[0],list) or len(args[0])!=1
                        or not isinstance(args[0][0],list) or any(type(rid) is not int for rid in args[0][0])):
                    raise ValueError("native exact-record lookup received incompatible bound ordinal parameters")
                table=candidates[query]
                timeout_ms=self.source.bulk_engine.limits.timeout_ms
                deadline=time.monotonic()+timeout_ms/1000
                first_statement=True
                def run(statement,parameters):
                    nonlocal actual_query,actual_args,actual_kwargs,first_statement
                    actual_query,actual_args,actual_kwargs=statement,(parameters,),{}
                    remaining_ms=timeout_ms if first_statement else min(timeout_ms,int((deadline-time.monotonic())*1000))
                    first_statement=False
                    if remaining_ms<=0:
                        raise TimeoutError("native exact-record lookup exceeded its existing statement time allowance")
                    scope=(self.target.trusted_statement_timeout(remaining_ms,phase="native-evidence-lookup")
                           if isinstance(self.target,MeteredDuckDB) else nullcontext())
                    with scope:
                        return self.connection.execute(statement,parameters)
                thin=run(f'SELECT _rid,_record_id FROM t.main.{quote_identifier(table)} '
                         'WHERE _rid IN (SELECT unnest(?::BIGINT[]))',args[0])
                ids=thin.fetchall()
                if (len({rid for rid,_ in ids})!=len(ids) or len({record for _,record in ids})!=len(ids)
                        or any(type(rid) is not int or rid not in args[0][0] or not isinstance(record,str) for rid,record in ids)):
                    raise ValueError("native ordinal/public record identity is not unique and source-bound")
                if not ids:
                    return _DuckDBResult(thin.description[:1],[])
                columns=tuple(column["name"] for column in self.source.verifier.tables[table]["columns"])
                projection=",".join(quote_identifier(column) for column in columns)
                values=run(f'SELECT {projection} FROM public_source.main.{quote_identifier(table)} '
                           'WHERE _record_id IN (SELECT unnest(?::VARCHAR[]))',[[record for _,record in ids]])
                rows=values.fetchall()
                if tuple(column[0] for column in values.description)!=columns or columns.count("_record_id")!=1:
                    raise ValueError("native exact-record public projection schema changed")
                identity=columns.index("_record_id")
                by_record={row[identity]:row for row in rows}
                if len(by_record)!=len(rows) or set(by_record)!={record for _,record in ids}:
                    raise ValueError("native exact-record values are missing, ambiguous or outside the requested source")
                return _DuckDBResult((thin.description[0],*values.description),
                                     [(rid,*by_record[record]) for rid,record in ids])
            return self.connection.execute(query,*args,**kwargs)
        except (duckdb.Error,OSError,RuntimeError,ValueError,QueryFailure) as error:
            self.failure=ValidationOperationalError({
                "error_kind":"environment","error_code":"native_evidence_lookup",
                "primary_cause":"Native evidence lookup operationally censored: "+type(error).__name__,
                "query_text_sha256":hashlib.sha256(actual_query.encode()).hexdigest(),
                "bound_parameters_sha256":json_digest({"args":actual_args,"kwargs":actual_kwargs}),
                "native_lookup_query_sha256":hashlib.sha256(native_query.encode()).hexdigest(),
                "native_lookup_bound_parameters_sha256":json_digest({"args":native_args,"kwargs":native_kwargs}),
                "requested_refs_sha256":json_digest(sorted(self.refs)),
                "cause_type":type(error).__name__,"cause_detail":str(error)})
            self.on_error(self.failure)
            raise self.failure from error


class _NativeReferenceSQLPort(SecRLSQLPort):
    def _agent_query_failure(self,error):
        return (super()._agent_query_failure(error) or
                error.code=="query_execution" and isinstance(error.__cause__,duckdb.InvalidInputException)
                and (str(error.__cause__).startswith("Invalid Input Error: Malformed JSON at byte ")
                     or str(error.__cause__)=="Invalid Input Error: trailing \\"))


class NativeRunner:
    def __init__(self,source,questions,on_error,prior_error=None,settings=None):
        self.source=source
        self.settings=settings or source.modules["settings"].get_settings().questions
        self._port=None
        self.connection=None
        self._bound_policy=None
        self.questions,self.on_error=questions,on_error
        self.prior_error=prior_error
        self.last_execution=None
        self.lock=asyncio.Lock()

    @property
    def reference_policy(self):
        return {"version":"native-reference-program-v7","timezone":"UTC",
                "timeout_ms":round(self.settings.sql_timeout_s*1000),
                "max_rows":self.settings.sql_max_rows,
                "max_bytes":self.source.bulk_engine.limits.max_bytes,
                "overflow":"explicit-bounded-result-error",
                "query_error_feedback":"typed-duckdb-json-or-trailing-regex-escape-v2-native-reference-only",
                "AST_capability_feedback":{"version":"native-reference-type-capability-v1","unavailable_types":["INET"],
                                           "before_database_execution":True},
                "canonical_function_aliases":{"TIMESTAMP_TRUNC":"DATE_TRUNC"},
                "recursive_JSONPath_rendering":"validated-path-to-string-literal-v1",
                "reviewed_builtin_macros":{"SPLIT_PART":_SPLIT_PART_MACRO_SHA256}}

    @property
    def port(self):
        policy=self.reference_policy
        if self._bound_policy is not None and policy!=self._bound_policy:
            raise ValueError("native reference-runner policy changed after connection binding")
        if self._port is None:
            source=self.source
            databases=[row for row in source.lease.public_catalog.signature[0] if row[1]]
            if len(databases)!=1 or not databases[0][1] or not databases[0][2]:
                raise ValueError("native reference runner requires the exact read-only public database")
            original=source.verifier.engine
            if source.ledger is not None:
                if not isinstance(original.connection,MeteredDuckDB) or original.connection.ledger is not source.ledger:
                    raise ValueError("native reference cursor requires its exact source-ledger owner")
            self.connection=original.connection.cursor()
            source._connections.append(self.connection)
            search_path=source.lease.public_catalog.signature[2][2]
            self.connection.execute("SET search_path='"+search_path.replace("'","''")+"'")
            engine=NativeReferenceQueryEngine(self.connection,"duckdb",set(original.tables),
                QueryLimits(max_rows=policy["max_rows"],max_bytes=policy["max_bytes"],timeout_ms=policy["timeout_ms"]),
                original.serving_view_id)
            self._port=_NativeReferenceSQLPort(engine,source=source.lease)
            self._bound_policy=policy
        return self._port

    def close(self):
        if self.connection is not None:
            self.connection.close()

    async def arun(self,sql):
        async with self.lock:
            return await self._run(sql)

    async def _run(self,sql):
        try:
            if self.prior_error is not None and (error:=self.prior_error()) is not None:
                raise error
            if _SOURCE_REQUIRED.get():
                self.port.engine.validate_query(sql,gold=True)
            port=self.port
            scope=(self.connection.trusted_statement_timeout(
                self.reference_policy["timeout_ms"],phase="native-reference-program")
                if isinstance(self.connection,MeteredDuckDB) else nullcontext())
            with scope:
                self.connection.execute("SET TimeZone='UTC'")
                feedback=await port.query(sql)
            self.last_execution=(sql,feedback)
            if feedback.error:
                if feedback.error_kind=="agent":
                    return None,feedback.error
                raise ValidationOperationalError({"error_kind":feedback.error_kind,"error_code":feedback.error_code,
                                                  "primary_cause":feedback.error})
            rows=list(feedback.rows)
            answer=_ANSWER.get()
            if answer is not None:
                columns=[c.casefold() for c in feedback.columns]
                if columns.count("answer")==1:
                    index=columns.index("answer")
                elif len(columns)==1:
                    index=0
                else:
                    return None,"Verification result has multiple columns without one unambiguous answer column."
                rows=[(row[index],) for row in rows]
                collection=(answer["type"] in ("set","list") or
                            answer["type"]=="entity" and isinstance(answer.get("value"),list) and len(answer["value"])>1)
                if not collection and rows:
                    first=self.questions.gold_answer({**answer,"value":rows[0][0]})
                    if any(not self.questions.matches(
                        answer,self.questions.gold_answer({**answer,"value":row[0]}),first
                    ) for row in rows[1:]):
                        return None,"Verification result contains competing scalar answers."
                    rows=rows[:1]
            return rows,None
        except QueryFailure as error:
            if agent_query_failure(error) or error.code=="sql_record_shortcut":
                return None,str(error)
            self.on_error(error)
            raise
        except (ValueError,OSError,RuntimeError) as error:
            self.on_error(error)
            raise


class SolverInsertion(Protocol):
    def reuse(self,context,item) -> bool: ...
    def seal_native_outcome(self,context,item,gates): ...
    async def prepare(self, context, item, state): ...
    async def finish(self, context, item) -> str | None: ...
    def generators(self, context): ...
    def terminal_native_outcome(self,context,item) -> bool: ...


class _MeasuredNativeOutcome(Exception):
    def __init__(self,item):
        self.item=deepcopy(item)
        super().__init__("finite native measured outcome is terminal")


def _install_solver_insertion(module):
    if getattr(module,"_secrl_solver_insertion",False):
        return
    native = module.GATES["solvers"]

    async def inserted(context,item,state):
        if not getattr(context,"secrl_native_context",False):
            return await native(context,item,state)
        insertion = context.solver_insertion
        if insertion is None:
            raise RuntimeError("native solver stage requires checkpoint freeze and the single configured nine-trial capture")
        primary=None
        try:
            if insertion.reuse(context,item):
                return module.PASS
            await insertion.prepare(context,item,state)
            context._solver_generators = list(insertion.generators(context))
            if len(context._solver_generators)!=9:
                raise ValueError("the native solver stage requires exactly nine fresh generators")
            result = await native(context,item,state)
            if context._solver_generators:
                raise ValueError("native solver stage did not consume all nine contexts")
            unmeasured=await insertion.finish(context,item)
            if unmeasured is not None:
                # Missing measurement is neither a failed answer nor a question-quality rejection.
                return module.Result(None,"unmeasured",[unmeasured])
            return result
        except BaseException as error:
            primary=error
            context.capture_error(error)
            raise
        finally:
            context._solver_generators = None
            close=getattr(insertion,"close",None)
            if close is not None:
                await close(primary=primary)

    module.GATES["solvers"] = inserted
    native_refute=module.GATES["refute"]
    async def scoped_refute(context,item,state):
        if getattr(context,"secrl_native_context",False) and state.tools is None:
            state.tools=await context.tenant()
        return await native_refute(context,item,state)
    module.GATES["refute"]=scoped_refute
    native_run=module.run_gates
    async def recorded(context,item,gates,st=None,keep_going=False,redo=False):
        result=await native_run(context,item,gates,st,keep_going,redo)
        if (getattr(context,"secrl_native_context",False) and context.solver_insertion is not None
                and context.primary_error is None):
            try:
                context.solver_insertion.seal_native_outcome(context,item,gates)
            except Exception as error:
                context.capture_error(error)
                raise
        return result
    module.run_gates=recorded
    native_check_final=module.check_final
    async def checked_final(context,case,tools,final,model,slot,gates=None):
        result=await native_check_final(context,case,tools,final,model,slot,gates)
        scope=_NATIVE_SLOT_SCOPE.get()
        if scope is not None and scope["context"] is context:
            scope["attempts"].append({key:deepcopy(result.get(key)) for key in (*module.SHOWN,"status","reasons")})
            candidate={**result,"case":case.inc.number}
            if context.primary_error is None and context.solver_insertion.terminal_native_outcome(context,candidate):
                raise _MeasuredNativeOutcome(candidate)
        return result
    module.check_final=checked_final
    module._secrl_solver_insertion = True


class NativePipeline:
    """Owns source/client/settings adapters; native stages own authoring and acceptance."""

    def _lookup_connection(self,connection):
        target=connection.connection if isinstance(connection,_MeteredCursor) else connection
        pending=[*self.source._connections,*self.source._handles]
        seen=set()
        while pending:
            owned=pending.pop()
            if id(owned) in seen:
                continue
            seen.add(id(owned))
            if target is owned:
                return target
            if isinstance(owned,MeteredDuckDB):
                pending.extend(owned._children)
        raise ValueError("native evidence lookup requires its exact source-owned connection")

    def __init__(self,source,client,roles,*,call_cap,solver_insertion=None,tiers=None,profile_name="generated",
                 cache_models=(),json_repairs=None,read_paths=(),scout_output_tokens=None,
                 author_output_tokens=None,author_length_rewrite_policy=None,g1_program_derivations=1,
                 scout_length_rewrite_policy=None,tenant_start_context_policy=None):
        self.source = source
        self.modules = load_upstream(source.checkout if hasattr(source,"checkout") else source.modules["settings"].ROOT)
        settings = self.modules["settings"].get_settings()
        required = set(type(settings.roles).model_fields)
        if set(roles)!=required:
            raise ValueError(f"all native role fields must be explicit: {sorted(required)}")
        self.roles = deepcopy(roles)
        self.settings = settings.model_copy(deep=True)
        if profile_name not in self.settings.validation.profiles:
            raise ValueError("native profile is not present in the pinned configured registry")
        self.settings.validation.profile=profile_name
        self.settings.roles = type(settings.roles).model_validate(roles)
        if type(g1_program_derivations) is not int or g1_program_derivations not in (1,2):
            raise ValueError("G1 requires one legacy or two explicitly declared fresh derivations")
        if g1_program_derivations==2 and (cache_models or self.settings.questions.program_attempts!=3):
            raise ValueError("two fresh G1 derivations require no cache and three native SQL tries each")
        self.g1_program_derivations=g1_program_derivations
        if scout_output_tokens is not None and (type(scout_output_tokens) is not int or scout_output_tokens<=0):
            raise ValueError("scout output allocation must be an explicit positive token bound")
        self.scout_output_tokens=scout_output_tokens
        if scout_length_rewrite_policy is not None and (
                scout_length_rewrite_policy!=SCOUT_LENGTH_REWRITE_POLICY or scout_output_tokens is None):
            raise ValueError("native scout length rewrite requires its explicit version and output allocation")
        self.scout_length_rewrite_policy=scout_length_rewrite_policy
        self._scout_conversations={}
        self._native_conversations=NativeConversationHistory()
        if tenant_start_context_policy is not None and (
                tenant_start_context_policy!=TENANT_AUTHOR_START_POLICY or source.scope.mode!="tenant"):
            raise ValueError("tenant author start context requires its explicit tenant-only policy")
        self.tenant_start_context_policy=tenant_start_context_policy
        if author_output_tokens is not None and (type(author_output_tokens) is not int or author_output_tokens<=0):
            raise ValueError("author output allocation must be an explicit positive token bound")
        self.author_output_tokens=author_output_tokens
        if author_length_rewrite_policy is not None and (
                author_length_rewrite_policy!=AUTHOR_LENGTH_REWRITE_POLICY or author_output_tokens is None):
            raise ValueError("native author length rewrite requires its explicit version and output allocation")
        self.author_length_rewrite_policy=author_length_rewrite_policy
        self._author_conversations={}
        self._teacher_tasks=set()
        self.cleanup_errors=[]
        if source.case.alerts:
            first=min(alert.start for alert in source.case.alerts)
            last=max(alert.end for alert in source.case.alerts)
            self.settings.explore.window.pre_hours=(first-source.window.start).total_seconds()/3600
            self.settings.explore.window.post_hours=(source.window.end-last).total_seconds()/3600
        self.settings.paths.runs=source.root/"native-runs"
        ledger=getattr(source,"ledger",None)
        self._graph_attribute_notice=None
        if source.graph_attribute_unavailability:
            source.check_integrity()
            metadata={"unavailable_display_attributes":source.graph_attribute_unavailability}
            if ledger is not None and ledger.publication_digest(
                source.root/"native-graph-capabilities.json"
            )!=json_digest(metadata):
                raise ValueError("native teacher availability differs from its sealed source capability metadata")
            self._graph_attribute_notice={"role":"system","content":"GRAPH DISPLAY ATTRIBUTE AVAILABILITY:\n"+
                json.dumps(source.graph_attribute_unavailability,sort_keys=True)+
                "\nThese are adapter limitations, not observed nulls or source facts. Public raw columns/rows are unchanged."}
        configured={model for value in roles.values() for model in (value if isinstance(value,list) else [value]) if model}
        if set(cache_models)-configured:
            raise ValueError("native cache policy contains an unconfigured model route")
        self.json_repairs=dict(json_repairs or {})
        if set(self.json_repairs)-configured or any(type(value) is not int or value<0 for value in self.json_repairs.values()):
            raise ValueError("native JSON repairs require explicit finite nonnegative counts on configured routes")
        if self.json_repairs and ledger is None:
            raise ValueError("native JSON repair requires the lifetime ledger")
        self.teacher_cache=NativeTeacherCache(source,client,cache_models) if cache_models else None
        self.files=MeteredFileIO(ledger,self.settings.paths.runs,
            read_paths=(self.modules["brainstorm"].PLAYBOOK,*read_paths)) if ledger is not None else None
        if self.files is not None:
            self.settings.paths.runs=self.files.Path(self.settings.paths.runs)
        self.settings.paths.benchmark=self.settings.paths.runs/"assets"/"benchmark"
        self.settings.paths.external=self.settings.paths.runs/"assets"/"external"
        self.settings.paths.release=self.settings.paths.runs/"assets"/"release"
        self.settings.paths.llm_cache=self.settings.paths.runs/"assets"/"native-cache.sqlite"
        self.settings.paths.tenant_db=source.root/"source.duckdb"
        self.settings.paths.graph_db=source.root/"graph.duckdb"
        self.settings.paths.extra_db=source.root/"graph_extra.duckdb"
        self.settings.explore.pipeline.solver_budget = 25
        self.settings.explore.pipeline.agents_parallel = 1
        if solver_insertion is not None and tiers is None:
            raise ValueError("the configured native panel requires explicit native tier model groups")
        if tiers is not None:
            self.settings.tiers=type(settings.tiers).model_validate(tiers)
        _install_solver_insertion(self.modules["gates"])
        outer = self
        native_context = self.modules["context"]
        native_questions = self.modules["questions"]

        class QuestionGen(native_questions.QuestionGen):
            async def write_sql(self,model,q,story,feedback):
                outer.own_teacher_task()
                token=_SQL_FEEDBACK.set(True)
                try:
                    return await super().write_sql(model,q,story,feedback)
                finally:
                    _SQL_FEEDBACK.reset(token)

            async def program(self,model,q,story,gold):
                outer.own_teacher_task()
                token=_ANSWER.set(q["answer"])
                source_token=_SOURCE_REQUIRED.set(True)
                try:
                    if outer.g1_program_derivations==1:
                        return await super().program(model,q,story,gold)
                    if model not in outer.roles["programs"] or outer.settings.questions.program_attempts!=3:
                        raise ValueError("fresh G1 derivations require an exact program role and three native SQL tries")
                    derivations=[]
                    for index in range(1,3):
                        marker=uuid.uuid4().hex
                        conversation=_G1_CONVERSATION.set((model,marker))
                        try:
                            result=await super().program(model,q,story,gold)
                        finally:
                            _G1_CONVERSATION.reset(conversation)
                        record={"policy":"native-g1-two-fresh-v1","model":model,"derivation":index,
                                "conversation_marker":marker,"program":deepcopy(result),
                                "question_sha256":json_digest({key:q[key] for key in ("briefing","question","answer")}),
                                "story_sha256":json_digest(story)}
                        if ledger is not None:
                            directory=source.root/"native-runs"/"g1-derivations"
                            directory.mkdir(mode=0o700,parents=True,exist_ok=True)
                            publish(ledger,directory/(marker+".json"),record)
                        derivations.append(record)
                        if result["ok"]:
                            break
                    return {**result,"derivation_policy":"native-g1-two-fresh-v1",
                            "selected_derivation":len(derivations) if result["ok"] else None,
                            "derivations":derivations}
                except BaseException as error:
                    if outer.g1_program_derivations==2:
                        outer.context.capture_error(error)
                    raise
                finally:
                    _ANSWER.reset(token)
                    _SOURCE_REQUIRED.reset(source_token)

            async def one_shot(self,model,q,gold):
                outer.own_teacher_task()
                token=_ANSWER.set(q["answer"])
                try:
                    return await super().one_shot(model,q,gold)
                finally:
                    _ANSWER.reset(token)

            async def backtranslate(self,q):
                outer.own_teacher_task()
                return await super().backtranslate(q)

            async def rewrite(self,q,problem):
                outer.own_teacher_task()
                return await super().rewrite(q,problem)

        class Context(native_context.Ctx):
            secrl_native_context = True

            def __init__(self):
                super().__init__(outer.roles)
                self._con = source.con
                self._secrl_modules=outer.modules
                self._secrl_source=source
                self.primary_error=None
                self._configured_models={model for value in roles.values()
                                         for model in (value if isinstance(value,list) else [value]) if model}
                context=self
                class Client(_BoundedClient):
                    async def achat_json(inner,model,messages,**kwargs):
                        outer.own_teacher_task()
                        if outer.files is not None and outer.files.error is not None:
                            context.capture_error(outer.files.error)
                        if source.operational_error is not None:
                            context.capture_error(source.operational_error)
                        if context.primary_error is not None:
                            raise context.primary_error
                        try:
                            if model not in context._configured_models:
                                raise ValueError("native request attempted an unconfigured model route")
                            if ledger is not None and getattr(client,"ledger",None) is not ledger:
                                raise ValueError("native model client must use the same lifetime ledger as its source")
                            if ledger is not None:
                                from ..gateway.client import MeteredJSONClient
                                from ..gateway.router import MeteredRoleRouter
                                if not isinstance(client,(MeteredJSONClient,MeteredRoleRouter)):
                                    raise ValueError("accounted native model dispatch requires the metered provider adapter")
                            notice=outer._graph_attribute_notice
                            if notice is not None and notice not in messages:
                                messages=[dict(notice),*(dict(message) for message in messages)]
                            tag=kwargs.get("tag")
                            messages=project_review_display(outer,messages,tag=tag or "")
                            author_scope=_AUTHOR_LENGTH_SCOPE.get()
                            if (author_scope is not None and author_scope["pipeline"] is outer
                                    and isinstance(tag,str) and tag.startswith("explore:")
                                    and author_scope.get("start_notice") is not None):
                                authors=[*outer.roles["explore"],*([outer.roles["fallback"]] if outer.roles["fallback"] else [])]
                                if model not in authors:
                                    raise ValueError("tenant start context requires its actual explorer/fallback route")
                                start_notice=author_scope["start_notice"]
                                if start_notice not in messages:
                                    position=next((index for index,message in enumerate(messages)
                                                   if message.get("role")=="user"),len(messages))
                                    messages=[*messages[:position],dict(start_notice),*messages[position:]]
                            conversation=_G1_CONVERSATION.get()
                            if conversation is not None and conversation[0]==model and tag=="qsql:"+model:
                                messages=[{"role":"system","content":
                                    "NATIVE G1 CONVERSATION "+conversation[1]+
                                    ". Independent derivation; no previous derivation is available. "
                                    "This marker is bookkeeping, not source evidence."},*messages]
                            scout_scope=_SCOUT_LENGTH_SCOPE.get()
                            scout_rewrite=(outer.scout_length_rewrite_policy is not None and scout_scope is not None
                                and scout_scope["pipeline"] is outer and isinstance(tag,str) and tag.startswith("scout:"))
                            author_rewrite=(outer.author_length_rewrite_policy is not None and author_scope is not None
                                and author_scope["pipeline"] is outer and isinstance(tag,str) and tag.startswith("explore:"))
                            if ledger is not None and not (scout_rewrite or author_rewrite):
                                messages=outer._native_conversations.restore(client,model,messages,tag)
                            if outer.scout_output_tokens is not None and isinstance(tag,str) and tag.startswith("scout:"):
                                kwargs={**kwargs,"max_tokens":outer.scout_output_tokens}
                            if outer.author_output_tokens is not None and isinstance(tag,str) and tag.startswith("explore:"):
                                kwargs={**kwargs,"max_tokens":outer.author_output_tokens}
                            cache=outer.teacher_cache
                            enabled=cache is not None and model in cache.models and kwargs.get("use_cache",True)
                            def finish(value,effective_messages=None):
                                if context.primary_error is not None:
                                    raise context.primary_error
                                if (ledger is not None and _SQL_FEEDBACK.get() and kwargs.get("tag")=="qsql:"+model):
                                    preserve_native_sql_feedback(client,model,messages,value)
                                if ledger is not None:
                                    outer._native_conversations.remember(client,model,
                                        messages if effective_messages is None else effective_messages,value,tag)
                                return value
                            normal_send=super().achat_json
                            async def length_send(model,visible,**options):
                                effective=(outer._native_conversations.restore(client,model,visible,options.get("tag"))
                                           if ledger is not None else visible)
                                return await normal_send(model,effective,**options),effective
                            if scout_rewrite:
                                scout_models=[*outer.roles["explore"],*([outer.roles["fallback"]] if outer.roles["fallback"] else [])]
                                if model not in scout_models or enabled:
                                    raise ValueError("scout shortening requires its actual uncached explorer/fallback route")
                                value,effective=await outer._author_length_request(inner,scout_scope,model,messages,kwargs,
                                    length_send,ledger or getattr(client,"ledger",None),role="scout")
                                return finish(value,effective)
                            if author_rewrite:
                                author_models=[*outer.roles["explore"],*([outer.roles["fallback"]] if outer.roles["fallback"] else [])]
                                if model not in author_models or enabled:
                                    raise ValueError("author length rewrite requires its actual uncached explorer/fallback route")
                                value,effective=await outer._author_length_request(inner,author_scope,model,messages,kwargs,
                                    length_send,ledger or getattr(client,"ledger",None))
                                return finish(value,effective)
                            if enabled:
                                cached=cache.get(model,messages,kwargs)
                                if cached is not None:
                                    return finish(cached)
                            if outer.settings.llm.offline:
                                raise outer.modules["agent"].CacheMiss("native offline cache miss; no provider dispatch")
                            repairs=outer.json_repairs.get(model,0)
                            value=(await repair_native_json(source,client,model,messages,kwargs,
                                        super().achat_json,repairs) if repairs else
                                   await super().achat_json(model,messages,**kwargs))
                            value=finish(value)
                            if enabled:
                                cache.put(model,messages,kwargs,value)
                            return value
                        except ProviderContentFiltered as error:
                            raise outer.modules["agent"].ContentFiltered(str(error)) from error
                        except Exception as error:
                            controls=(outer.modules["agent"].ContentFiltered,outer.modules["agent"].CacheMiss)
                            if not isinstance(error,controls):
                                context.capture_error(error)
                            raise
                self._llm = Client(client,call_cap)
                self._gen = QuestionGen(
                    self._llm,self._con,*roles["programs"],probes=roles["probes"],
                    backtrans=roles["backtranslate"],rewriter=roles["rewrite"],
                )
                self._gen.schema = "\n".join(
                    table+"("+", ".join(c["name"]+":"+c["type"] for c in info["columns"])+")"
                    for table,info in sorted(source.verifier.tables.items())
                )
                self._gen.runner=NativeRunner(source,native_questions,self.capture_error,
                    prior_error=lambda:self.primary_error,settings=outer.settings.questions)
                self._incs = {source.case.number:source.case}
                self._solver_generators = None
                self.solver_insertion = solver_insertion
                self.native_profile=profile_name

            def capture_error(self,error):
                if self.primary_error is None:
                    self.primary_error=error

            @property
            def gen(self):
                if self._solver_generators is not None:
                    if not self._solver_generators:
                        raise ValueError("native solver requested an unconfigured extra trial")
                    return self._solver_generators.pop(0)
                return self._gen

            def other(self,model):
                fallback = self.roles["fallback"]
                return fallback if fallback and fallback!=model else None

            async def preflight(self,models):
                configured={v for value in self.roles.values()
                            for v in (value if isinstance(value,list) else [value]) if v}
                if set(models)-configured:
                    raise ValueError("native stage requested an unconfigured model route")

            async def inc(self,n,missing_ok=False):
                native_case_number(source,n)
                return source.case

            async def case(self,n):
                source.check_integrity()
                n=native_case_number(source,n)
                if source.incident_map is None:
                    raise ValueError("native tenant map adapter is not yet available; no fabricated incident")
                if n not in self._cases:
                    self._cases[n]=native_context.Case(
                        source.case,source.incident_map,source.tools(),
                        outer.modules["gates"].alert_text(source.con,source.case) if source.case.alerts else "",
                    )
                return self._cases[n]

            async def tenant(self):
                source.check_integrity()
                return source.tools()

            def llm_summary(self):
                hits=outer.teacher_cache.hits if outer.teacher_cache is not None else 0
                return (f"bounded native logical calls={self._llm.calls}/{self._llm.cap}; "
                        f"transport attempts separately metered; teacher cache hits={hits}")

        self.context = Context()

    def _tenant_author_notice(self,tools):
        if self.tenant_start_context_policy is None:
            return None
        self.source.check_integrity()
        start=self.source.start
        if self.source.case.number is not None or start.node not in tools.seeds:
            error=ValidationOperationalError({"error_kind":"environment","error_code":"native_tenant_start_binding",
                "primary_cause":"native tenant author tools lack the approved supplied start seed"})
            self.context.capture_error(error)
            raise error
        return {"role":"system","content":
            "TENANT HUNT START CONTRACT (scope clarification, not additional evidence).\n"
            "This is the configured supplied-IOC/hypothesis hunt; no incident is presumed. "
            "The native incident-centric wording and seed labels do not require inventing an incident. "
            "E3 remains unchanged: the chain's reached nodes must intersect the actual tool seeds below, "
            "including when start_artifact is hypothesis. Other map anchors are exploration options, "
            "not replacement relevance seeds. All grounding, depth, shortcut and other checks still apply.\n"+
            json.dumps({"policy":self.tenant_start_context_policy,"legitimate_start_context":start.context,
                "supplied_start_node":start.node,"actual_tool_seeds":sorted(tools.seeds)},sort_keys=True)}

    def _author_start_notice(self,tools):
        if self.source.start.kind=="file":
            return self._tenant_author_notice(tools)
        self.source.check_integrity()
        if self.source.scope.mode!="incident" or self.source.start.node not in tools.seeds:
            error=ValidationOperationalError({"error_kind":"environment","error_code":"native_public_alert_start_binding",
                "primary_cause":"native incident author tools lack the selected public alert start"})
            self.context.capture_error(error)
            raise error
        return {"role":"system","content":"INCIDENT PUBLIC ALERT START (public clue, not additional evidence).\n"+
            self.source.start.context+"\n"+
            "The selected linked public alert is a native alert graph seed. Its other public entities remain available. "
            "Do not invent an executable hash or filter the incident's native seed set. "
            "E3 remains unchanged: reached nodes must intersect the actual native tool seeds; all other native checks still apply.\n"+
            json.dumps(self.source.start.binding(),sort_keys=True)}

    async def _author_length_request(self,counter,scope,model,messages,kwargs,send,ledger,*,role="author"):
        state=scope["conversation"]
        scout=role=="scout"
        policy=SCOUT_LENGTH_REWRITE_POLICY if scout else AUTHOR_LENGTH_REWRITE_POLICY
        output_error=ScoutOutputLimit if scout else AuthorOutputLimit
        limit_error=ScoutLengthRewriteLimit if scout else AuthorLengthRewriteLimit
        turn=int(kwargs["tag"].rsplit(":",1)[1])
        budget=scope.get("revise_budget",scope["budget"]) if scout and ":rev:" in kwargs["tag"] else scope["budget"]
        phase="rev" if scout and ":rev:" in kwargs["tag"] else "main"
        if scope.get("phase","main")!=phase:
            scope.update(phase=phase,extra_turns=0)
        rewriting=False
        while True:
            if (turn+scope["extra_turns"]>budget+1 or counter.calls>=counter.cap
                    or ledger is not None and ledger.remaining_seconds<=0):
                raise limit_error("native "+role+" has no remaining original call/action/time allowance",state.get("origin"))
            visible=[dict(message) for message in messages]
            if state.get("feedback") is not None:
                index=state["feedback_index"]
                if len(visible)<index:
                    raise ValueError("native "+role+" lost its original length-rewrite context")
                visible.insert(index,dict(state["feedback"]))
            options={**kwargs,("capture_scout_output_limit" if scout else "capture_author_output_limit"):True}
            if rewriting:
                options["length_rewrite_of"]=state["trigger_request"]
            try:
                return await send(model,visible,**options)
            except output_error as error:
                state["origin"]=error.local_response_origin
                event={"policy":policy,"conversation":scope["key"],
                    "request_id":error.request_id,"input_sha256":error.input_sha256,
                    "response_sha256":json_digest(error.response),"output_limit":error.output_limit,
                    "visible_partial_output":error.partial_text,
                    "partial_text_is_quoted_diagnostic_NOT_completed_assistant_or_reasoning_replay":True,
                    "teacher_calls_used":counter.calls,"native_action_turn":turn,
                    "original_"+role+"_action_budget":budget}
                if state.get("rewrite_used"):
                    decision="one_"+role+"_length_rewrite_already_consumed"
                elif (turn+scope["extra_turns"]+1>budget+1 or counter.calls>=counter.cap
                        or ledger is not None and ledger.remaining_seconds<=0):
                    decision="no_remaining_original_call_action_or_time_allowance"
                else:
                    decision="request_one_shorter_completion"
                    state.update(rewrite_used=True,trigger_request=error.request_id,feedback_index=len(messages),
                        feedback=length_rewrite_feedback(error.partial_text,visible_label=role+" output (including commentary)"))
                    scope["extra_turns"]+=1
                    rewriting=True
                    event["feedback"]=state["feedback"]
                event["decision"]=decision
                state.setdefault("events",[]).append(event)
                if ledger is not None:
                    directory=self.source.root/"native-runs"/(role+"-length-rewrites")
                    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
                    publish(ledger,directory/(json_digest(scope["key"])+f"-{len(state['events'])}.json"),event)
                if decision!="request_one_shorter_completion":
                    raise limit_error("native "+role+" output remains incomplete: "+decision,error.local_response_origin) from error

    def own_teacher_task(self):
        task=asyncio.current_task()
        if task is not None:
            self._teacher_tasks.add(task)
        if self.context.primary_error is not None:
            raise self.context.primary_error

    async def drain_teachers(self,*,primary=None):
        current=asyncio.current_task()
        tasks=tuple(task for task in self._teacher_tasks if task is not current)
        primary=primary or self.context.primary_error or self.source.operational_error
        if primary is not None:
            for task in tasks:
                if not task.done():
                    task.cancel()
        if tasks:
            results=await asyncio.gather(*tasks,return_exceptions=True)
            for result in results:
                if (isinstance(result,BaseException) and result is not primary
                        and not isinstance(result,(asyncio.CancelledError,ProviderRequestCancelled))):
                    self.cleanup_errors.append({"owner":"native_teacher_task","type":type(result).__name__,
                                                "detail":str(result)[:500]})
                    if primary is not None:
                        primary.add_note("owned native teacher task failed while draining: "+type(result).__name__)
                    else:
                        self.context.capture_error(result)
        self._teacher_tasks.difference_update((*tasks,current))
        if primary is None and self.context.primary_error is not None:
            raise self.context.primary_error

    async def aclose(self,*,primary=None):
        try:
            await self.drain_teachers(primary=primary)
        finally:
            self.context._gen.runner.close()

    @asynccontextmanager
    async def activated(self):
        async with _SETTINGS_LOCK:
            module=self.modules["settings"]
            original=module._settings
            module._settings=self.settings
            validation=self.modules["stage_validate"]
            original_fingerprint=validation.source_fingerprint
            native_window=self.modules["plan"].window
            brainstorm=self.modules["brainstorm"]
            original_uncovered=brainstorm.uncovered
            original_scout=brainstorm.scout
            if self.scout_length_rewrite_policy is not None:
                async def bounded_scout(llm,model,tools,sid,focus,context,catalogue,budget=None,tag="",
                                        origin="alert_cluster",fallback=None,revise=None):
                    if llm is not self.context._llm:
                        return await original_scout(llm,model,tools,sid,focus,context,catalogue,
                            budget=budget,tag=tag,origin=origin,fallback=fallback,revise=revise)
                    key=f"scout:{tag}:{sid}"
                    scope={"pipeline":self,"key":key,"conversation":self._scout_conversations.setdefault(key,{}),
                        "budget":self.settings.explore.scout.budget if budget is None else budget,
                        "revise_budget":self.settings.explore.scout.revise_budget if revise is None else revise,
                        "extra_turns":0}
                    token=_SCOUT_LENGTH_SCOPE.set(scope)
                    try:
                        return await original_scout(llm,model,tools,sid,focus,context,catalogue,
                            budget=budget,tag=tag,origin=origin,fallback=fallback,revise=revise)
                    finally:
                        _SCOUT_LENGTH_SCOPE.reset(token)
                brainstorm.scout=bounded_scout
            agent=self.modules["agent"]
            original_explore=agent.explore
            explore_stage=self.modules["stage_explore"]
            original_run_slot=explore_stage.run_slot
            finite_panel=getattr(self.context.solver_insertion,"panel_admission",None) is not None
            if finite_panel:
                async def terminal_run_slot(context,case,slot,k,rnd,gates,budget=None,repairs=None,repair_budget=None):
                    if context is not self.context:
                        return await original_run_slot(context,case,slot,k,rnd,gates,budget,repairs,repair_budget)
                    scope={"context":context,"explorations":[],"attempts":[],"tools":None}
                    token=_NATIVE_SLOT_SCOPE.set(scope)
                    try:
                        return await original_run_slot(context,case,slot,k,rnd,gates,budget,repairs,repair_budget)
                    except _MeasuredNativeOutcome as terminal:
                        if not scope["explorations"] or scope["tools"] is None:
                            raise ValueError("measured terminal outcome lacks actual native author metadata") from terminal
                        last=scope["explorations"][-1]
                        item={"id":f"X{case.inc.number}-r{rnd}-{slot.id}","case":case.inc.number,
                            "slot":{key:value for key,value in vars(slot).items() if key!="card"},
                            "explorer":last.get("model") or context.explorers[k%len(context.explorers)],
                            "n_actions":sum(ex["n_actions"] for ex in scope["explorations"]),
                            **{key:value for key,value in terminal.item.items() if key!="attempts"},
                            "attempts":scope["attempts"],"tool_calls":[call["tool"] for call in scope["tools"].calls],
                            "explorer_notes":last.get("notes")}
                        directory=self.source.root/"native-runs"/"measured-terminals"
                        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
                        publish(self.source.ledger,directory/(item["secrl_frozen_revision"]+".json"),{
                            "policy":NATIVE_MEASURED_TERMINAL_POLICY,"item_id":item["id"],"native_status":item["status"],
                            "frozen":item["secrl_frozen_revision"],"native_verdict":item["secrl_native_verdict"],
                            "author_explorations":len(scope["explorations"]),"native_attempts":len(scope["attempts"]),
                            "native_gates_completed_before_terminal":True,"normal_finalize_export_grade_required":True,
                            "new_author_revision_CP_G1_or_second_panel_after_terminal":False})
                        return item
                    finally:
                        _NATIVE_SLOT_SCOPE.reset(token)
                explore_stage.run_slot=terminal_run_slot
            if (self.author_length_rewrite_policy is not None or finite_panel or self.tenant_start_context_policy is not None
                    or self.source.start.kind=="alert"):
                async def bounded_explore(llm,model,tools,slot,budget=None,temperature=None,tag="",msgs=None,
                                          feedback=None,fallback=None,extra_tools=None):
                    if llm is not self.context._llm:
                        return await original_explore(llm,model,tools,slot,budget=budget,temperature=temperature,
                            tag=tag,msgs=msgs,feedback=feedback,fallback=fallback,extra_tools=extra_tools)
                    actual_budget=self.settings.explore.agent.max_actions if budget is None else budget
                    key=tag.split(":fix",1)[0]+":"+slot.id
                    scope={"pipeline":self,"key":key,"conversation":self._author_conversations.setdefault(key,{}),
                           "budget":actual_budget,"extra_turns":0,
                           "start_notice":self._author_start_notice(tools)}
                    token=_AUTHOR_LENGTH_SCOPE.set(scope)
                    try:
                        result=await original_explore(llm,model,tools,slot,budget=budget,temperature=temperature,
                            tag=tag,msgs=msgs,feedback=feedback,fallback=fallback,extra_tools=extra_tools)
                        native_slot=_NATIVE_SLOT_SCOPE.get()
                        if native_slot is not None and native_slot["context"] is self.context:
                            native_slot["explorations"].append(result)
                            native_slot["tools"]=tools
                        return result
                    finally:
                        _AUTHOR_LENGTH_SCOPE.reset(token)
                agent.explore=bounded_explore
            def bound_uncovered(connection,*args,**kwargs):
                with self.source.trusted_uncovered_context(connection):
                    return original_uncovered(connection,*args,**kwargs)
            brainstorm.uncovered=bound_uncovered
            builder=self.modules["builder"]
            original_fetch_rows=builder.fetch_rows
            def bound_fetch_rows(connection,refs):
                try:
                    target=self._lookup_connection(connection)
                    self.source.check_integrity()
                except (ValueError,OSError,RuntimeError) as error:
                    self.context.capture_error(error)
                    raise
                guarded=_EvidenceLookupConnection(connection,refs,self.context.capture_error,source=self.source,target=target)
                scope=(target.trusted_statement_timeout(
                    self.source.bulk_engine.limits.timeout_ms,phase="native-evidence-lookup")
                    if isinstance(target,MeteredDuckDB) else nullcontext())
                with scope:
                    result=original_fetch_rows(guarded,refs)
                if guarded.failure is not None:
                    raise guarded.failure
                return result
            builder.fetch_rows=bound_fetch_rows
            windows=[]
            def bound_window(incident,*args,**kwargs):
                if incident is self.source.case and not args and not kwargs:
                    return self.source.window.start,self.source.window.end
                return native_window(incident,*args,**kwargs)
            for native_module in self.modules.values():
                for name,value in list(vars(native_module).items()):
                    if value is native_window:
                        windows.append((native_module,name))
                        setattr(native_module,name,bound_window)
            binding={"source":self.source.lease.identity.model_dump(mode="json"),
                     "scope":self.source.scope.model_dump(mode="json"),
                     "window":self.source.window.model_dump(mode="json"),"native_specs":sorted(self.source.spec_keys),
                     "graph_attribute_unavailability":self.source.graph_attribute_unavailability,
                     "scout_output_tokens":self.scout_output_tokens,
                     **({"legitimate_public_start":self.source.start.binding()} if self.source.start.kind=="alert" else {}),
                     **({"native_tenant_author_start_context":{"policy":self.tenant_start_context_policy,
                         "approved_start_sha256":json_digest({"node":self.source.start.node,
                                                            "context":self.source.start.context}),
                         "scope":"actual tenant explore-author only",
                         "E3":"unchanged actual tool-seed intersection; no incident fabricated"}}
                         if self.tenant_start_context_policy is not None else {}),
                     **({"native_scout_length_rewrite_policy":{"version":SCOUT_LENGTH_REWRITE_POLICY,
                         "maximum_per_conversation":1,"routes":"actual native scout/explorer+fallback",
                         "cap":"unchanged","budget":"inside original scout actions, teacher calls and work deadline",
                         "feedback":"neutral USER diagnostic only; no partial JSON/commentary acceptance"}}
                         if self.scout_length_rewrite_policy is not None else {}),
                     **({"native_author_output_policy":{"version":NATIVE_AUTHOR_COMPLETION_POLICY,
                         "role":"native explore-author","tag_prefix":"explore:","max_output_tokens":self.author_output_tokens,
                         "other_roles_and_students":"unchanged","incomplete_envelopes":"reject"}}
                         if self.author_output_tokens is not None else {}),
                     **({"native_author_length_rewrite_policy":{"version":AUTHOR_LENGTH_REWRITE_POLICY,
                         "maximum_per_path_conversation":1,"routes":"actual native explore-author/explorer+fallback",
                         "cap":"unchanged","budget":"inside original teacher calls, author action turns and work deadline",
                         "context":"persistent neutral USER diagnostic of actual visible partial output; no partial JSON acceptance"}}
                         if self.author_length_rewrite_policy is not None else {}),
                     **({"native_measured_terminal_policy":{"version":NATIVE_MEASURED_TERMINAL_POLICY,
                         "boundary":"after actual native check_final and matching sealed verdict/terminal schedule",
                         "prepanel_author_repairs":"unchanged","postpanel":"canonical terminal outcome then normal finalize/export/grade"}}
                         if finite_panel else {}),
                     "trusted_uncovered_timeout_ms":self.source.bulk_engine.limits.timeout_ms,
                     "native_sql_feedback_projection":NATIVE_SQL_FEEDBACK_POLICY,
                     "native_reference_policy":self.context._gen.runner.reference_policy,
                     "native_evidence_lookup_policy":{"version":"native-evidence-exact-record-v2",
                         "timeout_ms":self.source.bulk_engine.limits.timeout_ms,
                         "route":"owned cases.builder.fetch_rows; thin ordinal then exact public record values for unsanitized public views",
                         "sanitized_tables":"unchanged fail-closed native mem routing",
                         "errors":"operational_censor_not_missing_rows"},
                     "checkpoint_planner_policy":CHECKPOINT_PLANNER_POLICY,
                     "student_protocol":self.context.solver_insertion.protocol.model_dump(mode="json")
                         if self.context.solver_insertion is not None else None,
                     "native_g1_teacher_policy":{"version":"native-g1-two-fresh-v1" if self.g1_program_derivations==2
                         else "native-g1-single-v1","models":self.roles["programs"],
                         "derivations_per_model":self.g1_program_derivations,"SQL_tries_per_derivation":3,
                         "pair_rule":"(A1 OR A2) AND (B1 OR B2)" if self.g1_program_derivations==2 else "A1 AND B1"},
                     "teacher_operational_retries":(self.context._llm.client.retry_policy.model_dump(mode="json")
                         if hasattr(self.context._llm.client,"retry_policy") else None),
                     "teacher_cache_models":sorted(self.teacher_cache.models) if self.teacher_cache else [],
                     "native_compaction_history":NATIVE_COMPACTION_PREFIX_POLICY,
                     "json_repairs":self.json_repairs,
                     "approved_read_paths":sorted(str(path) for path in self.files.read_paths) if self.files else []}
            validation.source_fingerprint=lambda item,policy:original_fingerprint(item,[policy,binding])
            primary=None
            try:
                with native_file_scope(self.modules,self.files) if self.files is not None else nullcontext(), \
                     native_json_scope(self.modules,bool(self.json_repairs)):
                    try:
                        self.source.check_integrity()
                        yield self.context
                        if self.files is not None and self.files.error is not None:
                            self.context.capture_error(self.files.error)
                            raise self.files.error
                        if self.files is not None:
                            checkpoint=self.files.ledger.next_id("native-stage-checkpoint")
                            self.files.reserve(checkpoint,"native_stage_checkpoint",{})
                            self.files.ledger.settle(checkpoint,{})
                    except BaseException as error:
                        primary=self.context.primary_error or self.source.operational_error or error
                        raise
                    finally:
                        await self.drain_teachers(primary=primary)
            except BaseException as error:
                primary=self.context.primary_error
                if primary is None:
                    primary=self.source.operational_error
                if primary is None:
                    primary=error
                if primary is not None and primary is not error:
                    raise primary from error
                raise
            finally:
                try:
                    errors=[]
                    try:
                        await self.drain_teachers(primary=primary)
                    finally:
                        primary=primary or self.context.primary_error
                        for owner in (self.files,self.teacher_cache):
                            if owner is None:
                                continue
                            try:
                                owner.close()
                            except (OSError,ValueError,RuntimeError,sqlite3.Error) as cleanup:
                                errors.append(cleanup)
                    if errors:
                        if primary is not None:
                            raise OwnershipAcquisitionError(primary,owner=self,cleanup_proven=False,
                                owned_files_started=True,cleanup_error=errors[0]) from primary
                        raise errors[0]
                finally:
                    for native_module,name in reversed(windows):
                        setattr(native_module,name,native_window)
                    validation.source_fingerprint=original_fingerprint
                    brainstorm.uncovered=original_uncovered
                    brainstorm.scout=original_scout
                    builder.fetch_rows=original_fetch_rows
                    agent.explore=original_explore
                    explore_stage.run_slot=original_run_slot
                    module._settings=original

    def _require_graph(self):
        if not getattr(self.source,"native_complete",False):
            raise ValueError("native lifecycle needs complete applicable base/extra graph construction, not frontier hints")

    @contextmanager
    def _lead_check_tools(self):
        module=self.modules["brainstorm"]
        original=module.check_lead
        existing={id(handle) for handle in self.source._handles}
        def checked(tools,card):
            if (not isinstance(tools,BoundGraphTools) or tools.source is not self.source
                    or tools.native.cur is not tools._cursor):
                raise ValueError("native lead recheck requires its exact source-owned tools")
            owner=self._lookup_connection(tools._cursor)
            if (id(owner) in existing or owner is not tools._catalog.connection
                    or any(case.tools is tools for case in self.context._cases.values())):
                raise ValueError("native lead recheck requires a fresh owned tool fork")
            try:
                return original(tools,card)
            finally:
                owner.close()
        module.check_lead=checked
        try:
            yield
        finally:
            module.check_lead=original

    async def stage(self,command,args):
        self._require_graph()
        function=getattr(self.modules["pipeline"],"cmd_"+command.replace("-","_"),None)
        if function is None:
            raise ValueError(f"unknown native pipeline stage: {command}")
        async with self.activated() as context:
            if getattr(args,"run",None):
                if "/" in args.run or "\\" in args.run or args.run in (".",".."):
                    raise ValueError("native run name must stay inside its private configured output root")
                self.modules["pipeline"].cliargs.write_resolved(self.settings.paths.runs/args.run)
            with self._lead_check_tools() if command in ("check-leads","select") else nullcontext():
                result=await function(args,context)
            if self.source.operational_error is not None:
                context.capture_error(self.source.operational_error)
            if context.primary_error is not None:
                raise context.primary_error
            return result

    async def review_revision_gate(self, name: Literal["realism", "refute"], item: dict, state, *,
                                   expected: TypedAnswer):
        """Run an existing private native gate inside activated(), using the revision's typed answer."""
        with exact_review_display(self, name, item, expected, self.modules["questions"]):
            return await self.modules["gates"].GATES[name](self.context, item, state)

    async def check_final(self,final,slot,*,model,gates=None):
        self._require_graph()
        async with self.activated() as context:
            case=await context.case(self.source.case.number)
            result=await self.modules["gates"].check_final(
                context,case,case.tools.fork(),final,model,slot,
                gates if gates is not None else self.modules["gates"].profile(context.native_profile)[0],
            )
            result["case"]=self.source.case.number
            if self.source.operational_error is not None:
                context.capture_error(self.source.operational_error)
            if context.primary_error is not None:
                raise context.primary_error
            return result

    async def run_slot(self,slot,*,round_index=1,index=0,gates=None,budget=None,repairs=None):
        self._require_graph()
        async with self.activated() as context:
            case=await context.case(self.source.case.number)
            selected=gates if gates is not None else self.modules["gates"].profile(context.native_profile)[0]
            result=await self.modules["stage_explore"].run_slot(
                context,case,slot,index,round_index,selected,budget=budget,repairs=repairs,
            )
            if self.source.operational_error is not None:
                context.capture_error(self.source.operational_error)
            if context.primary_error is not None:
                raise context.primary_error
            return result

    async def revalidate(self,items,out):
        self._require_graph()
        async with self.activated() as context:
            result=await self.modules["stage_validate"].validate(context,deepcopy(items),
                self.modules["gates"].profile(context.native_profile)[0],out,"retained native candidate",
                keep_going=False,redo=True,parallel=1)
            if context.primary_error is not None:
                raise context.primary_error
            return result
