# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Blind25-attempt trials. Source/format/support failures are not manufactured difficulty."""

import asyncio
import hashlib
import json
import math
import time
from dataclasses import dataclass
from typing import Literal, Protocol

import duckdb
from pydantic import ValidationError

from ...snapshot.contracts import TaskRecord, TypedAnswer, fingerprint
from ...snapshot.query import PublicQueryEngine, QueryFailure, QueryLimits
from ...evidence.scoring import compare_typed_answers
from ..protocol import (
    CapturedQuery,
    EvaluationProtocol,
    TrialPlan,
    TrialResult,
    initial_student_context,
    json_digest,
    schedule,
)
from ..runtime.budget import CURRENT_SQL_ATTEMPT, STUDENT_SQL_EFFECT, ResourceExhausted
from ..source.lifecycle import CatalogOwnership, SourceIdentity


class JsonClient(Protocol):
    async def achat_json(self, model: str, messages: list[dict], **kwargs) -> dict: ...


@dataclass(frozen=True)
class SQLFeedback:
    rows: tuple[tuple, ...] = ()
    columns: tuple[str, ...] = ()
    error: str | None = None
    error_kind: str | None = None
    error_code: str | None = None
    source: SourceIdentity | None = None
    engine: Literal["duckdb", "mysql"] | None = None


def agent_query_failure(error:QueryFailure) -> bool:
    return (
        error.code.startswith("sql_") or error.code in {
            "row_limit","byte_limit","query_size","nonfinite_result","unsupported_result_type",
        } or type(error.__cause__).__name__ in ("BinderException","ConversionException","ParserException")
    )


class SQLPort(Protocol):
    async def query(self, sql: str, *, timeout_seconds: float | None = None) -> SQLFeedback:
        """Honor the remaining trial bound and join cancelled work before returning."""
        ...


class SQLQueryCancelled(asyncio.CancelledError):
    def __init__(self, diagnostics: tuple[str, ...]):
        self.diagnostics = diagnostics
        super().__init__("; ".join(("SQL cancelled; worker joined.", *diagnostics)))


class TrialExecutionCancelled(asyncio.CancelledError):
    def __init__(self, result: TrialResult):
        self.result = result
        super().__init__(result.error)


class SecRLSQLPort:
    def __init__(self, engine: PublicQueryEngine, *, source=None,trial_id=None):
        self.engine = engine
        self.trial_id=trial_id
        self.source = self._catalog = None
        self._bound_engine = self._bound_connection = None
        self._bound_source = self._bound_policy = None
        if source is not None:
            self.bind_source(source)

    def bind_source(self, source):
        source.check()
        catalog = CatalogOwnership(self.engine.connection, bind_search_path=True)
        if (catalog.signature != source.public_catalog.signature
                or self.engine.serving_view_id != source.identity.serving_view_id):
            raise ValueError("SQL capture session does not own the bound exact public source")
        self.source, self._catalog = source, catalog
        self._bound_engine, self._bound_connection = self.engine, self.engine.connection
        self._bound_source = source
        self._bound_policy = (self.engine.engine,self.engine.tables,self.engine.limits,self.engine.serving_view_id)

    def _check_source(self):
        if self._bound_engine is not None:
            if (self.source is not self._bound_source or self.engine is not self._bound_engine
                    or self.engine.connection is not self._bound_connection or self._catalog.connection is not self._bound_connection):
                raise ValueError("SQL capture engine/connection ownership changed after source binding")
            if (self.engine.engine,self.engine.tables,self.engine.limits,self.engine.serving_view_id) != self._bound_policy:
                raise ValueError("SQL capture source/query policy changed after binding")
            self.source.check()
            self._catalog.check()

    def close(self):
        if self.trial_id is not None:
            self._bound_connection.close()
            self.trial_id=None

    def _agent_query_failure(self,error):
        return agent_query_failure(error)

    async def query(self, sql, *, timeout_seconds=None):
        self._check_source()
        engine = self._bound_engine if self.source is not None else self.engine
        connection = self._bound_connection if self.source is not None else engine.connection
        if engine.engine != "duckdb":
            return SQLFeedback(error="V2 cancellable SQL currently supports owned DuckDB only; native MySQL remains unqualified.",
                               error_kind="environment")
        if timeout_seconds is not None and (not math.isfinite(timeout_seconds) or timeout_seconds <= 0):
            return SQLFeedback(error="No remaining trial SQL time; no query dispatched.", error_kind="wall_limit")
        started = time.monotonic()
        timeout_ms = engine.limits.timeout_ms
        if timeout_seconds is not None:
            timeout_ms = min(timeout_ms, max(1, math.floor(timeout_seconds * 1000)))
        bounded = engine.with_limits(
            QueryLimits(max_rows=engine.limits.max_rows,max_bytes=engine.limits.max_bytes,timeout_ms=timeout_ms)
        )
        def execute():
            token=STUDENT_SQL_EFFECT.set(CURRENT_SQL_ATTEMPT.get())
            try:
                return bounded.execute(sql)
            finally:
                STUDENT_SQL_EFFECT.reset(token)
        worker = asyncio.create_task(asyncio.to_thread(execute))
        try:
            protected = asyncio.shield(worker)
            result = await protected if timeout_seconds is None else await asyncio.wait_for(protected, timeout_seconds)
            if timeout_seconds is not None and time.monotonic()-started >= timeout_seconds:
                return SQLFeedback(error="SQL completed after the remaining trial bound.", error_kind="wall_limit")
            self._check_source()
            return SQLFeedback(rows=result.rows, columns=result.columns, source=self.source.identity if self.source else None,
                               engine=engine.engine)
        except (asyncio.TimeoutError, asyncio.CancelledError) as stop:
            errors, cancelled = [], isinstance(stop, asyncio.CancelledError)
            try:
                connection.interrupt()
            except (duckdb.Error, OSError, RuntimeError) as error:
                errors.append(f"SQL interrupt failed: {type(error).__name__}: {error}")
            # A cancelled asyncio waiter is not evidence that the underlying synchronous query stopped.
            while not worker.done():
                try:
                    await asyncio.shield(worker)
                except asyncio.CancelledError:
                    cancelled = True
                except (QueryFailure, OSError, RuntimeError):
                    break
            try:
                worker.result()
            except (QueryFailure, OSError, RuntimeError) as error:
                errors.append(f"{type(error).__name__}: {error}")
            if cancelled:
                raise SQLQueryCancelled(tuple(errors)) from stop
            return SQLFeedback(error="; ".join(["Trial SQL wall limit reached; worker joined.", *errors]), error_kind="wall_limit")
        except QueryFailure as error:
            if timeout_seconds is not None and (
                time.monotonic()-started >= timeout_seconds
                or timeout_ms < engine.limits.timeout_ms and isinstance(error.__cause__, duckdb.InterruptException)
            ):
                return SQLFeedback(error=f"{error}; remaining trial SQL deadline reached.", error_kind="wall_limit")
            # Invalid syntax/columns are normal agent feedback; unknown backend failures are unmeasured.
            return SQLFeedback(error=str(error), error_kind="agent" if self._agent_query_failure(error) else "environment",
                               error_code=error.code)


async def run_trial(task: TaskRecord, protocol: EvaluationProtocol, plan: TrialPlan,
                    llm: JsonClient, sql: SQLPort, *, solver_system: str, event_sink=None,resource_ledger=None) -> TrialResult:
    if plan not in schedule(fingerprint(task), protocol):
        raise ValueError("trial does not belong to this exact public/private task and protocol")
    public = task.public_task().model_dump(mode="json")
    messages = [{"role": "system", "content": initial_student_context(protocol,solver_system.replace("{budget}", "25") + (
        '\nSQL replies include columns/rows. Retrieve source _record_id plus source fields when supporting a finding. '
        'You may record {"finding":{"answer":{"format":{...},"value":...},"citations":[{"table":"...","record_id":"..."}]}} '
        'as an explicit intermediate finding; no private checkpoint IDs are required. '
        'Final submission may include "citations" alongside "answer". Findings/submission are not SQL attempts.'
    ))},
                {"role": "user", "content": json.dumps(public)}]
    start = time.monotonic()
    deadline = start+protocol.wall_limit_seconds if protocol.wall_limit_seconds is not None else None
    trace, captures, attempts, turns = [], [], 0, 0
    attempt_id=None

    def count_attempt():
        nonlocal attempts,attempt_id
        attempt_id=resource_ledger.record_student_attempt(plan.trial_id) if resource_ledger is not None else None
        attempts+=1

    def emit(kind, payload):
        if event_sink is not None:
            event_sink(json.loads(json.dumps({"kind":kind, **payload}, allow_nan=False)))

    def finish(status, correct=None, *, answer=None, submission=None, error=None, formatting=None):
        now = time.monotonic()
        if deadline is not None and now >= deadline:
            error = "; ".join(part for part in (error, f"Trial wall limit reached after {status}.") if part)
            status, correct = "wall_limit", None
        result = TrialResult(
            plan=plan, status=status, semantic_correct=correct, sql_attempts=attempts, model_turns=turns,
            answer=answer, submission=submission, error=error, format_compliance=formatting, trace=tuple(trace),
            captures=tuple(captures), elapsed_seconds=now-start,
        )
        returned_at = time.monotonic()
        if deadline is not None and returned_at >= deadline and result.status != "wall_limit":
            result = result.model_copy(update={
                "status": "wall_limit", "semantic_correct": None, "elapsed_seconds": returned_at-start,
                "error": "; ".join(part for part in (error, f"Trial wall limit reached after {status}.") if part),
            })
        emit("terminal", {"result":result.model_dump(mode="json")})
        return result

    transport_binding=getattr(llm,"transport_fingerprint",None)
    if resource_ledger is not None:
        from ..runtime.io import MeteredDuckDB
        if not isinstance(sql,SecRLSQLPort) or not isinstance(sql.engine.connection,MeteredDuckDB) or sql.engine.connection.ledger is not resource_ledger:
            return finish("environment_error",error="trial resource ledger does not own its metered SQL session")
        if sql.trial_id is not None and sql.trial_id!=plan.trial_id:
            return finish("environment_error",error="metered student SQL session belongs to another scheduled trial")
        if transport_binding is not None and (
            plan.model.settings.get("transport_fingerprint")!=transport_binding
            or getattr(llm,"transport_role",None)!="student" or getattr(llm,"ledger",None) is not resource_ledger
        ):
            return finish("environment_error",error="scheduled trial changes its exact provider transport/role/resource binding")
    while turns < protocol.max_model_turns:
        if deadline is not None and time.monotonic()>=deadline:
            return finish("wall_limit", error="original trial wall limit reached; no capability label")
        turns += 1
        emit("model_request", {"turn":turns, "model":plan.model.model_dump(mode="json"), "messages":messages})
        try:
            request=llm.achat_json(plan.model.model_id,messages,use_cache=False,tag=plan.trial_id,**plan.model.settings,
                                   max_tokens=protocol.output_token_limit)
            response=(await request if deadline is None else await asyncio.wait_for(
                request,timeout=min(protocol.model_timeout_seconds,deadline-time.monotonic())))
        except (OSError, RuntimeError, ValueError, asyncio.TimeoutError) as error:
            return finish("api_error", error=f"{type(error).__name__}: {error}")
        except asyncio.CancelledError as error:
            raise TrialExecutionCancelled(finish("cancelled", error=f"{type(error).__name__}: {error}")) from error
        emit("model_response", {"turn":turns, "response":response})
        if not isinstance(response, dict) or response.get("cached_answer") is True:
            return finish("unmeasured", error="non-object or cached-answer repeat is not an independent trial")
        messages.append({"role": "assistant", "content": json.dumps(response)})
        if "sql" in response and ("answer" in response or "finding" in response):
            if attempts ==25:
                return finish("complete", False, error="completed valid budget exhaustion at25 SQL attempts")
            try:
                count_attempt()
            except ResourceExhausted as error:
                return finish("unmeasured",error=str(error))
            trace.append({"attempt":attempts,"step":turns-1,"sql":response["sql"],"error":"SQL and final submission must be separate actions",
                          "error_kind":"agent","rows":[]})
            emit("sql_result", trace[-1])
            messages.append({"role":"user","content":json.dumps({
                "error":"Choose either SQL or final submission, not both.","SQL_attempts_remaining":25-attempts,
            })})
            continue
        if "finding" in response:
            trace.append({"kind":"finding", "step":turns-1, "finding":response["finding"]})
            emit("finding", trace[-1])
            messages.append({"role":"user","content":'Finding recorded; continue or submit your final answer.'})
            continue
        if "answer" in response:
            try:
                submitted = TypedAnswer.model_validate_json(json.dumps({
                    "format": task.private_gold.final.expected.format.model_dump(mode="json"), "value": response["answer"],
                }))
            except ValidationError:
                return finish("interface_unresolved", answer=response["answer"], submission=response, formatting=False,
                              error="finding cannot be assessed independently of invalid answer serialization")
            try:
                correct = compare_typed_answers(task.private_gold.final.expected, submitted)
            except (TypeError, ValueError) as error:
                return finish("grader_error", answer=response["answer"], submission=response, error=str(error))
            return finish("complete", correct, answer=response["answer"], submission=response, formatting=True)
        if "sql" in response:
            if attempts == 25:
                return finish("complete", False, error="completed valid budget exhaustion at25 SQL attempts")
            try:
                count_attempt()
            except ResourceExhausted as error:
                return finish("unmeasured",error=str(error))
            query = response["sql"]
            if not isinstance(query, str) or not query.strip():
                feedback = SQLFeedback(error="SQL must be a nonempty string", error_kind="agent")
            else:
                remaining = deadline-time.monotonic() if deadline is not None else None
                if remaining is not None and remaining <= 0:
                    feedback = SQLFeedback(error="Trial deadline reached before SQL dispatch.", error_kind="wall_limit")
                else:
                    try:
                        emit("sql_request", {"attempt":attempts, "step":turns-1, "query":query})
                        token=CURRENT_SQL_ATTEMPT.set(attempt_id)
                        try:
                            feedback = await sql.query(query, timeout_seconds=remaining)
                        finally:
                            CURRENT_SQL_ATTEMPT.reset(token)
                    except (OSError, RuntimeError, ValueError) as error:
                        feedback = SQLFeedback(error=f"{type(error).__name__}: {error}", error_kind="environment")
                    except asyncio.CancelledError as error:
                        trace.append({"attempt":attempts, "step":turns-1, "sql":query,
                                      "error":str(error), "error_kind":"cancelled", "columns":[], "rows":[]})
                        emit("sql_result", trace[-1])
                        raise TrialExecutionCancelled(finish("cancelled", error=f"{type(error).__name__}: {error}")) from error
            event = {"attempt": attempts, "step":turns-1, "sql": query, "error": feedback.error,
                     "error_kind": feedback.error_kind, "error_code":feedback.error_code,
                     "columns":list(feedback.columns), "rows":[list(row) for row in feedback.rows]}
            if feedback.error is None and feedback.source is not None and feedback.engine is not None:
                capture = CapturedQuery(
                    step=turns-1, attempt=attempts, query=query, columns=feedback.columns, rows=feedback.rows,
                    source=feedback.source, engine=feedback.engine, query_sha256=hashlib.sha256(query.encode()).hexdigest(),
                    result_sha256=json_digest({"columns":feedback.columns, "rows":feedback.rows}),
                )
                captures.append(capture)
                event["capture_fingerprint"] = fingerprint(capture)
            trace.append(event)
            emit("sql_result", event)
            if feedback.error_kind == "environment":
                return finish("environment_error", error=feedback.error)
            if feedback.error_kind == "wall_limit":
                return finish("wall_limit", error=feedback.error)
            messages.append({"role": "user", "content": json.dumps({
                "columns":feedback.columns, "rows": feedback.rows, "error": feedback.error, "SQL_attempts_remaining":25-attempts,
            })})
        else:
            trace.append({"nonSQL_turn": turns, "invalid_action": response})
            messages.append({"role": "user", "content": 'Return {"sql": "..."} or submit {"answer": ...}.'})
    return finish("turn_limit", error="turn cap reached; unused SQL allowance cannot become a hard/nonsolve label")


async def run_panel(task, protocol, client_for_trial, sql_for_trial, *, solver_system,resource_ledger=None):
    """Schedule every trial before running any; fresh caller-provided model/SQL sessions per trial."""
    plans = schedule(fingerprint(task), protocol)
    results = []
    for plan in plans:
        try:
            client, sql = client_for_trial(plan), sql_for_trial(plan)
        except (OSError, RuntimeError, ValueError) as error:
            results.append(TrialResult(
                plan=plan, status="environment_error", semantic_correct=None, sql_attempts=0, model_turns=0,
                error=f"trial-session construction failed: {type(error).__name__}: {error}", elapsed_seconds=0.0,
            ))
            continue
        results.append(await run_trial(task, protocol, plan, client, sql, solver_system=solver_system,resource_ledger=resource_ledger))
    return tuple(results)
