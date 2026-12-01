# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Private persistent lifetime resource reservations, not a capacity campaign or permission ledger."""

import hashlib
import json
import math
import sqlite3
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, model_serializer, model_validator

from ...snapshot.contracts import Contract, Text, fingerprint
from .artifacts import locked_run

CURRENT_SQL_ATTEMPT: ContextVar[str|None] = ContextVar("v2_sql_attempt",default=None)
STUDENT_SQL_EFFECT: ContextVar[str|None] = ContextVar("v2_student_sql_effect",default=None)
SQL_OPERATION_CONTEXT: ContextVar[dict[str,str|int|None]|None] = ContextVar("v2_sql_operation_context",default=None)
ModelAccountingPolicy = Literal["enforced","pipeline-testing"]
MODEL_ACCOUNTING_DIMENSIONS = frozenset({"input_tokens","output_tokens","total_tokens","spend_microusd"})
METADATA_ACCOUNTING_DIMENSIONS = frozenset({
    "bytes_read","bytes_written","ledger_transactions","publication_ops","sessions_opened","cleanup_ops"})


class RunLimits(Contract):
    version: Literal["secrl-v2-resources-v1"] = "secrl-v2-resources-v1"
    run_id: Text
    wall_seconds: Annotated[int,Field(gt=0)]
    cleanup_grace_seconds: Annotated[int,Field(gt=0)]
    max_concurrent_sessions: Annotated[int,Field(gt=0)]
    caps: dict[str,int]
    carried_liability_microusd: Annotated[int,Field(ge=0)] = 0
    model_accounting_policy: ModelAccountingPolicy = "enforced"
    resource_policy: Literal["bounded","metadata-accounting-only"] = "bounded"

    @model_serializer(mode="wrap")
    def historical_serialization(self,handler):
        result=handler(self)
        if not self.carried_liability_microusd:
            result.pop("carried_liability_microusd",None)
        if self.model_accounting_policy=="enforced":
            result.pop("model_accounting_policy",None)
        if self.resource_policy=="bounded":
            result.pop("resource_policy",None)
        return result

    def enforces(self,dimension):
        if self.resource_policy=="metadata-accounting-only":
            return dimension not in METADATA_ACCOUNTING_DIMENSIONS
        return self.model_accounting_policy=="enforced" or dimension not in MODEL_ACCOUNTING_DIMENSIONS

    def blocking_reservations(self,usage):
        return any(value["reserved"] for key,value in usage.items() if self.enforces(key))

    @model_validator(mode="after")
    def finite_caps(self):
        required={"model_requests","nonstudent_requests","student_requests","retries","input_tokens","output_tokens",
                  "total_tokens","spend_microusd","nonstudent_sql","student_sql","total_sql","sessions_opened",
                  "publication_ops","cleanup_ops","bytes_read","bytes_written","ledger_transactions"}
        if set(self.caps)!=required or any(type(value) is not int or value<0 for value in self.caps.values()):
            raise ValueError("all lifetime dimensions require explicit finite nonnegative integer caps")
        if self.resource_policy=="metadata-accounting-only":
            if any(value for key,value in self.caps.items() if key not in METADATA_ACCOUNTING_DIMENSIONS):
                raise ValueError("metadata accounting-only requires zero model, token, retry, spend and SQL allowances")
        elif self.enforces("spend_microusd") and self.carried_liability_microusd>self.caps["spend_microusd"]:
            raise ValueError("carried known plus outstanding liability exceeds the aggregate credit ceiling")
        return self


class ResourceExhausted(RuntimeError):
    pass


class LifetimeLedger:
    def __init__(self,path:Path,limits:RunLimits,*,clock=time.time,work_deadline=None):
        self.path,self.limits,self.clock=path.resolve(),RunLimits.model_validate_json(limits.model_dump_json()),clock
        self._started_at=clock()
        if work_deadline is not None and (type(work_deadline) not in (int,float) or not math.isfinite(work_deadline)):
            raise ValueError("absolute work deadline must be finite")
        self._work_deadline=work_deadline
        self._caps=dict(self.limits.caps)
        if self.limits.resource_policy!="metadata-accounting-only":
            self._caps["spend_microusd"]-=self.limits.carried_liability_microusd
        self._lock=threading.RLock()
        self._next_sequence=self._sequence_end=0
        self._closed=False
        self.path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
        self._ownership=locked_run(self.path.parent)
        self._ownership.__enter__()
        try:
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self):
        self.con=sqlite3.connect(self.path,timeout=30,isolation_level=None,check_same_thread=False)
        self.con.execute("PRAGMA synchronous=FULL")
        self.con.executescript("""
            CREATE TABLE IF NOT EXISTS run(id INTEGER PRIMARY KEY CHECK(id=1),binding TEXT NOT NULL,limits TEXT NOT NULL,
                started REAL NOT NULL,deadline REAL NOT NULL,last_seen REAL NOT NULL,state TEXT NOT NULL,sequence INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS usage(dimension TEXT PRIMARY KEY,spent INTEGER NOT NULL,reserved INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,kind TEXT NOT NULL,bounds TEXT NOT NULL,state TEXT NOT NULL,
                actual TEXT,detail TEXT,started REAL NOT NULL,finished REAL);
            CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,kind TEXT NOT NULL,state TEXT NOT NULL,detail TEXT);
        """)
        now=self.clock()
        binding=(fingerprint(self.limits) if self._work_deadline is None else hashlib.sha256(json.dumps(
            {"limits":self.limits.model_dump(mode="json"),"work_deadline":self._work_deadline},
            sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest())
        row=self.con.execute("SELECT binding FROM run WHERE id=1").fetchone()
        if row is None:
            self.con.execute("BEGIN IMMEDIATE")
            try:
                deadline=self._started_at+self.limits.wall_seconds
                if self._work_deadline is not None:
                    deadline=min(deadline,self._work_deadline)
                self.con.execute("INSERT INTO run VALUES(1,?,?,?,?,?,'active',0)",
                                 (binding,self.limits.model_dump_json(),self._started_at,deadline,now))
                self.con.executemany("INSERT INTO usage VALUES(?,0,0)",[(key,) for key in self._caps])
                self.con.execute("UPDATE usage SET spent=1 WHERE dimension='ledger_transactions'")
                self.con.execute("COMMIT")
            except BaseException:
                self.con.execute("ROLLBACK")
                raise
        elif row[0]!=binding:
            raise ValueError("resource limits/run binding changed; do not silently enlarge an existing run")
        else:
            with self._transaction(accounting=True):
                if (self.con.execute("SELECT 1 FROM operations WHERE state IN ('reserved','unknown','escrow') LIMIT 1").fetchone()
                        and not self._snapshot(self.con,self.limits,self.clock)["provider_holds_only"]):
                    self.con.execute("UPDATE run SET state='blocked' WHERE id=1")

    @contextmanager
    def _transaction(self,*,cleanup=False,accounting=False,prepaid=False):
        with self._lock:
            self.con.execute("BEGIN IMMEDIATE")
            saved=False
            try:
                deadline,last_seen,state=self.con.execute("SELECT deadline,last_seen,state FROM run WHERE id=1").fetchone()
                now=self.clock()
                used,held=self.con.execute("SELECT spent,reserved FROM usage WHERE dimension='ledger_transactions'").fetchone()
                transaction_limit=self.limits.enforces("ledger_transactions")
                if transaction_limit and not accounting and used+held+(0 if prepaid else 1)>self._caps["ledger_transactions"]:
                    raise ResourceExhausted("persistent resource transaction limit exhausted")
                self.con.execute("UPDATE usage SET spent=spent+1 WHERE dimension='ledger_transactions'")
                self.con.execute("UPDATE run SET last_seen=? WHERE id=1",(max(now,last_seen),))
                if now<last_seen or now>deadline or transaction_limit and used+1>self._caps["ledger_transactions"]:
                    self.con.execute("UPDATE run SET state='blocked' WHERE id=1")
                self.con.execute("SAVEPOINT effect")
                saved=True
                if not accounting:
                    if now<last_seen:
                        raise ResourceExhausted("run clock moved backwards; resource ownership is unresolved")
                    end=deadline+(self.limits.cleanup_grace_seconds if cleanup else 0)
                    if now>end or state!="active" and not cleanup:
                        raise ResourceExhausted("total run deadline or unresolved run state prevents new work")
                yield
                self.con.execute("RELEASE effect")
                self.con.execute("COMMIT")
            except BaseException:
                if saved:
                    self.con.execute("ROLLBACK TO effect")
                    self.con.execute("RELEASE effect")
                    self.con.execute("COMMIT")
                else:
                    self.con.execute("ROLLBACK")
                raise

    def reserve(self,operation_id,kind,bounds,*,student_trial=None,session_id=None,parent_attempt=None,cleanup=False):
        if not operation_id or set(bounds)-self._caps.keys() or "ledger_transactions" in bounds or any(
            type(value) is not int or value<0 for value in bounds.values()
        ):
            raise ValueError("invalid explicit resource reservation")
        if self.limits.resource_policy=="metadata-accounting-only" and (
                kind=="model" or kind.startswith(("model:","student_sql","student_statement","nonstudent_sql"))
                or student_trial is not None or parent_attempt is not None):
            raise ResourceExhausted("metadata accounting-only cannot dispatch model or SQL work")
        if cleanup and (kind!="publication" or set(bounds)-{"publication_ops","bytes_read","bytes_written"}):
            raise ValueError("only bounded publication may enter the cleanup window without session escrow")
        with self._transaction(cleanup=cleanup):
            if self.con.execute("SELECT 1 FROM operations WHERE id=?",(operation_id,)).fetchone():
                raise ResourceExhausted("operation already exists; uncertain or completed work cannot be dispatched again")
            if student_trial is not None:
                count=self.con.execute("SELECT COUNT(*) FROM operations WHERE kind=?",("student_sql:"+student_trial,)).fetchone()[0]
                if count>=25:
                    raise ResourceExhausted("the scheduled model trial already issued25 SQL attempts")
            if parent_attempt is not None:
                parent=self.con.execute("SELECT kind,state FROM operations WHERE id=?",(parent_attempt,)).fetchone()
                if parent is None or not parent[0].startswith("student_sql:") or parent[1]!="complete":
                    raise ValueError("student statement lacks its exact already charged model SQL attempt")
                if self.con.execute("SELECT 1 FROM operations WHERE kind=?",("student_statement:"+parent_attempt,)).fetchone():
                    raise ResourceExhausted("one model SQL attempt cannot dispatch a second SQL statement")
            reservations=[(operation_id,kind,{**bounds,"ledger_transactions":1},"reserved")]
            if session_id is not None:
                active=self.con.execute("SELECT COUNT(*) FROM sessions WHERE state!='closed'").fetchone()[0]
                if active>=self.limits.max_concurrent_sessions:
                    raise ResourceExhausted("concurrent session ownership cap exhausted")
                reservations.append(("session-cleanup:"+session_id,"session_cleanup",
                                     {"cleanup_ops":1,"ledger_transactions":2},"escrow"))
                self.con.execute("INSERT INTO sessions VALUES(?,?,'acquiring',NULL)",(session_id,kind))
            combined={}
            for _,_,charges,_ in reservations:
                for key,value in charges.items():
                    combined[key]=combined.get(key,0)+value
            for key,amount in combined.items():
                spent,reserved=self.con.execute("SELECT spent,reserved FROM usage WHERE dimension=?",(key,)).fetchone()
                if self.limits.enforces(key) and spent+reserved+amount>self._caps[key]:
                    raise ResourceExhausted(f"lifetime {key} cap exhausted before dispatch")
            for identity,category,charges,state in reservations:
                self.con.execute("INSERT INTO operations VALUES(?,?,?,?,NULL,NULL,?,NULL)",
                                 (identity,category,json.dumps(charges,sort_keys=True),state,self.clock()))
            for key,amount in combined.items():
                self.con.execute("UPDATE usage SET reserved=reserved+? WHERE dimension=?",(amount,key))

    def settle(self,operation_id,actual,*,detail=None,failed=False,session=None,block=False):
        violation=False
        with self._transaction(accounting=True):
            row=self.con.execute("SELECT bounds,state FROM operations WHERE id=?",(operation_id,)).fetchone()
            if row is None or row[1]!="reserved":
                raise ValueError("settlement requires the original outstanding operation")
            bounds=json.loads(row[0])
            if "ledger_transactions" in actual or set(actual)-bounds.keys() or any(type(v) is not int or v<0 for v in actual.values()):
                raise ValueError("invalid actual resource usage")
            actual={**actual,"ledger_transactions":1}
            for key,bound in bounds.items():
                value=actual.get(key,0)
                violation|=(self.limits.enforces(key) or
                            self.limits.resource_policy=="metadata-accounting-only") and value>bound
                self.con.execute("UPDATE usage SET reserved=reserved-?,spent=spent+? WHERE dimension=?",
                                 (bound,0 if key=="ledger_transactions" else value,key))
                spent=self.con.execute("SELECT spent FROM usage WHERE dimension=?",(key,)).fetchone()[0]
                violation|=self.limits.enforces(key) and spent>self._caps[key]
            self.con.execute("UPDATE operations SET state=?,actual=?,detail=?,finished=? WHERE id=?",
                             ("overspent" if violation else "failed" if failed else "complete",
                              json.dumps(actual,sort_keys=True),json.dumps(detail or {},sort_keys=True),self.clock(),operation_id))
            if violation or block:
                self.con.execute("UPDATE run SET state='blocked' WHERE id=1")
            if session is not None:
                identity,state=session
                row=self.con.execute("SELECT state FROM sessions WHERE id=?",(identity,)).fetchone()
                if row is None or row[0]=="closed" or state not in ("open","closed","unknown"):
                    raise ValueError("session transition requires its active retained owner")
                self.con.execute("UPDATE sessions SET state=?,detail=? WHERE id=?",(state,json.dumps(detail or {}),identity))
                if state=="unknown":
                    self.con.execute("UPDATE run SET state='blocked' WHERE id=1")
        if violation:
            raise ResourceExhausted("actual usage exceeded a reservation; actual charges retained and run blocked")

    def unknown(self,operation_id,detail,*,known=None,partial=None,allow_provider_continuation=False):
        with self._transaction(accounting=True):
            row=self.con.execute("SELECT bounds,state,kind FROM operations WHERE id=?",(operation_id,)).fetchone()
            if row is None or row[1]!="reserved":
                raise ValueError("unknown work must retain its outstanding original reservation")
            bounds=json.loads(row[0])
            known={} if known is None else known
            partial={} if partial is None else partial
            student_422=(row[2]=="model:student" and
                         detail.get("provider_422_policy")=="same-context-unclassified-http422-once-v1"
                         and detail.get("provider_422_unclassified") is True)
            role_counter="student_requests" if student_422 else "nonstudent_requests"
            if allow_provider_continuation and (
                row[2]!="model:nonstudent" and not student_422
                or partial or set(known)!={"model_requests",role_counter,"retries"}
                or known.get("model_requests")!=1 or known.get(role_counter)!=1
                or known.get("retries") not in (0,1) or detail.get("provider_transient") is not True
                or detail.get("worker_joined") is not True
            ):
                raise ValueError("only a joined transient nonstudent or approved HTTP422 student failure permits funded continuation")
            if allow_provider_continuation:
                detail={**detail,"provider_hold_continuation":True}
            actual={**known,**partial}
            if (set(known)&set(partial) or "ledger_transactions" in actual or set(actual)-bounds.keys() or any(
                type(value) is not int or value<0 for value in actual.values()
            )
            ):
                raise ValueError("invalid known portion of an uncertain resource settlement")
            overruns={key:{"reserved":bounds[key],"actual":value} for key,value in actual.items()
                      if self.limits.enforces(key) and value>bounds[key]}
            if overruns:
                detail={**detail,"known_usage_overruns":overruns}
            for key,value in known.items():
                self.con.execute("UPDATE usage SET spent=spent+?,reserved=reserved-? WHERE dimension=?",(value,bounds[key],key))
                bounds[key]=0
            for key,value in partial.items():
                charged=min(value,bounds[key])
                self.con.execute("UPDATE usage SET spent=spent+?,reserved=reserved-? WHERE dimension=?",(value,charged,key))
                bounds[key]-=charged
            self.con.execute("UPDATE usage SET reserved=reserved-? WHERE dimension='ledger_transactions'",(bounds["ledger_transactions"],))
            bounds["ledger_transactions"]=0
            self.con.execute("UPDATE operations SET state='unknown',bounds=?,actual=?,detail=? WHERE id=?",
                             (json.dumps(bounds,sort_keys=True),json.dumps(actual),json.dumps(detail),operation_id))
            if not allow_provider_continuation or overruns:
                self.con.execute("UPDATE run SET state='blocked' WHERE id=1")

    def next_id(self,kind,*,cleanup=False):
        if cleanup and kind!="publication":
            raise ValueError("only publication IDs may be allocated in the cleanup window")
        with self._lock:
            if cleanup or self._next_sequence==self._sequence_end:
                # Persist a never-reused ID range; every actual effect still requires its own reservation.
                width=1 if cleanup else 256
                with self._transaction(cleanup=cleanup):
                    number=self.con.execute("SELECT sequence FROM run WHERE id=1").fetchone()[0]
                    self.con.execute("UPDATE run SET sequence=sequence+? WHERE id=1",(width,))
                if cleanup:
                    return f"{kind}:{number}"
                self._next_sequence,self._sequence_end=number,number+width
            number=self._next_sequence
            self._next_sequence+=1
            return f"{kind}:{number}"

    def before_sql(self,operation_id,*,student_trial=None):
        if student_trial is not None:
            kind="student_sql:"+student_trial
            bounds={"student_sql":1,"total_sql":1}
        else:
            kind="nonstudent_sql"
            bounds={"nonstudent_sql":1,"total_sql":1}
        self.reserve(operation_id,kind,bounds,student_trial=student_trial)
        return bounds

    def record_student_attempt(self,trial_id):
        identity=self.next_id("student-attempt")
        charges=self.before_sql(identity,student_trial=trial_id)
        self.settle(identity,charges)
        return identity

    def reserve_student_statement(self,identity,parent):
        self.reserve(identity,"student_statement:"+parent,{},parent_attempt=parent)

    def session_opening(self,session_id,kind):
        self.reserve("session-open:"+session_id,kind,{"sessions_opened":1},session_id=session_id)

    def session_opened(self,session_id):
        self.settle("session-open:"+session_id,{"sessions_opened":1},session=(session_id,"open"))

    def session_acquisition_failed(self,session_id,*,error,cleanup_proven,owned_files_started):
        with self._transaction(accounting=True):
            opening=self.con.execute("SELECT bounds,state FROM operations WHERE id=?",("session-open:"+session_id,)).fetchone()
            cleanup=self.con.execute("SELECT bounds,state FROM operations WHERE id=?",("session-cleanup:"+session_id,)).fetchone()
            if opening is None or opening[1]!="reserved" or cleanup is None or cleanup[1]!="escrow":
                raise ValueError("failed acquisition must resolve its original opening and cleanup escrow")
            bounds=json.loads(opening[0])
            self.con.execute("UPDATE usage SET spent=spent+1,reserved=reserved-1 WHERE dimension='sessions_opened'")
            self.con.execute("UPDATE usage SET reserved=reserved-? WHERE dimension='ledger_transactions'",(bounds["ledger_transactions"],))
            detail={**error,"acquisition_failed":True,"cleanup_proven":cleanup_proven,"owned_files_started":owned_files_started,
                    "session_count_basis":"acquisition attempt, not a successfully constructed lease"}
            self.con.execute("UPDATE operations SET state=?,actual=?,detail=?,finished=? WHERE id=?",
                ("failed" if cleanup_proven else "unknown",json.dumps({"sessions_opened":1,"ledger_transactions":1}),
                 json.dumps(detail),self.clock(),"session-open:"+session_id))
            self.con.execute("UPDATE sessions SET state=?,detail=? WHERE id=?",
                             ("closed" if cleanup_proven else "unknown",json.dumps(detail),session_id))
            if cleanup_proven:
                held=json.loads(cleanup[0])
                actual=int(owned_files_started)
                self.con.execute("UPDATE usage SET reserved=reserved-?,spent=spent+? WHERE dimension='cleanup_ops'",
                                 (held["cleanup_ops"],actual))
                self.con.execute("UPDATE usage SET reserved=reserved-? WHERE dimension='ledger_transactions'",
                                 (held["ledger_transactions"],))
                self.con.execute("UPDATE operations SET state=?,actual=?,detail=?,finished=? WHERE id=?",
                    ("complete" if actual else "released",json.dumps({"cleanup_ops":actual,"ledger_transactions":0}),
                     json.dumps(detail),self.clock(),"session-cleanup:"+session_id))
            else:
                if owned_files_started:
                    held=json.loads(cleanup[0])
                    self.con.execute("UPDATE usage SET reserved=reserved-?,spent=spent+1 WHERE dimension='cleanup_ops'",
                                     (held["cleanup_ops"],))
                    self.con.execute("UPDATE usage SET reserved=reserved-? WHERE dimension='ledger_transactions'",
                                     (held["ledger_transactions"],))
                    self.con.execute("UPDATE operations SET state='unknown',actual=?,detail=?,finished=? WHERE id=?",
                        (json.dumps({"cleanup_ops":1,"ledger_transactions":0}),json.dumps(detail),self.clock(),
                         "session-cleanup:"+session_id))
                self.con.execute("UPDATE run SET state='blocked' WHERE id=1")

    def start_cleanup(self,session_id):
        identity="session-cleanup:"+session_id
        with self._transaction(accounting=True,prepaid=True):
            row=self.con.execute("SELECT bounds,state FROM operations WHERE id=?",(identity,)).fetchone()
            if row is None or row[1]!="escrow":
                raise ResourceExhausted("cleanup requires its original unused session escrow")
            bounds=json.loads(row[0])
            bounds["ledger_transactions"]-=1
            self.con.execute("UPDATE usage SET reserved=reserved-1 WHERE dimension='ledger_transactions'")
            self.con.execute("UPDATE operations SET state='reserved',bounds=? WHERE id=?",
                             (json.dumps(bounds,sort_keys=True),identity))
        return identity

    def session_closed(self,session_id,*,error=None):
        self.settle("session-cleanup:"+session_id,{"cleanup_ops":1},detail={"error":error},failed=error is not None,
                    session=(session_id,"unknown" if error else "closed"))

    def publication_digest(self,path):
        with self._lock:
            rows=self.con.execute(
                "SELECT detail FROM operations WHERE kind='publication' AND state='complete' "
                "AND json_extract(detail,'$.path')=? ORDER BY finished DESC",(str(path.resolve()),)
            ).fetchall()
        digests={json.loads(row[0]).get("payload_sha256") for row in rows}
        if not digests or None in digests or len(digests)!=1:
            raise ValueError("archive lacks one consistent completed publication receipt")
        return digests.pop()

    @property
    def remaining_seconds(self):
        with self._lock:
            deadline=self.con.execute("SELECT deadline FROM run WHERE id=1").fetchone()[0]
        return max(0.0,deadline-self.clock())

    def snapshot(self):
        with self._lock:
            return self._snapshot(self.con,self.limits,self.clock)

    @staticmethod
    def _snapshot(con,limits,clock):
        started,deadline,state=con.execute("SELECT started,deadline,state FROM run WHERE id=1").fetchone()
        usage={key:{"spent":spent,"reserved":reserved} for key,spent,reserved in con.execute("SELECT * FROM usage")}
        operations=con.execute("SELECT id,kind,state FROM operations ORDER BY started,id").fetchall()
        sessions=con.execute("SELECT id,kind,state,detail FROM sessions ORDER BY id").fetchall()
        now=clock()
        pending=con.execute("SELECT id,kind,state,bounds,detail FROM operations "
                            "WHERE state IN ('reserved','unknown','escrow')").fetchall()
        provider_only=bool(pending) and all(
            (kind=="model:nonstudent" or kind=="model:student"
             and json.loads(detail or "{}").get("provider_422_policy")=="same-context-unclassified-http422-once-v1"
             and json.loads(detail or "{}").get("provider_422_unclassified") is True) and status=="unknown"
            and json.loads(detail or "{}").get("provider_hold_continuation") is True
            for _,kind,status,_,detail in pending)
        outstanding={key:sum(json.loads(bounds).get(key,0) for _,_,_,bounds,_ in pending)
                     for key in usage}
        provider_only=provider_only and all(outstanding[key]==value["reserved"] for key,value in usage.items())
        return {
            "limits":limits.model_dump(mode="json"),
            "state":state if now<=deadline else "blocked",
            "recorded_state":state,
            "total_elapsed_seconds":now-started,
            "work_deadline_epoch":deadline,
            "durable_deadline_epoch":deadline+limits.cleanup_grace_seconds,
            "within_total_time_bound":now<=deadline+limits.cleanup_grace_seconds,
            "usage":usage,"operations":operations,"sessions":sessions,
            "provider_holds_only":provider_only,
            "credit_liability":{"carried":limits.carried_liability_microusd,
                                "current_known":usage["spend_microusd"]["spent"],
                                "current_outstanding":usage["spend_microusd"]["reserved"],
                                "aggregate":limits.carried_liability_microusd+usage["spend_microusd"]["spent"]+
                                            usage["spend_microusd"]["reserved"],
                                "ceiling":limits.caps["spend_microusd"]},
            "remaining_seconds":max(0.0,deadline-now),
        }

    @classmethod
    def readonly_snapshot(cls,path,*,clock=time.time):
        con=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            limits=RunLimits.model_validate_json(con.execute("SELECT limits FROM run WHERE id=1").fetchone()[0])
            return cls._snapshot(con,limits,clock)
        finally:
            con.close()

    def close(self):
        if not self._closed:
            self._closed=True
            try:
                if hasattr(self,"con"):
                    self.con.close()
            finally:
                self._ownership.__exit__(None,None,None)
