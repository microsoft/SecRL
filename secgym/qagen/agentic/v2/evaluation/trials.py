# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""One actual native solver stage with frozen checkpoints and nine isolated captured trials."""

import asyncio
import inspect
import json
import sqlite3
import time
from dataclasses import dataclass, field

from ...snapshot.query import QueryResult
from ..gateway.failures import (
    ProviderContentFiltered,
    ProviderPolicyRefusal,
    ProviderUnclassified422,
    StudentOutputLimit,
)
from ..gateway.framing import length_rewrite_feedback
from ..gateway.spec import NATIVE_MODEL_TIMING_POLICY, STUDENT_FRAMING_POLICY
from ..generation.validation import ValidationOperationalError
from ..protocol import (
    NATIVE_FRAMING_PROTOCOL_VERSIONS,
    PROVIDER_422_POLICY,
    STUDENT_LENGTH_REWRITE_POLICY,
    TrialPlan,
    TrialResult,
    initial_student_context,
    json_digest,
    profile,
    schedule,
)
from ..runtime.budget import CURRENT_SQL_ATTEMPT
from ..runtime.io import publish
from .checkpoints import (
    GROUNDED_CP_POLICY,
    CheckpointScoringPolicy,
    FrozenQuestion,
    answer_matches,
    canonical_native_question,
    check_scoring_policy,
    generate_checkpoints,
    grade_checkpoints,
    native_protocol_bindings,
)


async def _value(value):
    return await value if inspect.isawaitable(value) else value


class _StudentTrialLimit(RuntimeError):
    def __init__(self,status,detail):
        self.status=status
        super().__init__(detail)


@dataclass
class _Trial:
    plan: TrialPlan
    turns: int = 0
    attempts: int = 0
    observations: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    checkpoint_errors: list = field(default_factory=list)
    output: dict | None = None
    error: str | None = None
    client: object = None
    port: object = None
    started: float | None = None
    entered: bool = False
    closed: bool = False
    ended: float | None = None
    close_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    visible_results: dict = field(default_factory=dict)
    cleanup_attempted: bool = False
    port_closed: bool = False
    client_closed: bool = False
    cleanup_errors: list = field(default_factory=list)
    cleanup_primary: BaseException | None = None
    primary_error: BaseException | None = None
    permit_released: bool = False
    registered: bool = False
    sql_pending: bool = False
    sql_operation: str | None = None
    length_feedback: dict | None = None
    length_feedback_index: int | None = None
    length_events: list = field(default_factory=list)
    provider_retry_events: list = field(default_factory=list)
    limit_status: str | None = None


class NativeSolverStage:
    def __init__(self,source,protocol,client_for_trial,port_for_trial,*,checkpoint_model,
                 checkpoint_actions=8,max_checkpoints=4,publish=None,panel_admission=None,protected_questions=(),
                 retained_frozen_only=None,checkpoint_scoring_policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY,
                 question_admission=None):
        check_scoring_policy(checkpoint_scoring_policy)
        self.checkpoint_scoring_policy=checkpoint_scoring_policy
        self.source,self.protocol=source,protocol
        self.client_for_trial,self.port_for_trial=client_for_trial,port_for_trial
        self.checkpoint_model=checkpoint_model
        self.checkpoint_actions,self.max_checkpoints=checkpoint_actions,max_checkpoints
        self.publish=publish
        self.panel_admission=panel_admission
        self.protected_questions=tuple(protected_questions)
        self.question_admission=question_admission
        self.retained_frozen_only=retained_frozen_only
        self.ledger=getattr(source,"ledger",None)
        if self.ledger is not None and publish is not None:
            raise ValueError("accounted native trials own their immutable lifetime-ledger publication")
        if self.ledger is not None and any(not model.settings.get("transport_fingerprint") for model in protocol.models):
            raise ValueError("accounted native trials require frozen effective transport fingerprints for every model")
        self.revisions=[]
        self.permit=asyncio.Semaphore(1)
        self.abort=None
        self.abort_event=asyncio.Event()
        self.tasks=set()
        self.cleanup_tasks=[]
        self.schedule_started=self.ledger is None

    def _publish(self,path,value):
        path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
        publish(self.ledger,path,value)

    def seal_native_outcome(self,context,item,gates):
        if self.ledger is None or not item.get("secrl_frozen_revision"):
            return
        from .replay import NativeVerdict, checked_frozen
        identity=item["secrl_frozen_revision"]
        if hasattr(self,"active") and self.active["frozen"].identity==identity:
            frozen=self.active["frozen"]
            root=self.artifacts
        else:
            frozen,root=checked_frozen(self.source,self.protocol,identity)
        question=canonical_native_question(self.source,item)
        if question!=frozen.question:
            raise ValueError("native final verdict changed the frozen question/gold")
        selected=context._secrl_modules["gates"].profile(context.native_profile)[0]
        verdict=NativeVerdict(
            frozen_fingerprint=identity,question=question,native_status=item["status"],
            profile_name=context.native_profile,requested_gates=tuple(gates),complete_profile=list(gates)==selected,
            validation=item.get("validation",{}),native_tier=item.get("tier"),
            raw_solvers=tuple(item.get("solvers") or ()))
        data=verdict.model_dump(mode="json")
        digest=json_digest(data)
        self._publish(root/f"native-verdict-{digest}.json",data)
        item["secrl_native_verdict"]=digest
        if hasattr(self,"active") and self.active["frozen"].identity==identity:
            self.active["native_verdict_id"]=digest
            self.active["native_verdict_question_sha256"]=json_digest(question)

    def terminal_native_outcome(self,context,item):
        if self.panel_admission is None or self.ledger is None or not hasattr(self,"active"):
            return False
        active=self.active
        if (item.get("secrl_frozen_revision")!=active["frozen"].identity
                or not item.get("secrl_native_verdict")
                or item["secrl_native_verdict"]!=active.get("native_verdict_id")):
            return False
        if (len(active["trials"])!=9 or any(not row["ownership"]["closed"] or row["ownership"]["cleanup_errors"]
                                           for row in active["trials"])
                or json_digest(canonical_native_question(self.source,item))!=active["native_verdict_question_sha256"]):
            raise ValueError("measured terminal outcome lacks its complete terminal schedule or matching canonical native verdict")
        return True

    def reuse(self,context,item):
        identity=item.get("secrl_frozen_revision")
        if self.ledger is None or identity is None:
            return False
        question=canonical_native_question(self.source,item)
        from .replay import load_native_evaluation
        evaluation=load_native_evaluation(self.source,self.protocol,identity,verdict_id=item.get("secrl_native_verdict"),
                                         scoring_policy=self.checkpoint_scoring_policy)
        if self.retained_frozen_only is not None and (
                identity!=self.retained_frozen_only or question!=evaluation.frozen.question):
            raise ValidationOperationalError({"error_kind":"native_trial","error_code":"retained_revision_changed",
                "primary_cause":"complete-panel recovery cannot change the measured question/gold/rubric"})
        if question!=evaluation.frozen.question:
            item["secrl_parent_frozen_revision"]=identity
            item.pop("secrl_frozen_revision",None)
            item.pop("secrl_native_verdict",None)
            item.pop("secrl_checkpoint_status",None)
            return False
        if any(trial["result"].status!="complete" for trial in evaluation.trials) or evaluation.verdict is None:
            raise ValidationOperationalError({"error_kind":"native_trial","error_code":"retained_unmeasured",
                                             "primary_cause":"retained solver schedule is not a complete native measurement"})
        solvers=list(evaluation.verdict.raw_solvers)
        expected=[plan.model.model_id for plan in schedule(identity,self.protocol)]
        if len(solvers)!=9 or [solver.get("model") for solver in solvers]!=expected:
            raise ValueError("retained native solver outputs do not match the nine model routes")
        item["solvers"]=solvers
        item["tier"]=evaluation.verdict.native_tier
        if context._secrl_modules["gates"].is_record(item):
            item["field_solve_rate"]={key:sum(bool(solver["fields"].get(key)) for solver in solvers)/9
                                      for key in item["answer"]["value"]}
        self.active={"frozen":evaluation.frozen,"checkpoint_validation":evaluation.checkpoint_validation,
                     "trials":evaluation.trials,"raw_native_solvers":solvers}
        self.revisions.append(self.active)
        self.artifacts=self.source.root/"native-runs"/"secrl-evaluations"/identity
        self.schedule_started=False
        return True

    async def prepare(self,context,item,state):
        if self.retained_frozen_only is not None:
            raise ValidationOperationalError({"error_kind":"native_trial","error_code":"retained_no_student_dispatch",
                "primary_cause":"complete-panel recovery cannot prepare or dispatch a new student schedule"})
        if any(t.cleanup_attempted and not t.closed for t in getattr(self,"trials",[])):
            raise RuntimeError("native trial ownership remains uncertain; no new revision dispatch")
        self.context=context
        if canonical_native_question(self.source,item) in self.protected_questions:
            raise ValidationOperationalError({"error_kind":"native_trial","error_code":"protected_measured_question",
                "primary_cause":"a previously measured question cannot be redispatched under a new rubric/protocol"})
        if self.question_admission is not None:
            await _value(self.question_admission(canonical_native_question(self.source,item)))
        self.schedule_started=self.ledger is None
        if self.ledger is not None:
            pending={"status":"pending_checkpoint_generation_not_qualification","item":item,
                "source":self.source.lease.identity.model_dump(mode="json"),
                "scope":self.source.scope.model_dump(mode="json"),"window":self.source.window.model_dump(mode="json"),
                "protocol":native_protocol_bindings(self.protocol),"native_profile":context.native_profile,
                "checkpoint_model":self.checkpoint_model,"checkpoint_actions":self.checkpoint_actions}
            self._publish(self.source.root/"native-runs"/"secrl-pending-checkpoints"/
                          json_digest(pending)/"candidate.json",pending)
        checkpoints,validation=await generate_checkpoints(
            context,item,state,model=self.checkpoint_model,actions=self.checkpoint_actions,
            max_checkpoints=self.max_checkpoints,
            scoring_policy=self.checkpoint_scoring_policy,
        )
        question=canonical_native_question(self.source,item)
        frozen=FrozenQuestion(question=question,checkpoints=checkpoints,checkpoint_status=validation["status"],
                              source=self.source.lease.identity.model_dump(mode="json"),
                              protocol=native_protocol_bindings(self.protocol),
                              scope=self.source.scope,window=self.source.window)
        if any(revision["frozen"].identity==frozen.identity for revision in self.revisions):
            raise RuntimeError("this exact frozen revision already has a retained solver attempt; do not repeat or overwrite it")
        if self.panel_admission is not None:
            await _value(self.panel_admission(self,frozen))
        self.active={"frozen":frozen,"checkpoint_validation":validation,"trials":[],"raw_native_solvers":None}
        self.revisions.append(self.active)
        self.trials=[_Trial(plan) for plan in schedule(frozen.identity,self.protocol)]
        expected=[trial.plan.model.model_id for trial in self.trials]
        if context.roles["solvers"]!=expected:
            raise ValueError("native solver routes must equal the exact nine scheduled model IDs")
        if self.publish is not None:
            self.publish("frozen-"+frozen.identity+".json",frozen.model_dump(mode="json"))
            self.publish("checkpoints-"+frozen.identity+".json",validation)
        if self.ledger is not None:
            self.artifacts=self.source.root/"native-runs"/"secrl-evaluations"/frozen.identity
            operation="native-solver-schedule:"+frozen.identity
            self.ledger.reserve(operation,"native_solver_schedule",{})
            self.ledger.settle(operation,{})
            self.schedule_started=True
            self._publish(self.artifacts/"frozen.json",frozen)
            self._publish(self.artifacts/"checkpoints.json",validation)
        item["secrl_frozen_revision"]=frozen.identity
        item["secrl_checkpoint_status"]=validation["status"]
        self.abort=None
        self.abort_event.clear()

    def _abort(self,trial,error):
        trial.primary_error=trial.primary_error or error
        trial.error=trial.error or f"{type(error).__name__}: {error}"
        self.abort=self.abort or trial.error
        self.abort_event.set()
        if hasattr(self,"context"):
            self.context.capture_error(trial.primary_error)

    async def _enter(self,trial):
        if trial.entered:
            return
        if not trial.registered:
            task=asyncio.current_task()
            self.tasks.add(task)
            task.add_done_callback(lambda _:self.cleanup_tasks.append(
                asyncio.create_task(self._close(trial,primary=trial.primary_error))))
            trial.registered=True
        if self.abort_event.is_set():
            raise RuntimeError("trial not dispatched after an earlier operational failure: "+str(self.abort))
        acquire=asyncio.create_task(self.permit.acquire())
        aborted=asyncio.create_task(self.abort_event.wait())
        try:
            done,_=await asyncio.wait((acquire,aborted),return_when=asyncio.FIRST_COMPLETED)
            if aborted in done:
                if acquire.done() and not acquire.cancelled() and acquire.result():
                    self.permit.release()
                raise RuntimeError("trial not dispatched after an earlier operational failure: "+str(self.abort))
            await acquire
        finally:
            for task in (acquire,aborted):
                if not task.done():
                    task.cancel()
            await asyncio.gather(acquire,aborted,return_exceptions=True)
        trial.entered=True
        trial.started=time.monotonic()
        if self.abort is not None:
            raise RuntimeError("trial not dispatched after an earlier operational failure: "+self.abort)
        trial.client=await _value(self.client_for_trial(trial.plan))
        if self.ledger is not None:
            from ..gateway.client import MeteredJSONClient
            if not isinstance(trial.client,MeteredJSONClient) or trial.client.ledger is not self.ledger or trial.client.spec.role!="student":
                raise ValueError("native independent trial requires its own same-ledger metered student client")
            spec=trial.client.spec
            if (spec.generation.max_completion_tokens!=self.protocol.output_token_limit
                    or spec.generation.timeout_seconds>self.protocol.model_timeout_seconds):
                raise ValueError("native student transport output/timeout differs from the frozen protocol")
            if self.protocol.wall_limit_seconds is None and spec.model_timing_policy!=NATIVE_MODEL_TIMING_POLICY:
                raise ValueError("a native SDK-only trial requires its explicit transport timing binding")
            expected=trial.plan.model.settings.get("transport_fingerprint")
            if expected is not None and expected!=trial.client.transport_fingerprint:
                raise ValueError("native student transport differs from its frozen model binding")
            policy=STUDENT_FRAMING_POLICY if self.protocol.version in NATIVE_FRAMING_PROTOCOL_VERSIONS else None
            if spec.student_output_policy!=policy:
                raise ValueError("native student framing differs from its frozen protocol")
            if spec.provider_422_policy!=self.protocol.student_provider_422_policy:
                raise ValueError("native student HTTP422 policy differs from its frozen protocol")
            if spec.provider_400_refusal_policy!=self.protocol.student_provider_400_refusal_policy:
                raise ValueError("native student HTTP400 refusal policy differs from its frozen protocol")

    async def _close(self,trial,*,primary=None):
        async with trial.close_lock:
            if trial.cleanup_attempted:
                if trial.cleanup_primary is not None and primary is None:
                    raise trial.cleanup_primary
                return
            trial.cleanup_attempted=True
            for owner,resource in (("port",trial.port),("client",trial.client)):
                try:
                    if resource is not None:
                        close=getattr(resource,"aclose",None) or getattr(resource,"close",None)
                        if close is None:
                            raise RuntimeError(f"native trial {owner} has no ownership-close contract")
                        await _value(close())
                    setattr(trial,owner+"_closed",True)
                except BaseException as error:
                    # Cleanup must attempt independent owners even after cancellation/failure, then surface every error.
                    trial.cleanup_errors.append({"owner":owner,"type":type(error).__name__,"detail":str(error)})
                    trial.cleanup_primary=trial.cleanup_primary or error
                    self._abort(trial,primary or error)
            trial.closed=trial.port_closed and trial.client_closed
            trial.ended=time.monotonic()
            if trial.closed and trial.entered and not trial.permit_released:
                self.permit.release()
                trial.permit_released=True
            if trial.cleanup_primary is not None and primary is None:
                raise trial.cleanup_primary

    async def close(self,*,primary=None):
        pending=[task for task in self.tasks if not task.done()]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending,return_exceptions=True)
        errors=[]
        for trial in getattr(self,"trials",[]):
            try:
                await self._close(trial,primary=primary or trial.primary_error)
            except BaseException as error:
                errors.append(error)
        if self.cleanup_tasks:
            results=await asyncio.gather(*self.cleanup_tasks,return_exceptions=True)
            errors.extend(result for result in results if isinstance(result,BaseException))
        if self.schedule_started and hasattr(self,"active") and not self.active["trials"]:
            try:
                self._retain_trials(self.context,self.active["frozen"].question["answer"])
            except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                errors.append(error)
        if errors and primary is not None:
            for error in errors:
                primary.add_note(f"Native trial cleanup/retention: {type(error).__name__}: {error}")
        if errors and primary is None:
            raise errors[0]

    def _messages(self,trial,messages):
        visible=[dict(message) for message in messages]
        visible[0]["content"]+=(
            "\nYou may optionally record source-backed intermediate findings as findings:[{answer,citations:"
            "[{table,record_id}]}]. No hidden checkpoint identifiers or goals are supplied."
        )
        visible[0]["content"]=initial_student_context(self.protocol,visible[0]["content"])
        positions=[index for index,message in enumerate(visible)
                   if message.get("role")=="user" and str(message.get("content","")).startswith("RESULT")]
        if len(positions)!=len(trial.observations):
            raise ValueError("native result history differs from its captured source observations")
        for attempt,(index,observation) in enumerate(zip(positions,trial.observations),1):
            if index not in trial.visible_results:
                header=visible[index]["content"].split("\n",1)[0]
                trial.visible_results[index]={**visible[index],"content":header+" COMPLETE BOUNDED JSON:\n"+json.dumps({
                    "columns":observation["columns"],"rows":observation["rows"],"error":observation["error"],
                    "sql_attempts_used":attempt,"sql_attempts_remaining":self.protocol.sql_attempt_limit-attempt,
                })}
            visible[index]=dict(trial.visible_results[index])
        if trial.length_feedback is not None:
            if trial.length_feedback_index is None or len(visible)<trial.length_feedback_index:
                raise ValueError("native student history lost the original length-rewrite context")
            visible.insert(trial.length_feedback_index,dict(trial.length_feedback))
        return visible

    async def _student_request(self,trial,model,messages,kwargs):
        enabled=self.protocol.student_length_rewrite_policy==STUDENT_LENGTH_REWRITE_POLICY
        def admit_422_retry(retry):
            maximum=min(self.protocol.max_model_turns,self.protocol.sql_attempt_limit+2) if enabled else self.protocol.max_model_turns
            remaining=(self.protocol.wall_limit_seconds-(time.monotonic()-trial.started)
                       if self.protocol.wall_limit_seconds is not None else None)
            status=("wall_limit" if remaining is not None and remaining<=0 else
                    "turn_limit" if trial.turns>=maximum else None)
            event={"policy":PROVIDER_422_POLICY,"retry_of":retry["request_id"],
                   "input_sha256":retry["input_sha256"],"original_effective_turn_limit":maximum,
                   "actual_model_turns_used":trial.turns,"decision":"denied_"+status if status else "retry_identical_context"}
            if status is None:
                trial.turns+=1
                event["actual_model_turns_used"]=trial.turns
            trial.provider_retry_events.append(event)
            if self.ledger is not None:
                self._publish(self.artifacts/trial.plan.trial_id/f"provider-422-retry-{len(trial.provider_retry_events)}.json",event)
            if status is not None:
                raise _StudentTrialLimit(status,"HTTP422 retry has no remaining original trial turn/time budget")
        while True:
            remaining=(self.protocol.wall_limit_seconds-(time.monotonic()-trial.started)
                       if self.protocol.wall_limit_seconds is not None else None)
            maximum=min(self.protocol.max_model_turns,self.protocol.sql_attempt_limit+2)
            if enabled and (trial.turns>=maximum or remaining is not None and remaining<=0):
                raise _StudentTrialLimit("wall_limit" if remaining is not None and remaining<=0 else "turn_limit",
                    "student length-rewrite policy has no remaining original trial time/turn budget")
            trial.turns+=1
            if trial.turns>self.protocol.max_model_turns or remaining is not None and remaining<=0:
                raise TimeoutError("native trial finite turn/time bound exhausted")
            options={**kwargs,**trial.plan.model.settings,"max_tokens":self.protocol.output_token_limit,
                     "use_cache":False,"retries":0}
            if self.protocol.student_provider_422_policy==PROVIDER_422_POLICY:
                options["provider_422_retry_admission"]=admit_422_retry
            if enabled:
                options["capture_output_limit"]=True
                if trial.length_feedback is not None:
                    options["length_rewrite_of"]=trial.length_events[0]["request_id"]
            try:
                request=trial.client.achat_json(model,self._messages(trial,messages),**options)
                return (await request if remaining is None else
                        await asyncio.wait_for(request,timeout=min(remaining,self.protocol.model_timeout_seconds)))
            except StudentOutputLimit as error:
                if not enabled:
                    raise
                remaining=(self.protocol.wall_limit_seconds-(time.monotonic()-trial.started)
                           if self.protocol.wall_limit_seconds is not None else None)
                event={"policy":STUDENT_LENGTH_REWRITE_POLICY,"request_id":error.request_id,
                    "input_sha256":error.input_sha256,"response_sha256":json_digest(error.response),
                    "output_limit":error.output_limit,"partial_visible_final_text":error.partial_text,
                    "partial_text_is_quoted_diagnostic_NOT_parsed_JSON_or_completed_assistant_history":True,
                    "actual_model_turns_used":trial.turns,"original_effective_turn_limit":maximum}
                if trial.length_feedback is not None:
                    status="output_limit"
                    event["decision"]="one_length_rewrite_already_consumed"
                elif remaining is not None and remaining<=0 or trial.turns>=maximum:
                    status="wall_limit" if remaining is not None and remaining<=0 else "turn_limit"
                    event["decision"]="no_remaining_original_trial_budget"
                else:
                    status=None
                    event["decision"]="request_one_shorter_completion"
                    trial.length_feedback_index=len(messages)
                    trial.length_feedback=length_rewrite_feedback(error.partial_text)
                    event["feedback"]=trial.length_feedback
                trial.length_events.append(event)
                if self.ledger is not None:
                    self._publish(self.artifacts/trial.plan.trial_id/f"length-rewrite-{len(trial.length_events)}.json",event)
                if status is not None:
                    raise _StudentTrialLimit(status,"student output remained unmeasured: "+event["decision"]) from error

    def generators(self,context):
        stage=self
        output=[]
        for trial in self.trials:
            class Client:
                def __init__(self,trial):
                    self.trial=trial
                async def achat_json(self,model,messages,**kwargs):
                    trial=self.trial
                    try:
                        await stage._enter(trial)
                        if model!=trial.plan.model.model_id:
                            raise ValueError("native solver changed its exact scheduled model")
                        result=await stage._student_request(trial,model,messages,kwargs)
                        if not isinstance(result,dict):
                            raise ValueError("native solver response must be a JSON object")
                        if "sql" in result:
                            trial.attempts+=1
                            if trial.attempts>stage.protocol.sql_attempt_limit:
                                raise RuntimeError("native trial issued more than25 SQL attempts")
                            trial.sql_operation=stage.ledger.record_student_attempt(trial.plan.trial_id) if stage.ledger is not None else None
                            trial.sql_pending=True
                        findings=result.get("findings",[])
                        if not isinstance(findings,list):
                            trial.checkpoint_errors.append("optional findings were not a list")
                            findings=[]
                        for finding in findings:
                            if (not isinstance(finding,dict) or "answer" not in finding or
                                    stage.checkpoint_scoring_policy==GROUNDED_CP_POLICY
                                    and not isinstance(finding.get("citations"),list)):
                                trial.checkpoint_errors.append("optional finding was malformed")
                                continue
                            trial.findings.append((trial.turns,dict(finding)))
                        if "answer" in result:
                            trial.output=dict(result)
                            await stage._close(trial)
                        return result
                    except _StudentTrialLimit as error:
                        trial.limit_status=error.status
                        trial.error=f"{type(error).__name__}: {error}"
                        await stage._close(trial)
                        raise
                    except (ValueError,OSError,RuntimeError,asyncio.TimeoutError) as error:
                        stage._abort(trial,error)
                        await stage._close(trial,primary=error)
                        raise
                    except asyncio.CancelledError as error:
                        stage._abort(trial,error)
                        await stage._close(trial,primary=error)
                        raise
            class Runner:
                def __init__(self,trial):
                    self.trial=trial
                async def arun(self,sql):
                    try:
                        return await self._query(sql)
                    except (ValueError,OSError,RuntimeError,asyncio.TimeoutError) as error:
                        stage._abort(self.trial,error)
                        await stage._close(self.trial,primary=error)
                        raise
                    except asyncio.CancelledError as error:
                        stage._abort(self.trial,error)
                        await stage._close(self.trial,primary=error)
                        raise
                async def _query(self,sql):
                    trial=self.trial
                    if not trial.sql_pending:
                        raise RuntimeError("native SQL dispatch lacks its model-issued attempt")
                    trial.sql_pending=False
                    if trial.port is None:
                        trial.port=await _value(stage.port_for_trial(trial.plan))
                        if stage.ledger is not None and getattr(trial.port.engine.connection,"ledger",None) is not stage.ledger:
                            raise ValueError("native student SQL requires its own same-ledger source connection")
                    remaining=(stage.protocol.wall_limit_seconds-(time.monotonic()-trial.started)
                               if stage.protocol.wall_limit_seconds is not None else None)
                    token=CURRENT_SQL_ATTEMPT.set(trial.sql_operation)
                    try:
                        feedback=await trial.port.query(sql,timeout_seconds=remaining)
                    finally:
                        CURRENT_SQL_ATTEMPT.reset(token)
                    if feedback.error and feedback.error_kind!="agent":
                        raise ValidationOperationalError({"error_kind":feedback.error_kind,"error_code":feedback.error_code,
                                                          "primary_cause":feedback.error})
                    citations=stage.source.verifier.observed_citations(
                        QueryResult(feedback.columns,feedback.rows),sql
                    ) if not feedback.error and stage.checkpoint_scoring_policy==GROUNDED_CP_POLICY else set()
                    trial.observations.append({"step":trial.turns,"query":sql,"columns":feedback.columns,
                                               "rows":feedback.rows,"error":feedback.error,
                                               "attempt":trial.attempts,"error_kind":feedback.error_kind,
                                               "source":feedback.source.model_dump(mode="json") if feedback.source else None,
                                               "engine":feedback.engine,
                                               "citations":[c.model_dump(mode="json") for c in sorted(citations,key=lambda c:(c.table,c.record_id))]})
                    if stage.ledger is not None:
                        stage._publish(stage.artifacts/trial.plan.trial_id/f"observation-{trial.attempts}.json",
                                trial.observations[-1])
                    return (None if feedback.error else list(feedback.rows)),feedback.error
            gen=type(context._gen)(Client(trial),context.con,*context.roles["programs"],
                                    probes=context.roles["probes"],backtrans=context.roles["backtranslate"],
                                    rewriter=context.roles["rewrite"])
            gen.schema=context._gen.schema
            gen.runner=Runner(trial)
            output.append(gen)
        return output

    async def finish(self,context,item):
        self.active["raw_native_solvers"]=item.get("solvers")
        for trial in self.trials:
            await self._close(trial,primary=trial.primary_error)
        self._retain_trials(context,item["answer"])
        failures=[trial for trial in self.trials if trial.error and trial.limit_status is None or trial.cleanup_errors]
        if failures:
            error=ValidationOperationalError({"error_kind":"native_trial","error_code":"unmeasured",
                                             "primary_cause":failures[0].error})
            context.capture_error(error)
            raise error
        if any(trial.limit_status for trial in self.trials):
            item.pop("tier",None)
            item.pop("field_solve_rate",None)
            return "student output/turn/time limit left one or more scheduled trials unmeasured"

    def _retain_trials(self,context,answer):
        for trial in self.trials:
            if trial.output is None:
                trial.error=trial.error or "native solver did not submit a final answer"
            elapsed=0 if trial.started is None else trial.ended-trial.started
            result=TrialResult(
                plan=trial.plan,status=trial.limit_status or (
                    "refused" if isinstance(trial.primary_error,(ProviderContentFiltered,ProviderPolicyRefusal)) else
                    "provider_error_422" if isinstance(trial.primary_error,ProviderUnclassified422) else
                    "environment_error" if trial.error else "complete"),error=trial.error,
                semantic_correct=None if trial.error else answer_matches(context._secrl_modules,answer,trial.output["answer"]),
                model_turns=trial.turns,sql_attempts=trial.attempts,elapsed_seconds=elapsed,
                submission=trial.output,support_status="unmeasured",trace=tuple(sorted(
                    [*trial.length_events,*trial.provider_retry_events],key=lambda event:event["actual_model_turns_used"])),
            )
            self.active["trials"].append({"result":result,"observations":trial.observations,
                "findings":trial.findings,"checkpoint_errors":trial.checkpoint_errors,
                "ownership":{"port_closed":trial.port_closed,"client_closed":trial.client_closed,"closed":trial.closed,
                             "cleanup_errors":trial.cleanup_errors},"checkpoint_grade":grade_checkpoints(
                    context._secrl_modules,self.active["frozen"],trial.observations,trial.findings,
                    scoring_policy=self.checkpoint_scoring_policy)})
        if self.ledger is not None:
            errors=[]
            for trial in self.active["trials"]:
                result=trial["result"]
                try:
                    self._publish(self.artifacts/result.plan.trial_id/"outcome.json",{
                        **trial,"result":result.model_dump(mode="json"),
                        "version":"secrl-native-trial-v1","frozen_fingerprint":self.active["frozen"].identity})
                except (OSError,ValueError,RuntimeError,sqlite3.Error) as error:
                    errors.append(error)
            if errors:
                raise errors[0]

    def outcome(self,item):
        if self.ledger is not None and item.get("secrl_frozen_revision"):
            from .replay import load_native_evaluation
            return load_native_evaluation(self.source,self.protocol,item["secrl_frozen_revision"],
                                          verdict_id=item.get("secrl_native_verdict"),
                                          scoring_policy=self.checkpoint_scoring_policy).export()
        if not self.revisions:
            if item.get("solvers"):
                return {"native_status":item["status"],"screened_before_panel":False,"empirical_band":None,
                        "unmeasured_reason":"native solver reuse lacks frozen captures"}
            return {"native_status":item["status"],"screened_before_panel":True,"empirical_band":None}
        results=tuple(trial["result"] for trial in self.active["trials"])
        measured=profile(self.active["frozen"].identity,self.protocol,results,
                         validity="valid" if item["status"]=="accepted" else "unresolved")
        return {"native_status":item["status"],"native_tier":item.get("tier"),
                "checkpoint_status":self.active["frozen"].checkpoint_status,
                "checkpoint_validation":self.active["checkpoint_validation"],
                "frozen":self.active["frozen"].model_dump(mode="json"),
                "profile":measured.model_dump(mode="json"),"empirical_band":measured.band,
                "raw_native_solvers":self.active["raw_native_solvers"],
                "trials":[{**trial,"result":trial["result"].model_dump(mode="json")} for trial in self.active["trials"]]}
