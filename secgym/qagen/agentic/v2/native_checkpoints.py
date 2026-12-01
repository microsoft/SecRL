# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Lightweight native-answer checkpoint rubrics and observation-time-aware scoring."""

import json
import uuid
from typing import Annotated,Literal

from pydantic import Field,ValidationError,model_validator

from ..contracts import Contract,Identifier,PublicCitation,PublicScope,Text,TimeWindow
from .protocol import json_digest
from .native_support import derive_support,observation_support,scorable_checkpoint,scorable_support
from .protocol import NATIVE_FRAMING_PROTOCOL_VERSIONS
from .runtime import publish


CHECKPOINT_PLANNER_POLICY="native-checkpoint-direct-draft-coverage-repair-v4"
GROUNDED_CP_POLICY="native-checkpoint-grounded-v1"
SEMANTIC_CP_POLICY="native-checkpoint-semantic-v2"
CheckpointScoringPolicy=Literal["native-checkpoint-grounded-v1","native-checkpoint-semantic-v2"]
SEMANTIC_CHECKPOINT_PLANNER_POLICY="native-checkpoint-direct-draft-reference-v5"


def check_scoring_policy(policy:CheckpointScoringPolicy):
    if policy not in (GROUNDED_CP_POLICY,SEMANTIC_CP_POLICY):
        raise ValueError("unsupported native checkpoint scoring policy")


def scorable_rubric(frozen,policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY):
    check_scoring_policy(policy)
    return (frozen.checkpoint_status=="validated" and bool(frozen.checkpoints)
            and (policy==SEMANTIC_CP_POLICY or all(scorable_checkpoint(cp) for cp in frozen.checkpoints)))


class _CheckpointDraft(Contract):
    checkpoint_id: Identifier
    objective: Text
    answer: dict
    evidence: Annotated[tuple[Text,...],Field(min_length=1)]
    alternatives: tuple[tuple[Text,...],...] = ()
    depends_on: tuple[Identifier,...] = ()


class _CheckpointDraftEnvelope(Contract):
    checkpoints: Annotated[tuple[_CheckpointDraft,...],Field(min_length=1)]


class Checkpoint(Contract):
    checkpoint_id: Identifier
    objective: Text
    answer: dict
    evidence: Annotated[tuple[PublicCitation,...],Field(min_length=1)]
    alternatives: tuple[tuple[PublicCitation,...],...] = ()
    depends_on: tuple[Identifier,...] = ()
    validation: dict


def _checkpoint_dependencies(checkpoints):
    ids=[c.checkpoint_id for c in checkpoints]
    if len(set(ids))!=len(ids):
        raise ValueError("duplicate checkpoint identifiers")
    remaining={c.checkpoint_id:set(c.depends_on) for c in checkpoints}
    if any(deps-set(ids) for deps in remaining.values()):
        raise ValueError("checkpoint dependency is unavailable")
    done=set()
    while remaining:
        ready={key for key,deps in remaining.items() if deps<=done}
        if not ready:
            raise ValueError("cyclic checkpoint dependencies")
        done.update(ready)
        remaining={key:deps for key,deps in remaining.items() if key not in ready}


class FrozenQuestion(Contract):
    question: dict
    checkpoints: tuple[Checkpoint,...]
    checkpoint_status: Text
    source: dict
    protocol: dict
    scope: PublicScope | None = None
    window: TimeWindow | None = None

    @model_validator(mode="after")
    def dependencies(self):
        _checkpoint_dependencies(self.checkpoints)
        return self

    @property
    def identity(self):
        return json_digest(self.model_dump(mode="json"))


def native_protocol_bindings(protocol):
    result={**protocol.model_dump(mode="json"),"native_solver_loop_turns":protocol.sql_attempt_limit+2,
            "effective_model_turn_limit":min(protocol.max_model_turns,protocol.sql_attempt_limit+2),
            "native_solver_requested_output":8000,"effective_output_limit":protocol.output_token_limit}
    if protocol.version in NATIVE_FRAMING_PROTOCOL_VERSIONS:
        result["student_output_policy"]="student-native-json-framing-v1"
    return result


def native_case_number(source,value):
    if source.case.number is None:
        if value in (None,"","tenant"):
            return None
    elif source.modules["pipeline"].inc_arg(str(value))==source.case.number:
        return source.case.number
    raise ValueError("native incident lookup cannot change its approved incident/tenant scope")


def canonical_native_question(source,item):
    return {"case":native_case_number(source,item["case"]),
            **{key:item[key] for key in ("briefing","question","answer")}}


def answer_matches(modules,answer,value):
    gates,questions=modules["gates"],modules["questions"]
    if answer.get("type")=="record":
        fields=answer.get("fields") or gates.record_specs(answer["value"])
        if not isinstance(value,dict) or len(fields)==1 and not set(value)&set(fields):
            value={next(iter(fields)):value} if len(fields)==1 else {}
        return all(gates.field_ok(fields[key],gold,value.get(key)) for key,gold in answer["value"].items())
    return questions.matches(answer,questions.gold_answer({**answer,"value":value}),questions.gold_answer(answer))


async def _verified_part(context,q,refs,story,scoring_policy=GROUNDED_CP_POLICY):
    modules=context._secrl_modules
    if not context._gen.answer_ok(q):
        return None,{"reason":"checkpoint native source support failed","validation_stage":"native_answer_schema",
                     "native_reasons":q["reasons"]}
    if not context._gen.evidence_gate(q,set(refs)):
        return None,{"reason":"checkpoint native source support failed","validation_stage":"native_G0",
                     "native_reasons":q["reasons"],"native_gates":q["gates"]}
    programs=[]
    for validator in context.roles["programs"]:
        programs.append(await context._gen.program(validator,q,story,modules["questions"].gold_answer(q["answer"])))
    if any(not program.get("ok") for program in programs):
        return None,{"reason":"checkpoint independent verification failed","programs":programs}
    if scoring_policy==SEMANTIC_CP_POLICY:
        return {"answer":q["answer"],"validation":{"reference_validated":True},"programs":programs},None
    support=derive_support(context,q["answer"],programs)
    if support.get("answer_validated") is False:
        return None,{"reason":support["support_reason"],"programs":programs}
    return {"answer":q["answer"],"validation":support,"programs":programs},None


async def generate_checkpoints(context,item,state,*,model,actions,max_checkpoints=4,
                               scoring_policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY):
    check_scoring_policy(scoring_policy)
    modules=context._secrl_modules
    tools=(state.tools or (await context.case(item["case"])).tools).fork()
    story=modules["gates"].chain_story(tools,item.get("chain") or [])
    prompt=(
        "Generate a small checkpoint rubric for this verified SOC question. "
        "Return exactly one JSON object with the top-level key \"checkpoints\": "
        "{\"checkpoints\":[{\"checkpoint_id\":\"cp1\",\"objective\":\"...\","
        "\"answer\":{\"type\":\"entity\",\"kind\":\"file\",\"value\":\"...\"},"
        "\"evidence\":[\"Table#rid\"],\"alternatives\":[],\"depends_on\":[]}]}. "
        "This is one direct drafting request, not a graph-tool agent loop. "
        "Do not emit action, notes or a final wrapper. "
        f"Return at most {max_checkpoints} checkpoints. "
        "Scalar answer types must be one of "+json.dumps(list(modules["questions"].TYPES))+
        "; scalar kinds must be one of "+json.dumps(list(modules["questions"].KINDS))+". "
        "For timestamps use type='timestamp', kind='time', never kind='datetime'. "
        "A record answer must use the existing native record fields/type/kind/value schema. "
        "Use meaningful intermediate findings, not artificial extra hops. No SQL proof payload is required. "
        "Use the supplied verified source story; independent native programs will check complete source scopes. "
        "Evidence/dependencies must support the stated finding; do not fabricate missing data. "
        "Checkpoint metadata stays private from student solvers.\n"
        +json.dumps({"briefing":item["briefing"],"question":item["question"],"gold":item["answer"],
                    "verified_source_story":story})
    )
    if actions<1:
        raise ValueError("checkpoint drafting requires a positive declared request allowance")
    settings=modules["settings"].get_settings().explore.agent
    messages=[{"role":"system","content":prompt}]
    attempts=[]
    for attempt in range(min(actions,2)):
        authored=await context.llm.achat_json(model,messages,temperature=settings.temperature,
            max_tokens=settings.max_tokens,tag="secrl-checkpoints" if attempt==0 else "secrl-checkpoints:repair")
        checkpoints,validation=await _validate_checkpoint_draft(context,item,authored,max_checkpoints,scoring_policy)
        if context.primary_error is not None:
            raise context.primary_error
        planner_policy=SEMANTIC_CHECKPOINT_PLANNER_POLICY if scoring_policy==SEMANTIC_CP_POLICY else CHECKPOINT_PLANNER_POLICY
        record={"attempt":attempt+1,"draft":authored,"validation":validation,"policy":planner_policy}
        source=context._secrl_source
        if source.ledger is not None:
            directory=source.root/"native-runs"/"checkpoint-drafts"
            directory.mkdir(mode=0o700,parents=True,exist_ok=True)
            publish(source.ledger,directory/(uuid.uuid4().hex+".json"),record)
        attempts.append(record)
        if validation["status"]=="validated" and checkpoints and (
                scoring_policy==SEMANTIC_CP_POLICY or all(scorable_checkpoint(cp) for cp in checkpoints)):
            break
        feedback={key:validation[key] for key in ("reason","validation_stage","native_reasons") if key in validation}
        if validation["status"]=="validated":
            feedback={"reason":"The rubric is native-validated but some checkpoint source coverage remains unmeasured; "
                      "retain meaningful intermediate findings, do not simplify away required scope or weaken evidence.",
                      "remaining_unscorable":[{"checkpoint_id":cp.checkpoint_id,
                                               "reason":cp.validation.get("support_reason")}
                                              for cp in checkpoints if not scorable_checkpoint(cp)]}
        messages=[{"role":"system","content":prompt},{"role":"assistant","content":json.dumps(authored)},
                  {"role":"user","content":"The checkpoint draft failed native validation. Correct only the checkpoint "
                   "rubric for the SAME supplied question/gold/story; do not weaken source requirements. "
                   "Return the whole checkpoints object. Native feedback:\n"+json.dumps(feedback)}]
    return checkpoints,{**validation,"draft_attempts":attempts,"planner_policy":planner_policy}


async def _validate_checkpoint_draft(context,item,authored,max_checkpoints,scoring_policy=GROUNDED_CP_POLICY):
    modules=context._secrl_modules
    try:
        _CheckpointDraftEnvelope.model_validate_json(json.dumps(authored,allow_nan=False))
    except (ValidationError,ValueError,TypeError):
        return (),{"status":"unresolved","reason":"checkpoint response failed direct draft schema","raw":authored}
    final=authored
    if not 0<len(final["checkpoints"])<=max_checkpoints:
        return (),{"status":"unresolved","reason":"checkpoint count outside finite bounds","raw":authored}
    checkpoints=[]
    receipts=[]
    for cp in final["checkpoints"]:
        if not isinstance(cp,dict) or not {"checkpoint_id","objective","answer","evidence"}<=set(cp):
            return (),{"status":"unresolved","reason":"checkpoint fields missing","raw":authored}
        refs=cp.get("evidence") or []
        if not refs or any(ref not in context._secrl_source.references for ref in refs):
            return (),{"status":"unresolved","reason":"checkpoint source references unavailable","raw":authored}
        q=modules["questions"].QuestionGen.begin(
            await context.inc(item["case"]),
            {"briefing":item["briefing"],"question":cp["objective"],"answer":cp["answer"],"evidence":refs},
        )
        if modules["principles"].is_cannot(q["answer"].get("value")):
            return (),{"status":"unresolved","reason":"uncertainty checkpoint support requires explicit validation",
                       "raw":authored}
        rows=modules["builder"].fetch_rows(context.con,{(ref.split("#")[0],int(ref.split("#")[1])) for ref in refs})
        evidence_story="\n".join(modules["questions"].render_row(f"{table}#{rid}",row)
                                 for (table,rid),row in rows.items())
        record=modules["gates"].is_record(q)
        if record:
            value=q["answer"].get("value")
            if not isinstance(value,dict) or not value:
                return (),{"status":"unresolved","reason":"checkpoint record has no native fields","raw":authored}
            specs=q["answer"].get("fields") or modules["gates"].record_specs(value)
            if set(specs)!=set(value):
                return (),{"status":"unresolved","reason":"checkpoint record fields do not match native gold","raw":authored}
            q["answer"]["fields"]=specs
            parts={}
            questions=[]
            for key,gold in value.items():
                answer={**specs[key],"value":gold}
                if modules["principles"].is_cannot(gold) or answer["type"]=="proc" or answer.get("kind")=="dest":
                    return (),{"status":"unresolved","reason":"checkpoint record field needs native compound/uncertainty support",
                               "field":key,"raw":authored}
                field_question=modules["questions"].QuestionGen.begin(await context.inc(item["case"]),{
                    "briefing":item["briefing"],"question":cp["objective"]+f"\nReturn only the {key} field.",
                    "answer":answer,"evidence":refs})
                part,error=await _verified_part(context,field_question,refs,evidence_story,scoring_policy)
                if error is not None:
                    return (),{"status":"unresolved","field":key,"raw":authored,**error}
                parts[key]=part
                questions.append(field_question)
            support=({"reference_validated":True,"record_fields":parts} if scoring_policy==SEMANTIC_CP_POLICY else
                     {"support_status":"record_source_validated" if all(
                         scorable_support(part["validation"]) for part in parts.values()
                     ) else "unmeasured","record_fields":parts})
            programs=[program for part in parts.values() for program in part["programs"]]
        else:
            part,error=await _verified_part(context,q,refs,evidence_story,scoring_policy)
            if error is not None:
                return (),{"status":"unresolved","raw":authored,**error}
            support,programs=part["validation"],part["programs"]
            questions=[q]
        alternatives=[]
        for group in cp.get("alternatives") or []:
            if not group or any(ref not in context._secrl_source.references for ref in group):
                return (),{"status":"unresolved","reason":"checkpoint alternative evidence unavailable","raw":authored}
            if any(not context._gen.evidence_gate({**question,"evidence":group},set(group)) for question in questions):
                return (),{"status":"unresolved","reason":"checkpoint alternative support failed","raw":authored}
            alternatives.append(tuple(context._secrl_source.references[ref] for ref in group))
        if not record and scoring_policy==GROUNDED_CP_POLICY and support["support_status"] in (
                "direct_source_validated","cohort_source_validated"):
            eligible={PublicCitation.model_validate(c) for c in support["eligible_citations"]}
            proposed_groups=[tuple(context._secrl_source.references[ref] for ref in refs),*alternatives]
            if eligible and any(not (set(group)&eligible) for group in proposed_groups):
                return (),{"status":"unresolved","reason":"checkpoint evidence does not establish its validated source fact","raw":authored}
        checkpoint=Checkpoint(
            checkpoint_id=cp["checkpoint_id"],objective=cp["objective"],answer=q["answer"],
            evidence=tuple(context._secrl_source.references[ref] for ref in refs),
            alternatives=tuple(alternatives),depends_on=tuple(cp.get("depends_on") or ()),
            validation={"programs":programs,"source_story":evidence_story,
                        **support},
        )
        checkpoints.append(checkpoint)
        receipts.append(checkpoint.validation)
    try:
        _checkpoint_dependencies(checkpoints)
    except ValueError as error:
        return (),{"status":"unresolved","reason":str(error),"validation_stage":"checkpoint_dependencies","raw":authored}
    return tuple(checkpoints),{"status":"validated","raw":authored,"receipts":receipts}


def grade_checkpoints(modules,frozen,observations,findings,*,scoring_policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY):
    check_scoring_policy(scoring_policy)
    if scoring_policy==SEMANTIC_CP_POLICY:
        first={}
        errors=[]
        for step,finding in sorted(findings,key=lambda entry:entry[0]):
            if frozen.checkpoint_status!="validated" or "answer" not in finding:
                continue
            for cp in frozen.checkpoints:
                if cp.checkpoint_id in first or not set(cp.depends_on)<=set(first):
                    continue
                try:
                    matched=answer_matches(modules,cp.answer,finding["answer"])
                except (TypeError,ValueError) as error:
                    errors.append({"checkpoint_id":cp.checkpoint_id,"step":step,
                                   "reason":"malformed finding answer: "+type(error).__name__})
                    continue
                if matched:
                    first[cp.checkpoint_id]=step
        return {"scoring_policy":scoring_policy,"first_completion_steps":first,"finding_errors":errors,
                "completed":len(first),"total":len(frozen.checkpoints),
                "checkpoint_scores":{cp.checkpoint_id:(int(cp.checkpoint_id in first)
                    if frozen.checkpoint_status=="validated" else None) for cp in frozen.checkpoints},
                "status":"measured" if scorable_rubric(frozen,scoring_policy) else "unmeasured"}
    first={}
    unresolved=[]
    unknown={cp.checkpoint_id for cp in frozen.checkpoints if not scorable_checkpoint(cp)}
    for step,finding in sorted(findings,key=lambda entry:entry[0]):
        try:
            cited={PublicCitation.model_validate(c) for c in finding.get("citations",[])}
        except ValueError:
            unresolved.append({"step":step,"support":"unmeasured","reason":"malformed finding citations"})
            unknown.update(cp.checkpoint_id for cp in frozen.checkpoints if cp.checkpoint_id not in first)
            continue
        for cp in frozen.checkpoints:
            if cp.checkpoint_id in first or not set(cp.depends_on)<=set(first):
                continue
            try:
                matched=answer_matches(modules,cp.answer,finding.get("answer"))
            except (TypeError,ValueError) as error:
                unknown.add(cp.checkpoint_id)
                unresolved.append({"checkpoint_id":cp.checkpoint_id,"step":step,"support":"unmeasured",
                                   "reason":f"malformed finding answer: {type(error).__name__}: {error}"})
                continue
            if not matched:
                continue
            earlier=[obs for obs in observations if obs["step"]<step]
            if scorable_checkpoint(cp) and observation_support(modules,cp,earlier,cited):
                first[cp.checkpoint_id]=step
                unknown.discard(cp.checkpoint_id)
            else:
                unresolved.append({"checkpoint_id":cp.checkpoint_id,"step":step,"support":"unmeasured"})
                unknown.add(cp.checkpoint_id)
    while True:
        blocked={cp.checkpoint_id for cp in frozen.checkpoints if cp.checkpoint_id not in first
                 and set(cp.depends_on)&unknown}
        if blocked<=unknown:
            break
        unknown.update(blocked)
    return {"first_completion_steps":first,"support_unresolved":unresolved,
            "completed":len(first),"total":len(frozen.checkpoints),
            "checkpoint_scores":{cp.checkpoint_id:(None if cp.checkpoint_id in unknown else int(cp.checkpoint_id in first))
                                 for cp in frozen.checkpoints},
            "status":"measured" if frozen.checkpoint_status=="validated" and not unknown else "unmeasured"}


def export_question(frozen):
    question=frozen.question
    public={"briefing":question["briefing"],"question":question["question"]}
    if question["answer"].get("type")=="record":
        public["answer_fields"]={key:{k:v for k,v in spec.items() if k!="value"}
                                 for key,spec in question["answer"]["fields"].items()}
    return {"version":"secrl-native-question-v1","frozen_fingerprint":frozen.identity,
            "public":public,"private":{"answer":question["answer"],"checkpoints":[c.model_dump(mode="json") for c in frozen.checkpoints],
                                      "checkpoint_status":frozen.checkpoint_status,"source":frozen.source,"protocol":frozen.protocol}}
