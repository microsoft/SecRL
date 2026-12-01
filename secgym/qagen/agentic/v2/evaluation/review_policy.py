# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Evidence-backed adaptation of the existing reviewers, not an additional judge."""

import json
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Literal

from pydantic import model_validator
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.lineage import lineage
from sqlglot.optimizer.scope import Scope, build_scope

from ...snapshot.contracts import Contract, Text, TypedAnswer
from ...snapshot.query import QueryFailure, checked_select
from ...evidence.scoring import compare_typed_answers
from ...evidence.verifier import answer_from_rows

POLICY="secrl-v2-evidenced-soc-review-v2"
OBSERVATION_ONLY_POLICY="secrl-v2-evidenced-soc-review-v1"
STRICT_POLICY="retain-upstream-strict-pending-adaptation-review"
EXACT_REVIEW_DISPLAY_POLICY = "archived-exact-text-review-display-v1"


@dataclass(frozen=True)
class _ReviewDisplay:
    owner: object
    gate: Literal["realism", "refute"]
    before: str
    after: str


_REVIEW_DISPLAY: ContextVar[_ReviewDisplay | None] = ContextVar("exact_review_display", default=None)


@contextmanager
def exact_review_display(owner, gate: Literal["realism", "refute"], item: dict,
                         expected: TypedAnswer, questions):
    """Bind the private reviewer's display only; never change native normalization or grading."""
    if gate not in ("realism", "refute"):
        raise ValueError("exact answer display is restricted to private realism and refutation")
    if expected.format.normalization != "exact" or expected.format.kind not in ("entity", "set", "ordered_list"):
        yield
        return
    answer = item["answer"]
    raw = expected.model_dump(mode="json")["value"]
    native_type = "list" if expected.format.kind == "ordered_list" else expected.format.kind
    if answer.get("type") != native_type or answer.get("value") != raw:
        raise ValueError("private review answer differs from the frozen typed answer")
    normalized = questions.show(questions.gold_answer(answer))
    prefix = f"\nBRIEFING: {item['briefing']}\nQUESTION: {item['question']}\n"
    comparison = f"Exact {expected.format.kind} answer; preserve case and whitespace."
    if gate == "realism":
        suffix = "\nWHY AN ANALYST NEEDS IT (author's claim): "
        before = prefix + "ANSWER: " + normalized[:300] + suffix
        after = prefix + "ANSWER: " + json.dumps(raw, ensure_ascii=False) + "\n" + comparison + suffix
    else:
        header = prefix + "GOLD ANSWER: " + json.dumps(answer, default=str)
        suffix = "\n\nAUTHOR'S CLAIMS (do not trust; verify):"
        before = header + f"  (normalised: {normalized[:500]})" + suffix
        after = header + "\n" + comparison + suffix
    token = _REVIEW_DISPLAY.set(_ReviewDisplay(owner, gate, before, after))
    try:
        yield
    finally:
        _REVIEW_DISPLAY.reset(token)


def project_review_display(owner, messages: list[dict], *, tag: str) -> list[dict]:
    display = _REVIEW_DISPLAY.get()
    if display is None or display.owner is not owner:
        return messages
    if ((display.gate == "realism" and tag != "xreal")
            or (display.gate == "refute" and not tag.startswith("refute:"))):
        return messages
    index = next((i for i, message in enumerate(messages) if message.get("role") == "user"), None)
    if index is None:
        raise ValueError("private review lacks its native user message")
    content = messages[index].get("content")
    # Match the entire frozen question/answer section, not answer-like text in source rows or tool history.
    if not isinstance(content, str) or content.count(display.before) != 1:
        raise ValueError("cannot identify the frozen native reviewer answer section uniquely")
    result = list(messages)
    result[index] = {**messages[index], "content": content.replace(display.before, display.after, 1)}
    return result


INSTRUCTIONS="""
V2 REVIEW DECISION POLICY (overrides conflicting subjective vetoes):
Review incident OR tenant security understanding, including short entity findings,
benign exclusions and control semantics. Attacker reconstruction is not mandatory.
Keep every requested original score/flag/issue as a diagnostic; low realism,
actionability/reconstructs=false or trivia alone is not a source/public-task defect.
Return additional "defects": [] and "advisory_issues": [] in this SAME review.
Every concrete defect must have:
{"kind":"leaked_discovery|unsupported_premise|wrong_gold|ambiguity|unsupported_attribution",
 "clause":"exact affected text from public briefing or question","target":"briefing|question",
 "finding":"specific source-supported defect, not an aesthetic preference",
 "disclosed_value":null,
 "checks":[{"sql":"one source-table SELECT confirming the defect",
            "columns":["exact output columns"],"rows":[["exact expected result"]]}],
 "readings":[], "answers":[]}
For ambiguity include at least two materially different reasonable readings and
different answers, with a source check per reading. Do not invent query results.
For a leak identify the exact disclosed_value beyond legitimate public givens and
retrieve _record_id plus the actual source field; literals/computed copies do not
establish attribution. For wrong_gold supply one different answer and its
source-derived query under the SAME question semantics. A matching SQL output is
an OBSERVATION, not semantic defect confirmation. The already-scheduled independent
refuter must corroborate the same kind/target/exact public clause and alternatives;
an unlinked claim or disagreement stays unresolved. Semantic relevance is a
reviewer judgment, never certified merely because SQL returned an asserted row.
Use existing tools/source evidence. Required checks are independently executed.
For unconfirmed suspicions say so in original issues and leave evidence missing;
this is unresolved, never a favorable pass. advisory_issues may repeat ONLY
original purely subjective issues, never unsupported premises, leaks or ambiguity.
briefing_ok=false/clear=false or a nonsound refutation needs a concrete defect;
without evidence those flags are unresolved, not silently ignored.
No mandatory graph hops, tables, answer type, attacker story or hardness label.
Do not move discoveries into the briefing. Preserve all original output fields.
"""


def adapt_messages(messages,*,tag):
    if tag!="xreal" and not tag.startswith("refute:"):
        return messages
    result=[dict(message) for message in messages]
    for message in result:
        if message.get("role")=="system":
            message["content"]+= "\n"+INSTRUCTIONS
    return result


class DefectCheck(Contract):
    sql: Text
    columns: tuple[str,...]
    rows: tuple[tuple[object,...],...]


class ReviewDefect(Contract):
    kind: Literal["leaked_discovery","unsupported_premise","wrong_gold","ambiguity","unsupported_attribution"]
    clause: Text
    target: Literal["briefing","question"]
    finding: Text
    checks: tuple[DefectCheck,...]
    readings: tuple[Text,...]
    answers: tuple[object,...]
    disclosed_value: Text | None = None

    @model_validator(mode="after")
    def evidence_shape(self):
        if not self.checks or len(self.checks)>4:
            raise ValueError("concrete defect requires one to four finite source checks")
        if self.kind=="ambiguity" and (
            len(self.readings)<2 or len(self.readings)!=len(self.answers) or len(self.checks)!=len(self.readings)
            or len({json.dumps(value,sort_keys=True) for value in self.answers})<2
        ):
            raise ValueError("ambiguity needs distinct supported answers under each reasonable reading")
        return self


def _source_projections(query,columns,verifier):
    schema={table:{column["name"]:"UNKNOWN" for column in info["columns"]} for table,info in verifier.tables.items()}
    tables={table.casefold() for table in verifier.tables}
    def row_source(scope):
        if scope is None:
            return False
        return any(
            isinstance(source,exp.Table) and source.name.casefold() in tables
            or isinstance(source,Scope) and row_source(source)
            for _,source in scope.selected_sources.values()
        )
    def derived(node):
        if not node.downstream:
            if node.expression.find(exp.Count) is not None:
                return row_source(build_scope(node.source))
            return isinstance(node.expression,exp.Table) and node.expression.name.casefold() in tables
        return any(derived(child) for child in node.downstream)
    for column in columns:
        try:
            node=lineage(column,query,schema=schema,dialect=verifier.engine.engine)
        except SqlglotError as error:
            raise ValueError("review observation has unsupported source lineage") from error
        if not derived(node):
            raise ValueError("constant, dead-CTE or otherwise unattributed projection is not a source observation")


def review_decision(raw,task,verifier,*,channel,legitimate_context=None):
    evidence={"policy":POLICY,"channel":channel,"checks":[],"issues":[],"observed_defects":[],
              "corroborated_defects":0,"semantic_confirmation":"not established by SQL observation alone"}
    if not isinstance(raw,dict) or raw.get("error"):
        evidence["issues"].append("review result is missing or operationally failed")
        return "error",evidence
    defects=raw.get("defects")
    advisory=raw.get("advisory_issues")
    if not isinstance(defects,list) or len(defects)>8 or not isinstance(advisory,list) or any(
        not isinstance(value,str) or not value.strip() for value in advisory
    ):
        evidence["issues"].append("review lacks bounded structured defects/advisory accounting")
        return "error",evidence
    if channel=="realism":
        required=("realism","finding","reconstructs","actionable","briefing_ok","clear","trivia","issues")
        if any(key not in raw for key in required) or any(type(raw[key]) is not bool for key in
                                                        ("reconstructs","actionable","briefing_ok","clear","trivia")):
            evidence["issues"].append("review diagnostic fields/flags are missing or malformed")
        issues=raw.get("issues")
        if not isinstance(issues,list) or any(not isinstance(value,str) for value in issues):
            evidence["issues"].append("review issues are malformed")
            issues=[]
        if any(value not in issues for value in advisory) or issues and not defects and sorted(issues)!=sorted(advisory):
            evidence["issues"].append("review issues lack concrete or explicit advisory disposition")
        if (raw.get("briefing_ok") is not True or raw.get("clear") is not True) and not defects:
            evidence["issues"].append("negative briefing/clarity flag lacks a concrete evidenced disposition")
    else:
        if (raw.get("verdict")!="sound" or any(raw.get(key) is not True for key in
            ("premise_ok","gold_correct","gold_complete"))) and not defects:
            evidence["issues"].append("negative premise/gold/verdict lacks a concrete evidenced disposition")
        flags=tuple(raw.get(key) for key in ("briefing_issues","alternative_answers","ambiguities","premise_issues","chain_issues"))
        if any(flags) and not defects:
            evidence["issues"].append("refutation issues cannot become sound without concrete evidence")
    for value in defects:
        try:
            defect=ReviewDefect.model_validate_json(json.dumps(value))
            text=task.context if defect.target=="briefing" else task.question
            if defect.clause not in text:
                raise ValueError("defect clause is not in the exact public task")
            if channel=="realism" and defect.kind=="ambiguity" and raw.get("clear") is True:
                raise ValueError("ambiguity defect contradicts clear=true")
            if channel=="refutation" and (
                defect.kind in ("unsupported_premise","unsupported_attribution") and raw.get("premise_ok") is True
                or defect.kind=="wrong_gold" and raw.get("gold_correct") is True and raw.get("gold_complete") is True
                or defect.kind=="ambiguity" and raw.get("verdict")=="sound"
            ):
                raise ValueError("structured refutation defect contradicts its premise/gold/verdict flags")
            interpretations=[]
            observed=set()
            for index,check in enumerate(defect.checks):
                tree=checked_select(check.sql,verifier.engine.engine,set(verifier.engine.tables))
                if not any(table.name in verifier.engine.tables for table in tree.find_all(exp.Table)):
                    raise ValueError("defect check must read the public source, not a constant-only assertion")
                _source_projections(check.sql,check.columns,verifier)
                result=verifier.engine.execute(check.sql)
                matched=result.columns==check.columns and result.rows==check.rows
                evidence["checks"].append({"defect":value,"columns":result.columns,"rows":result.rows,"matches":matched})
                if not matched:
                    raise ValueError("reviewer's asserted source result is contradicted by the source check")
                if defect.kind=="leaked_discovery":
                    observed.update(verifier.observed_citations(result,check.sql))
                if defect.kind in ("ambiguity","wrong_gold"):
                    if defect.kind=="wrong_gold" and (len(defect.answers)!=1 or len(defect.checks)!=1):
                        raise ValueError("wrong-gold claim needs exactly one source-derived alternative under the same semantics")
                    answer=TypedAnswer.model_validate_json(json.dumps({
                        "format":task.private_gold.final.expected.format.model_dump(mode="json"),"value":defect.answers[index],
                    }))
                    if not compare_typed_answers(answer,answer_from_rows(task.private_gold.final,result.rows)):
                        raise ValueError("alleged alternative differs from its source result")
                    interpretations.append(answer)
            if interpretations and all(compare_typed_answers(interpretations[0],value) for value in interpretations[1:]):
                if defect.kind=="ambiguity":
                    raise ValueError("ambiguity readings do not have materially different semantic answers")
            if defect.kind=="wrong_gold":
                if compare_typed_answers(task.private_gold.final.expected,interpretations[0]):
                    raise ValueError("observation reproduces the bound expected answer, not wrong gold")
                if channel=="refutation":
                    corrected=TypedAnswer.model_validate_json(json.dumps({
                        "format":task.private_gold.final.expected.format.model_dump(mode="json"),"value":raw.get("correct_answer")}))
                    if raw.get("verdict")!="wrong_gold" or not compare_typed_answers(corrected,interpretations[0]):
                        raise ValueError("wrong-gold observation contradicts the refuter's corrected answer/verdict")
            if defect.kind=="leaked_discovery":
                disclosed=defect.disclosed_value
                context=task.context if legitimate_context is None else legitimate_context
                if disclosed is None or disclosed.casefold() not in defect.clause.casefold() or disclosed.casefold() in context.casefold():
                    raise ValueError("leak must identify a discovery actually disclosed beyond legitimate public givens")
                values=[field for citation in observed for name,field in verifier.record_values(citation)[1].items()
                        if name!="_record_id"]
                if not any(isinstance(field,str) and field.casefold()==disclosed.casefold() for field in values):
                    raise ValueError("alleged disclosure lacks directly attributed source fields")
        except (ValueError,TypeError,QueryFailure) as error:
            evidence["issues"].append(str(error))
        else:
            evidence["observed_defects"].append(defect.model_dump(mode="json"))
    if evidence["issues"]:
        return "error",evidence
    return ("observed" if evidence["observed_defects"] else "pass"),evidence


def corroborate_reviews(task,primary,independent):
    """Corroboration is two linked reviewer judgments plus observations, not a universal semantic proof."""
    for value in (primary,independent):
        value["corroborated_defects"]=0
    if primary["issues"] or independent["issues"]:
        return "error","error"
    key=lambda defect:(defect["kind"],defect["target"],defect["clause"])
    left={key(defect):defect for defect in primary["observed_defects"]}
    right={key(defect):defect for defect in independent["observed_defects"]}
    if len(left)!=len(primary["observed_defects"]) or len(right)!=len(independent["observed_defects"]):
        primary["issues"].append("duplicate semantic defect linkage")
        return "error","error"
    if left.keys()!=right.keys():
        primary["issues"].append("independent refutation disagrees or does not link the same public-clause defect")
        return "error","error"
    for identity,claim in left.items():
        other=right[identity]
        if claim["kind"]=="leaked_discovery" and claim["disclosed_value"].casefold()!=other["disclosed_value"].casefold():
            primary["issues"].append("reviewers disagree about the disclosed discovery")
        if claim["kind"] in ("ambiguity","wrong_gold"):
            fmt=task.private_gold.final.expected.format.model_dump(mode="json")
            a=[TypedAnswer.model_validate_json(json.dumps({"format":fmt,"value":value})) for value in claim["answers"]]
            b=[TypedAnswer.model_validate_json(json.dumps({"format":fmt,"value":value})) for value in other["answers"]]
            if len(a)!=len(b) or any(not any(compare_typed_answers(x,y) for y in b) for x in a):
                primary["issues"].append("reviewers disagree about competing source-supported answers/readings")
            if claim["kind"]=="ambiguity" and {
                " ".join(value.split()).casefold() for value in claim["readings"]
            }!={" ".join(value.split()).casefold() for value in other["readings"]}:
                primary["issues"].append("independent ambiguity judgments do not link the same readings")
    if primary["issues"]:
        return "error","error"
    for value in (primary,independent):
        value["corroborated_defects"]=len(left)
        value["semantic_confirmation"]="linked independent reviewer judgments with reproduced source observations; not SQL-only proof"
    return ("fail","fail") if left else ("pass","pass")
