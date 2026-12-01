# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Authenticated native captures, offline regrading and thin dataset consumers."""

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, model_validator

from ...snapshot.contracts import Contract, Digest, PublicCitation, Text
from ...snapshot.query import Scalar
from ..protocol import CapturedQuery, TrialResult, json_digest, profile, schedule
from ..runtime.io import MeteredFileIO, SourceArtifact, publish
from ..source.lifecycle import FileOwnership, SourceIdentity
from . import checkpoints, support
from .checkpoints import (
    GROUNDED_CP_POLICY,
    CheckpointScoringPolicy,
    FrozenQuestion,
    answer_matches,
    check_scoring_policy,
    export_question,
    grade_checkpoints,
    native_protocol_bindings,
    scorable_rubric,
)
from .cohort import SelectionCandidate


class NativeObservation(Contract):
    step: Annotated[int,Field(gt=0)]
    attempt: Annotated[int,Field(gt=0,le=25)]
    query: Text
    columns: tuple[str,...]
    rows: tuple[tuple[Scalar,...],...]
    error: str | None
    error_kind: str | None
    source: SourceIdentity | None
    engine: Literal["duckdb"] | None
    citations: tuple[PublicCitation,...]

    @model_validator(mode="after")
    def bounded_result(self):
        if any(len(row)!=len(self.columns) for row in self.rows):
            raise ValueError("native observation row/column mismatch")
        if self.error is None:
            if self.source is None or self.engine is None or self.error_kind is not None:
                raise ValueError("successful native observation lacks its source/engine binding")
        elif self.citations:
            raise ValueError("failed native observation cannot establish source citations")
        return self


class NativeTrialArchive(Contract):
    version: Literal["secrl-native-trial-v1"]
    frozen_fingerprint: Digest
    result: TrialResult
    observations: tuple[NativeObservation,...]
    findings: tuple[tuple[int,dict],...]
    checkpoint_errors: tuple[str,...]
    ownership: dict
    checkpoint_grade: dict


class NativeVerdict(Contract):
    version: Literal["secrl-native-verdict-v1"] = "secrl-native-verdict-v1"
    frozen_fingerprint: Digest
    question: dict
    native_status: Text
    profile_name: Text
    requested_gates: tuple[str,...]
    complete_profile: bool
    validation: dict
    native_tier: str | None
    raw_solvers: tuple[dict,...]

    @property
    def validity(self):
        if not self.complete_profile or self.native_status in ("error","pending"):
            return "unresolved"
        if self.native_status!="accepted":
            return "invalid"
        if set(self.requested_gates)-self.validation.keys() or any(
            self.validation[name].get("ok") not in (True,None) for name in self.requested_gates
        ):
            raise ValueError("accepted native verdict contradicts its consumed profile")
        return "valid"


class RetainedNativePanel(Contract):
    root: Path
    ledger: SourceArtifact
    documents: tuple[SourceArtifact,...]
    frozen_fingerprint: Digest
    verdict_id: Digest

    @model_validator(mode="after")
    def bounded_inventory(self):
        if (self.root!=self.root.resolve() or self.root.name!=self.frozen_fingerprint or self.ledger.kind!="database"
                or not self.documents or any(doc.kind!="json" or doc.size_bytes>16*1024*1024 for doc in self.documents)
                or sum(doc.size_bytes for doc in self.documents)>64*1024*1024
                or self.ledger.size_bytes>64*1024*1024):
            raise ValueError("retained native panel requires a finite exact JSON/ledger inventory")
        if any(doc.path!=doc.path.resolve() for doc in self.documents):
            raise ValueError("retained panel paths must be exact resolved regular artifacts")
        relatives=[doc.path.relative_to(self.root) for doc in self.documents]
        if len(set(relatives))!=len(relatives):
            raise ValueError("retained native panel inventory contains duplicates")
        return self


def import_retained_panel(source,protocol,panel,*,scoring_policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY):
    """Rehost authenticated completed captures, never a student model/answer cache."""
    check_scoring_policy(scoring_policy)
    inventory=(panel.ledger,*panel.documents)
    paths=tuple(item.path for item in inventory)
    ownership=FileOwnership(paths)
    files=MeteredFileIO(source.ledger,source.root/"native-runs",read_paths=paths)
    try:
        values={}
        for item in inventory:
            if item.path.stat().st_size!=item.size_bytes:
                raise ValueError("retained panel artifact size changed")
            data=files.Path(item.path).read_bytes()
            if hashlib.sha256(data).hexdigest()!=item.sha256:
                raise ValueError("retained panel artifact digest changed")
            if item is not panel.ledger:
                values[item.path.relative_to(panel.root)]=json.loads(data)
        con=sqlite3.connect(panel.ledger.path.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            if (con.execute("SELECT COUNT(*) FROM sessions WHERE state!='closed'").fetchone()[0]
                    or con.execute("SELECT COUNT(*) FROM usage WHERE reserved!=0").fetchone()[0]):
                raise ValueError("retained panel source ledger is not terminal and settled")
            for item in panel.documents:
                rows=con.execute("SELECT detail FROM operations WHERE kind='publication' AND state='complete' "
                    "AND json_extract(detail,'$.path')=?",(str(item.path.resolve()),)).fetchall()
                if {json.loads(row[0]).get("payload_sha256") for row in rows}!={json_digest(values[item.path.relative_to(panel.root)])}:
                    raise ValueError("retained panel lacks exact completed payload publications")
        finally:
            con.close()
        frozen=FrozenQuestion.model_validate_json(json.dumps(values[Path("frozen.json")]))
        verdict_path=Path(f"native-verdict-{panel.verdict_id}.json")
        verdict=NativeVerdict.model_validate_json(json.dumps(values[verdict_path]))
        if (frozen.identity!=panel.frozen_fingerprint or json_digest(values[verdict_path])!=panel.verdict_id
                or verdict.frozen_fingerprint!=frozen.identity or verdict.question!=frozen.question
                or frozen.protocol!=native_protocol_bindings(protocol)
                or frozen.source!=source.lease.identity.model_dump(mode="json")
                or frozen.scope!=source.scope or frozen.window!=source.window):
            raise ValueError("retained panel question/source/scope/protocol/verdict differs")
        expected={Path("frozen.json"),Path("checkpoints.json"),verdict_path}
        for plan in schedule(frozen.identity,protocol):
            path=Path(plan.trial_id)/"outcome.json"
            archive=NativeTrialArchive.model_validate_json(json.dumps(values[path]))
            if (archive.frozen_fingerprint!=frozen.identity or archive.result.plan!=plan
                    or archive.result.status!="complete" or not archive.ownership.get("closed")
                    or archive.ownership.get("cleanup_errors")):
                raise ValueError("retained reuse requires nine exact completed trials with closed owners")
            expected.add(path)
            expected.update(Path(plan.trial_id)/f"observation-{row.attempt}.json" for row in archive.observations)
        if set(values)!=expected:
            raise ValueError("retained panel document inventory is not exact")
        ownership.check()
        root=source.root/"native-runs"/"secrl-evaluations"/frozen.identity
        if root.exists():
            raise ValueError("retained panel target must be fresh")
        for path,value in values.items():
            (root/path).parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            publish(source.ledger,root/path,value)
        evaluation=load_native_evaluation(source,protocol,frozen.identity,verdict_id=panel.verdict_id,
                                         scoring_policy=scoring_policy)
        receipt={"version":"authenticated-complete-native-panel-import-v1","source_root":str(panel.root),
            "source_ledger":panel.ledger.model_dump(mode="json"),
            "documents":[item.model_dump(mode="json") for item in panel.documents],
            "frozen_fingerprint":frozen.identity,"verdict_id":panel.verdict_id,
            "student_dispatches":0,"old_grades_frozen_bytes_unchanged":True,
            "scorable_rubric_from_immutable_frozen":evaluation.scorable_rubric,
            "current_grade_artifact":str(evaluation.grade_artifact)}
        if scoring_policy!=GROUNDED_CP_POLICY:
            receipt["checkpoint_scoring_policy"]=scoring_policy
        publish(source.ledger,root/"retained-import.json",receipt)
        return receipt
    finally:
        try:
            files.close()
        finally:
            ownership.close()


def read_archive_document(source,path):
    ledger=source.ledger
    expected=ledger.publication_digest(path)
    files=MeteredFileIO(ledger,source.root/"native-runs")
    try:
        value=json.loads(files.Path(path).read_text())
    finally:
        files.close()
    if json_digest(value)!=expected:
        raise ValueError("native archive differs from its completed publication receipt")
    return value


def checked_frozen(source,protocol,identity):
    if not isinstance(identity,str) or len(identity)!=64 or any(c not in "0123456789abcdef" for c in identity):
        raise ValueError("invalid native frozen revision")
    root=source.root/"native-runs"/"secrl-evaluations"/identity
    frozen=FrozenQuestion.model_validate_json(json.dumps(read_archive_document(source,root/"frozen.json")))
    if (frozen.identity!=identity or frozen.source!=source.lease.identity.model_dump(mode="json")
            or frozen.scope!=source.scope or frozen.window!=source.window
            or frozen.protocol!=native_protocol_bindings(protocol) or frozen.question["case"]!=source.case.number):
        raise ValueError("native archive source/scope/window/protocol/revision mismatch")
    return frozen,root


class NativeEvaluation:
    def __init__(self,source,protocol,frozen,validation,trials,verdict,*,scoring_policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY):
        check_scoring_policy(scoring_policy)
        self.scoring_policy=scoring_policy
        self.source,self.protocol,self.frozen=source,protocol,frozen
        self.checkpoint_validation,self.trials,self.verdict=validation,trials,verdict
        self.profile=profile(frozen.identity,protocol,tuple(trial["result"] for trial in trials),
                             validity=verdict.validity if verdict is not None else "unresolved")
        self.scorable_rubric=scorable_rubric(frozen,scoring_policy)
        producers = {"native_checkpoints.py": checkpoints.__file__, "native_replay.py": __file__,
                     "native_support.py": support.__file__}
        revision = {name: hashlib.sha256(Path(path).read_bytes()).hexdigest() for name, path in producers.items()}
        if scoring_policy!=GROUNDED_CP_POLICY:
            revision["checkpoint_scoring_policy"]=scoring_policy
        self.grading_revision=json_digest(revision)

    def export(self):
        result={"version":"secrl-native-evaluation-v1","native_status":self.verdict.native_status if self.verdict else "unresolved",
                "native_validity":self.profile.validity,"native_tier":self.verdict.native_tier if self.verdict else None,
                "empirical_band":self.profile.band,"profile":self.profile.model_dump(mode="json"),
                "checkpoint_status":self.frozen.checkpoint_status,"scorable_rubric":self.scorable_rubric,
                "checkpoint_validation":self.checkpoint_validation,"grading_revision":self.grading_revision,
                "frozen":self.frozen.model_dump(mode="json"),"question_export":export_question(self.frozen),
                "raw_native_solvers":list(self.verdict.raw_solvers) if self.verdict else None,
                "trials":[{**trial,"result":trial["result"].model_dump(mode="json")} for trial in self.trials]}
        if self.scoring_policy!=GROUNDED_CP_POLICY:
            result["checkpoint_scoring_policy"]=self.scoring_policy
        return result

    def cohort_candidate(self,*,reviewed_semantic_identity,exposure_group,origin,
                         required_release_checks_complete,candidate_id=None,origin_fingerprint=None):
        return SelectionCandidate(
            task_fingerprint=self.frozen.identity,scope="tenant" if self.frozen.scope.mode=="tenant" else
                f"incident:{self.frozen.scope.incident_id}",reviewed_semantic_identity=reviewed_semantic_identity,
            exposure_group=exposure_group,origin=origin,candidate_id=candidate_id,origin_fingerprint=origin_fingerprint,
            profile=self.profile,required_release_checks_complete=required_release_checks_complete and self.scorable_rubric)

    def dedup_question(self,checkout,*,label="secrl-v2"):
        from ..generation.upstream import load_dataset_dedup
        native=load_dataset_dedup(checkout)["adapters"]
        adapter={**native.DEFAULT_ADAPTER,"tier_scheme":self.protocol.version,
                 "tier_map":{"VeryEasy":"very_easy","Easy":"easy","Medium":"medium","Hard":"hard"}}
        question=self.frozen.question
        evidence=sorted({f"{citation.table}#{citation.record_id}" for cp in self.frozen.checkpoints
                         for group in (cp.evidence,*cp.alternatives) for citation in group})
        original={**question,"id":self.frozen.identity,"tier":self.profile.band,
                  "checkpoint_status":self.frozen.checkpoint_status,"scorable_rubric":self.scorable_rubric,
                  "chain":[{"text":cp.objective,"evidence":[c.model_dump(mode="json") for c in cp.evidence],
                            "depends_on":list(cp.depends_on)} for cp in self.frozen.checkpoints],
                  "evidence":evidence,"time_scope":json.dumps(self.frozen.window.model_dump(mode="json"))}
        namespace=f"secrl:{self.frozen.source['snapshot_id']}:{self.frozen.source['serving_view_id']}"
        path=self.source.root/"native-runs"/"secrl-evaluations"/self.frozen.identity/"frozen.json"
        return native.convert_record(original,label,path,0,native.validate_adapter(adapter),namespace)


def load_native_evaluation(source,protocol,identity,*,verdict_id=None,
                           scoring_policy:CheckpointScoringPolicy=GROUNDED_CP_POLICY):
    check_scoring_policy(scoring_policy)
    source.lease.check_ownership()
    frozen,root=checked_frozen(source,protocol,identity)
    validation=read_archive_document(source,root/"checkpoints.json")
    if validation.get("status")!=frozen.checkpoint_status:
        raise ValueError("native checkpoint validation differs from the frozen rubric")
    verdict=None
    if verdict_id is not None:
        if not isinstance(verdict_id,str) or len(verdict_id)!=64 or any(c not in "0123456789abcdef" for c in verdict_id):
            raise ValueError("invalid native verdict identity")
        value=read_archive_document(source,root/f"native-verdict-{verdict_id}.json")
        if json_digest(value)!=verdict_id:
            raise ValueError("native verdict identity mismatch")
        verdict=NativeVerdict.model_validate_json(json.dumps(value))
        if verdict.frozen_fingerprint!=identity or verdict.question!=frozen.question:
            raise ValueError("native verdict belongs to a different frozen question")
    trials=[]
    for plan in schedule(identity,protocol):
        stored=NativeTrialArchive.model_validate_json(json.dumps(read_archive_document(source,root/plan.trial_id/"outcome.json")))
        if stored.frozen_fingerprint!=identity or stored.result.plan!=plan:
            raise ValueError("native trial source/protocol/model/schedule mismatch")
        observations=[observation.model_dump(mode="json") for observation in stored.observations]
        previous=0
        captures=[]
        for observation in stored.observations:
            if (not previous<observation.attempt<=stored.result.sql_attempts
                    or observation.step>stored.result.model_turns):
                raise ValueError("native observation does not belong to an issued trial step/attempt")
            previous=observation.attempt
            archived=read_archive_document(source,root/plan.trial_id/f"observation-{observation.attempt}.json")
            if archived!=observation.model_dump(mode="json"):
                raise ValueError("native standalone observation and trial archive disagree")
            if observation.error is None:
                if observation.source.model_dump(mode="json")!=frozen.source:
                    raise ValueError("native observation belongs to another public source")
                captures.append(CapturedQuery(
                    step=observation.step,attempt=observation.attempt,query=observation.query,
                    columns=observation.columns,rows=observation.rows,source=observation.source,engine=observation.engine,
                    query_sha256=hashlib.sha256(observation.query.encode()).hexdigest(),
                    result_sha256=json_digest({"columns":observation.columns,"rows":observation.rows})))
        if any(step<1 or step>stored.result.model_turns for step,_ in stored.findings):
            raise ValueError("native finding lies outside the retained model conversation")
        original=stored.result
        data=original.model_dump(mode="json")
        if original.status=="complete":
            if (not stored.ownership.get("closed") or not stored.ownership.get("port_closed")
                    or not stored.ownership.get("client_closed") or stored.ownership.get("cleanup_errors")):
                raise ValueError("completed native trial lacks proven closed owners")
            if not isinstance(original.submission,dict) or "answer" not in original.submission:
                raise ValueError("completed native trial lacks its original answer")
            data["semantic_correct"]=answer_matches(source.modules,frozen.question["answer"],original.submission["answer"])
        data["captures"]=[capture.model_dump(mode="json") for capture in captures]
        result=TrialResult.model_validate_json(json.dumps(data))
        trials.append({"result":result,"recorded_result":original.model_dump(mode="json"),
                       "observations":observations,"findings":stored.findings,
                       "checkpoint_errors":list(stored.checkpoint_errors),"ownership":stored.ownership,
                       "recorded_checkpoint_grade":stored.checkpoint_grade,
                       "checkpoint_grade":grade_checkpoints(source.modules,frozen,observations,stored.findings,
                                                            scoring_policy=scoring_policy)})
    source.lease.check_ownership()
    evaluation=NativeEvaluation(source,protocol,frozen,validation,trials,verdict,scoring_policy=scoring_policy)
    checkpoint=source.ledger.next_id("native-regrade")
    source.ledger.reserve(checkpoint,"native_regrade",{})
    source.ledger.settle(checkpoint,{})
    data=evaluation.export()
    evaluation.grade_artifact=root/f"grade-{json_digest(data)}.json"
    publish(source.ledger,evaluation.grade_artifact,data)
    return evaluation
