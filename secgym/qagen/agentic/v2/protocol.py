# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Versioned v2 empirical protocol; legacy labels and source receipts are not reinterpreted."""

import hashlib
import json
from typing import Annotated, Literal

from pydantic import Field, model_serializer, model_validator

from ..snapshot.contracts import Contract, Digest, Text, fingerprint
from ..snapshot.query import Scalar
from .runtime.budget import ModelAccountingPolicy
from .source.lifecycle import SourceIdentity

PROTOCOL_VERSION = "secrl-v2-bootstrap-25sql-3x3-v1"
NATIVE_FRAMING_PROTOCOL_VERSION = "secrl-v2-bootstrap-25sql-3x3-native-framing-v2"
NATIVE_422_PROTOCOL_VERSION = "secrl-v2-bootstrap-25sql-3x3-native-422-v3"
NATIVE_400_REFUSAL_PROTOCOL_VERSION = "secrl-v2-bootstrap-25sql-3x3-native-refusal400-v4"
NATIVE_FRAMING_PROTOCOL_VERSIONS = (
    NATIVE_FRAMING_PROTOCOL_VERSION,NATIVE_422_PROTOCOL_VERSION,NATIVE_400_REFUSAL_PROTOCOL_VERSION)
PROVIDER_422_POLICY = "same-context-unclassified-http422-once-v1"
PROVIDER_400_REFUSAL_POLICY = "explicit-http400-policy-refusal-terminal-v1"
STUDENT_LENGTH_REWRITE_POLICY = "student-output-length-rewrite-v1"
BENCHMARK_PURPOSE_POLICY = "cyber-security-benchmark-purpose-v1"
BENCHMARK_PURPOSE = "We are creating a cyber-security benchmark intended to improve agentic SoC operations"
INCIDENTS = (5, 34, 36, 38, 39, 55, 133, 134, 166, 322)
SCOPES = tuple(f"incident:{number}" for number in INCIDENTS) + ("tenant",)
Band = Literal["VeryEasy", "Easy", "Medium", "Hard", "mixed", "unmeasured"]
Family = Literal["Luna", "Astra", "Sol"]


def json_digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                     allow_nan=False).encode()).hexdigest()


class CapturedQuery(Contract):
    step: Annotated[int, Field(ge=0)]
    attempt: Annotated[int, Field(ge=1, le=25)]
    query: Text
    columns: tuple[str, ...]
    rows: tuple[tuple[Scalar, ...], ...]
    source: SourceIdentity
    engine: Literal["duckdb", "mysql"]
    query_sha256: Digest
    result_sha256: Digest

    @model_validator(mode="after")
    def exact_capture(self):
        if self.query_sha256 != hashlib.sha256(self.query.encode()).hexdigest() or self.result_sha256 != json_digest({
            "columns": self.columns, "rows": self.rows,
        }):
            raise ValueError("captured query/result identity mismatch")
        if any(len(row) != len(self.columns) for row in self.rows):
            raise ValueError("captured row/column shape mismatch")
        return self


class PanelModel(Contract):
    family: Family
    model_id: Text
    settings: dict

    @model_validator(mode="after")
    def reserved_settings(self):
        if {"use_cache", "tag", "trial_id", "max_tokens", "required","capture_output_limit",
            "capture_author_output_limit","capture_scout_output_limit","length_rewrite_of"} & self.settings.keys():
            raise ValueError("model settings cannot override trial identity, cache policy or output bounds")
        return self


class EvaluationProtocol(Contract):
    version: Literal["secrl-v2-bootstrap-25sql-3x3-v1",
                     "secrl-v2-bootstrap-25sql-3x3-native-framing-v2",
                     "secrl-v2-bootstrap-25sql-3x3-native-422-v3",
                     "secrl-v2-bootstrap-25sql-3x3-native-refusal400-v4"] = PROTOCOL_VERSION
    models: tuple[PanelModel, ...]
    trials_per_model: Literal[3] = 3
    sql_attempt_limit: Literal[25] = 25
    max_model_turns: Annotated[int, Field(ge=26)]
    output_token_limit: Annotated[int, Field(gt=0)]
    model_timeout_seconds: Annotated[int, Field(gt=0)]
    wall_limit_seconds: Annotated[int, Field(gt=0)] | None
    caching_policy: Literal["independent-no-answer-cache"] = "independent-no-answer-cache"
    model_accounting_policy: ModelAccountingPolicy = "enforced"
    student_length_rewrite_policy: Literal["student-output-length-rewrite-v1"] | None = None
    student_initial_context_policy: Literal["cyber-security-benchmark-purpose-v1"] | None = None
    student_provider_422_policy: Literal["same-context-unclassified-http422-once-v1"] | None = None
    student_provider_400_refusal_policy: Literal["explicit-http400-policy-refusal-terminal-v1"] | None = None

    @model_serializer(mode="wrap")
    def historical_serialization(self,handler):
        data=handler(self)
        if self.model_accounting_policy=="enforced":
            data.pop("model_accounting_policy",None)
        if self.student_length_rewrite_policy is None:
            data.pop("student_length_rewrite_policy",None)
        if self.student_initial_context_policy is None:
            data.pop("student_initial_context_policy",None)
        if self.student_provider_422_policy is None:
            data.pop("student_provider_422_policy",None)
        if self.student_provider_400_refusal_policy is None:
            data.pop("student_provider_400_refusal_policy",None)
        return data

    @model_validator(mode="after")
    def full_panel(self):
        if (self.version in (NATIVE_422_PROTOCOL_VERSION,NATIVE_400_REFUSAL_PROTOCOL_VERSION))!=(
                self.student_provider_422_policy==PROVIDER_422_POLICY):
            raise ValueError("student HTTP422 retry semantics require their new prospective protocol version")
        if (self.version==NATIVE_400_REFUSAL_PROTOCOL_VERSION)!=(
                self.student_provider_400_refusal_policy==PROVIDER_400_REFUSAL_POLICY):
            raise ValueError("student HTTP400 refusal semantics require their new prospective protocol version")
        if tuple(model.family for model in self.models) != ("Luna", "Astra", "Sol") or len({
            model.model_id for model in self.models
        }) != 3:
            raise ValueError("the ordered full Luna/Astra/Sol panel requires three distinct deployed model IDs")
        return self


def initial_student_context(protocol: EvaluationProtocol,system: str) -> str:
    if protocol.student_initial_context_policy is None or BENCHMARK_PURPOSE in system.splitlines():
        return system
    return system+"\n"+BENCHMARK_PURPOSE


class TrialPlan(Contract):
    task_fingerprint: Digest
    protocol_fingerprint: Digest
    model: PanelModel
    trial_index: Literal[0, 1, 2]
    trial_id: Text


class TrialResult(Contract):
    plan: TrialPlan
    status: Literal["complete", "api_error", "environment_error", "grader_error",
                    "interface_unresolved", "turn_limit", "wall_limit", "output_limit", "unmeasured", "cancelled",
                    "refused", "provider_error_422"]
    semantic_correct: bool | None
    support_status: Literal["unmeasured", "supported", "unsupported"] = "unmeasured"
    citation_compliance: bool | None = None
    checkpoint_progress: float | None = None
    available_support: bool | None = None
    final_evidence_support: bool | None = None
    format_compliance: bool | None = None
    sql_attempts: Annotated[int, Field(ge=0, le=25)]
    model_turns: Annotated[int, Field(ge=0)]
    answer: object = None
    submission: dict | None = None
    trace: tuple[dict, ...] = ()
    captures: tuple[CapturedQuery, ...] = ()
    error: str | None = None
    elapsed_seconds: Annotated[float, Field(ge=0, description=(
        "Solver observation/evaluation cutoff; excludes terminal event publication and later durable finalization/cleanup."
    ))]

    @model_validator(mode="after")
    def measured_only_when_complete(self):
        if (self.status == "complete") != (self.semantic_correct is not None):
            raise ValueError("only a valid completed trial has a semantic success/nonsolve observation")
        return self


class EmpiricalProfile(Contract):
    task_fingerprint: Digest
    protocol_fingerprint: Digest
    validity: Literal["valid", "invalid", "unresolved"]
    trials: tuple[TrialResult, ...]
    band: Band
    successes: dict[str, int | None]
    release_band_eligible: bool
    interpretation: Literal["provisional-observed-performance-not-intrinsic-difficulty"] = (
        "provisional-observed-performance-not-intrinsic-difficulty"
    )

    @model_validator(mode="after")
    def consistent_observations(self):
        if len(self.trials) != 9 or {(trial.plan.model.family, trial.plan.trial_index) for trial in self.trials} != {
            (family, index) for family in ("Luna", "Astra", "Sol") for index in range(3)
        }:
            raise ValueError("retain the complete pre-scheduled nine-outcome vector")
        if any(trial.plan.task_fingerprint != self.task_fingerprint
               or trial.plan.protocol_fingerprint != self.protocol_fingerprint for trial in self.trials):
            raise ValueError("profile trial binding mismatch")
        for family in ("Luna", "Astra", "Sol"):
            trials = [trial for trial in self.trials if trial.plan.model.family == family]
            if len({fingerprint(trial.plan.model) for trial in trials}) != 1 or any(
                trial.plan.trial_id != f"{self.task_fingerprint}:{self.protocol_fingerprint}:{family}:{trial.plan.trial_index}"
                for trial in trials
            ):
                raise ValueError("trial identities/settings changed within a scheduled panel")
        expected = {
            family: sum(trial.semantic_correct is True for trial in self.trials if trial.plan.model.family == family)
            if all(trial.status == "complete" for trial in self.trials if trial.plan.model.family == family)
            else None for family in ("Luna", "Astra", "Sol")
        }
        measured = self.validity == "valid" and all(trial.status == "complete" for trial in self.trials)
        band = _band(expected) if measured else "unmeasured"
        if self.successes != expected or self.band != band or self.release_band_eligible != (band in ("Easy", "Medium", "Hard")):
            raise ValueError("profile band/successes/eligibility contradict its retained observations")
        return self


def _band(successes: dict[str, int | None]) -> Band:
    luna, astra, sol = (successes[family] for family in ("Luna", "Astra", "Sol"))
    if luna is None or astra is None or sol is None:
        return "unmeasured"
    if astra >= 2 and sol >= 2:
        return "VeryEasy" if luna == 3 else "Easy" if luna in (1, 2) else "Medium"
    return "Hard" if luna <= 1 else "mixed"


def schedule(task_fingerprint: str, protocol: EvaluationProtocol) -> tuple[TrialPlan, ...]:
    protocol_id = fingerprint(protocol)
    return tuple(
        TrialPlan(task_fingerprint=task_fingerprint, protocol_fingerprint=protocol_id, model=model,
                  trial_index=index, trial_id=f"{task_fingerprint}:{protocol_id}:{model.family}:{index}")
        for model in protocol.models for index in range(3)
    )


def profile(task_fingerprint: str, protocol: EvaluationProtocol, results: tuple[TrialResult, ...], *,
            validity: Literal["valid", "invalid", "unresolved"]) -> EmpiricalProfile:
    planned = schedule(task_fingerprint, protocol)
    expected = {plan.trial_id: plan for plan in planned}
    seen = set()
    for result in results:
        if result.plan.trial_id in seen or expected.get(result.plan.trial_id) != result.plan:
            raise ValueError("unexpected/duplicate trial or changed scheduled model/settings; no best-repeat selection")
        if (result.status == "complete" and protocol.wall_limit_seconds is not None
                and result.elapsed_seconds >= protocol.wall_limit_seconds):
            raise ValueError("a completed trial at/after the protocol deadline cannot enter tiering")
        seen.add(result.plan.trial_id)
    results = tuple(next((result for result in results if result.plan == plan), TrialResult(
        plan=plan, status="unmeasured", semantic_correct=None, sql_attempts=0, model_turns=0,
        error="scheduled trial not measured", elapsed_seconds=0.0,
    )) for plan in planned)
    successes = {
        model.family: sum(result.semantic_correct is True for result in results if result.plan.model.family == model.family)
        if len([result for result in results if result.plan.model.family == model.family and result.status == "complete"]) == 3
        else None for model in protocol.models
    }
    band: Band = "unmeasured"
    if validity == "valid" and len(results) == 9 and all(result.status == "complete" for result in results):
        band = _band(successes)
    return EmpiricalProfile(
        task_fingerprint=task_fingerprint, protocol_fingerprint=fingerprint(protocol), validity=validity,
        trials=results, band=band, successes=successes, release_band_eligible=band in ("Easy", "Medium", "Hard"),
    )
