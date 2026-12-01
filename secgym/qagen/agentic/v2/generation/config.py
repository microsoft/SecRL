# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Configuration and binding checks for a native generation run."""

import json
import math
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, model_serializer, model_validator

from ...snapshot.contracts import Contract, PublicScope, Text, TimeWindow, fingerprint
from ...snapshot.query import QueryLimits
from ..evaluation.checkpoints import GROUNDED_CP_POLICY, CheckpointScoringPolicy
from ..gateway.pricing import CopilotCreditTariff, CopilotReportedUsage
from ..gateway.retry import TeacherRetryPolicy
from ..gateway.spec import (
    NATIVE_JSON_POLICY,
    NATIVE_MODEL_TIMING_POLICY,
    STUDENT_FRAMING_POLICY,
    TransportSpec,
    validate_catalog_binding,
)
from ..protocol import NATIVE_FRAMING_PROTOCOL_VERSIONS, EvaluationProtocol
from ..runtime.budget import RunLimits
from ..runtime.io import SourceSpec
from ..source.prepared import PreparedSourceRef
from .upstream import load_upstream


def native_llm_timeout_seconds(checkout):
    value = load_upstream(checkout)["settings"].get_settings().llm.timeout_s
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0 or int(value) != value:
        raise ValueError(
            "the native LLM timeout must be a positive whole number of seconds for this transport"
        )
    return int(value)


class NativeRunConfig(Contract):
    version: Literal["secrl-native-qualification-v1"] = "secrl-native-qualification-v1"
    execution: Literal["owned-native-test", "bounded-native-qualification"]
    upstream_checkout: Path
    source: SourceSpec
    scope: PublicScope
    window: TimeWindow
    alert_id: Text | None = None
    supplied_ioc: Text | None = None
    hypothesis: Text | None = None
    row_limit: Annotated[int, Field(gt=0)]
    edge_limit: Annotated[int, Field(gt=0)]
    bulk_limits: QueryLimits
    roles: dict[str, list[str] | str]
    teacher_specs: tuple[TransportSpec, ...]
    student_specs: tuple[TransportSpec, ...]
    catalog: dict
    protocol: EvaluationProtocol
    resources: RunLimits
    scout_actions: Annotated[int, Field(gt=0)]
    scout_revision_actions: Annotated[int, Field(ge=0)]
    author_actions: Annotated[int, Field(gt=0)]
    author_repairs: Annotated[int, Field(ge=0, le=1)]
    checkpoint_actions: Annotated[int, Field(gt=0)]
    max_checkpoints: Annotated[int, Field(gt=0, le=4)]
    run_name: Text = "qualification"
    minimum_free_bytes: Annotated[int, Field(ge=0)] = 0
    teacher_retry_policy: TeacherRetryPolicy = TeacherRetryPolicy()
    teacher_logical_call_limit: Annotated[int, Field(gt=0)] | None = None
    scout_output_tokens: Annotated[int, Field(gt=0)] | None = None
    author_output_tokens: Annotated[int, Field(gt=0)] | None = None
    author_length_rewrite_policy: Literal["native-author-length-rewrite-v1"] | None = None
    scout_length_rewrite_policy: Literal["native-scout-length-rewrite-v1"] | None = None
    tenant_start_context_policy: Literal["native-tenant-author-start-context-v1"] | None = None
    prepared_source: PreparedSourceRef | None = None
    g1_program_derivations: Literal[1, 2] = 1
    checkpoint_scoring_policy: CheckpointScoringPolicy = GROUNDED_CP_POLICY

    @model_serializer(mode="wrap")
    def omit_unused_prepared_source(self, handler):
        data = handler(self)
        if self.prepared_source is None:
            data.pop("prepared_source", None)
        if self.g1_program_derivations == 1:
            data.pop("g1_program_derivations", None)
        if self.checkpoint_scoring_policy == GROUNDED_CP_POLICY:
            data.pop("checkpoint_scoring_policy", None)
        if self.author_output_tokens is None:
            data.pop("author_output_tokens", None)
        if self.author_length_rewrite_policy is None:
            data.pop("author_length_rewrite_policy", None)
        if self.scout_length_rewrite_policy is None:
            data.pop("scout_length_rewrite_policy", None)
        if self.tenant_start_context_policy is None:
            data.pop("tenant_start_context_policy", None)
        return data

    def with_teacher_runtime(
        self,
        *,
        resources: RunLimits,
        timeout_seconds: int | None = None,
        retry_policy: TeacherRetryPolicy | None = None,
        scout_output_tokens: int | None = None,
        author_output_tokens: int | None = None,
        author_length_rewrite_policy: Literal["native-author-length-rewrite-v1"] | None = None,
        scout_length_rewrite_policy: Literal["native-scout-length-rewrite-v1"] | None = None,
        tenant_start_context_policy: Literal["native-tenant-author-start-context-v1"] | None = None,
    ):
        data = self.model_dump(mode="json")
        delegated = any(spec.model_timing_policy == NATIVE_MODEL_TIMING_POLICY for spec in self.teacher_specs)
        if timeout_seconds is None:
            timeout_seconds = native_llm_timeout_seconds(self.upstream_checkout) if delegated else 240
        if delegated and timeout_seconds != native_llm_timeout_seconds(self.upstream_checkout):
            raise ValueError("native SDK timing cannot be replaced by a SecRL teacher cutoff")
        for spec in data["teacher_specs"]:
            spec["generation"]["timeout_seconds"] = timeout_seconds
        data["teacher_retry_policy"] = (retry_policy or TeacherRetryPolicy()).model_dump(mode="json")
        data["resources"] = resources.model_dump(mode="json")
        if scout_output_tokens is not None:
            data["scout_output_tokens"] = scout_output_tokens
        if author_output_tokens is not None:
            data["author_output_tokens"] = author_output_tokens
        if author_length_rewrite_policy is not None:
            data["author_length_rewrite_policy"] = author_length_rewrite_policy
        if scout_length_rewrite_policy is not None:
            data["scout_length_rewrite_policy"] = scout_length_rewrite_policy
        if tenant_start_context_policy is not None:
            data["tenant_start_context_policy"] = tenant_start_context_policy
        return type(self).model_validate_json(json.dumps(data))

    def with_native_model_timing(self):
        timeout = native_llm_timeout_seconds(self.upstream_checkout)
        data = self.model_dump(mode="json")
        for collection in ("teacher_specs", "student_specs"):
            for spec in data[collection]:
                spec["generation"]["timeout_seconds"] = timeout
                spec["model_timing_policy"] = NATIVE_MODEL_TIMING_POLICY
        data["protocol"].update(model_timeout_seconds=timeout, wall_limit_seconds=None)
        students = {spec["generation"]["deployment"]: spec for spec in data["student_specs"]}
        for model in data["protocol"]["models"]:
            model["settings"]["transport_fingerprint"] = fingerprint(
                TransportSpec.model_validate_json(json.dumps(students[model["model_id"]]))
            )
        return type(self).model_validate_json(json.dumps(data))

    @model_validator(mode="after")
    def exact_bindings(self):
        if self.resources.resource_policy != "bounded":
            raise ValueError("native execution requires bounded resources, not metadata accounting-only")
        if self.protocol.model_accounting_policy != self.resources.model_accounting_policy:
            raise ValueError(
                "native protocol must prospectively bind the same model-accounting policy as its resources"
            )
        native_timing = any(
            spec.model_timing_policy is not None for spec in (*self.teacher_specs, *self.student_specs)
        )
        if native_timing:
            timeout = native_llm_timeout_seconds(self.upstream_checkout)
            if (
                self.resources.model_accounting_policy != "pipeline-testing"
                or self.protocol.wall_limit_seconds is not None
                or self.protocol.model_timeout_seconds != timeout
                or any(
                    spec.model_timing_policy != NATIVE_MODEL_TIMING_POLICY
                    or spec.generation.timeout_seconds != timeout
                    for spec in (*self.teacher_specs, *self.student_specs)
                )
            ):
                raise ValueError(
                    "future native model timing requires SDK-only pinned timeout bindings and no student trial cutoff"
                )
        elif self.protocol.wall_limit_seconds is None:
            raise ValueError("a disabled student trial cutoff requires explicit native SDK timing")
        if self.resources.model_accounting_policy != "pipeline-testing" and any(
            isinstance(spec.price, CopilotReportedUsage)
            for spec in (*self.teacher_specs, *self.student_specs)
        ):
            raise ValueError(
                "reported-only model usage is pipeline-testing-only; enforced admission requires a tariff"
            )
        if "/" in self.run_name or "\\" in self.run_name or self.run_name in (".", ".."):
            raise ValueError("native run name must remain within its private output root")
        if (
            self.teacher_logical_call_limit is not None
            and self.teacher_logical_call_limit > self.resources.caps["nonstudent_requests"]
        ):
            raise ValueError("logical teacher calls exceed the finite transport-attempt allowance")
        planned = [model.model_id for model in self.protocol.models for _ in range(3)]
        if self.roles.get("solvers") != planned:
            raise ValueError("native qualification routes must equal the exact nine-trial schedule")
        teachers = {spec.generation.deployment: spec for spec in self.teacher_specs}
        students = {spec.generation.deployment: spec for spec in self.student_specs}
        expected = {
            model
            for role, value in self.roles.items()
            if role != "solvers"
            for model in (value if isinstance(value, list) else [value])
            if model
        }
        if (
            set(teachers) != expected
            or len(teachers) != len(self.teacher_specs)
            or any(spec.role != "nonstudent" for spec in self.teacher_specs)
        ):
            raise ValueError("every configured native teacher route needs one explicit nonstudent transport")
        scout_models = [
            *self.roles.get("explore", []),
            *([self.roles["fallback"]] if self.roles.get("fallback") else []),
        ]
        if self.scout_output_tokens is not None and any(
            self.scout_output_tokens > teachers[model].generation.max_completion_tokens
            for model in scout_models
        ):
            raise ValueError("scout output allocation exceeds its exact teacher transport ceiling")
        if self.author_output_tokens is not None and any(
            self.author_output_tokens > teachers[model].generation.max_completion_tokens
            for model in scout_models
        ):
            raise ValueError("author output allocation exceeds its exact teacher transport ceiling")
        if self.author_length_rewrite_policy is not None and self.author_output_tokens is None:
            raise ValueError("author length rewrite requires its explicit existing output allocation")
        if self.scout_length_rewrite_policy is not None and self.scout_output_tokens is None:
            raise ValueError("scout length rewrite requires its explicit existing output allocation")
        if self.tenant_start_context_policy is not None and self.scope.mode != "tenant":
            raise ValueError("tenant author start context cannot change incident behavior")
        if set(students) != {model.model_id for model in self.protocol.models} or len(students) != 3:
            raise ValueError("every scheduled student needs one exact transport")
        for model in self.protocol.models:
            spec = students[model.model_id]
            if (
                spec.role != "student"
                or model.settings.get("transport_fingerprint") != fingerprint(spec)
                or spec.generation.max_completion_tokens != self.protocol.output_token_limit
                or spec.generation.timeout_seconds > self.protocol.model_timeout_seconds
            ):
                raise ValueError("student settings differ from the frozen effective protocol")
            expected = (
                STUDENT_FRAMING_POLICY if self.protocol.version in NATIVE_FRAMING_PROTOCOL_VERSIONS else None
            )
            if spec.student_output_policy != expected:
                raise ValueError("student framing policy differs from its explicit protocol version")
            if spec.provider_422_policy != self.protocol.student_provider_422_policy:
                raise ValueError("student HTTP422 policy differs from its frozen protocol")
            if spec.provider_400_refusal_policy != self.protocol.student_provider_400_refusal_policy:
                raise ValueError("student HTTP400 refusal policy differs from its frozen protocol")
            validate_catalog_binding(spec, self.catalog)
        if self.scope.mode == "incident":
            if self.alert_id is None or self.supplied_ioc is not None or self.hypothesis is not None:
                raise ValueError("incident qualification requires its actual source alert only")
        elif self.alert_id is not None or self.supplied_ioc is None or self.hypothesis is None:
            raise ValueError("tenant qualification requires its supplied IOC/hypothesis, not a fake alert")
        if self.execution == "bounded-native-qualification":
            if (
                self.protocol.output_token_limit != 16384
                or self.source.query_limits.timeout_ms != 30000
                or self.minimum_free_bytes == 0
                or any(
                    spec.generation.reasoning_effort != "medium"
                    or spec.generation.max_completion_tokens != 16384
                    or not (
                        isinstance(spec.price, CopilotCreditTariff)
                        or self.resources.model_accounting_policy == "pipeline-testing"
                        and isinstance(spec.price, CopilotReportedUsage)
                    )
                    for spec in (*self.teacher_specs, *self.student_specs)
                )
                or any(spec.nonstudent_output_policy != NATIVE_JSON_POLICY for spec in self.teacher_specs)
            ):
                raise ValueError(
                    "real qualification requires medium/16K/30s source SQL/official-credit/native teacher-JSON bindings and a nonzero free-space guard"
                )
        return self
