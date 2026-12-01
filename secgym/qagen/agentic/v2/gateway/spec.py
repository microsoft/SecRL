# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Role-bound transport configuration, catalog checks and supported wire policies."""

from typing import Annotated, Literal

from pydantic import Field, model_serializer, model_validator

from ...snapshot.contracts import Contract, Digest
from ..protocol import json_digest
from .pricing import CopilotCreditTariff, CopilotReportedUsage, TokenPrice
from .sdk import AzureGenerationConfig
from .tokens import INPUT_POLICY

NATIVE_JSON_POLICY = "responses-native-json-object-v1"
STUDENT_FRAMING_POLICY = "student-native-json-framing-v1"
AUTHOR_LENGTH_REWRITE_POLICY = "native-author-length-rewrite-v1"
SCOUT_LENGTH_REWRITE_POLICY = "native-scout-length-rewrite-v1"
NATIVE_MODEL_TIMING_POLICY = "native-sdk-model-timing-v1"


class TransportSpec(Contract):
    generation: AzureGenerationConfig
    input_token_limit: Annotated[int, Field(gt=0)]
    context_token_limit: Annotated[int, Field(gt=0)]
    token_counter_identity: Digest
    input_bound_policy: Literal["owned-injected-counter", "catalog-context-ceiling-o200k-diagnostic-v1"] = (
        "owned-injected-counter"
    )
    capability_evidence: Digest
    price: TokenPrice | CopilotCreditTariff | CopilotReportedUsage
    temperature_policy: Literal["explicitly-omit-upstream-temperature"]
    role: Literal["student", "nonstudent"]
    nonstudent_output_policy: Literal["responses-native-json-object-v1"] | None = None
    student_output_policy: Literal["student-native-json-framing-v1"] | None = None
    model_timing_policy: Literal["native-sdk-model-timing-v1"] | None = None
    initial_context_policy: Literal["cyber-security-benchmark-purpose-v1"] | None = None
    provider_422_policy: Literal["same-context-unclassified-http422-once-v1"] | None = None
    provider_400_refusal_policy: Literal["explicit-http400-policy-refusal-terminal-v1"] | None = None

    @model_serializer(mode="wrap")
    def historical_serialization(self, handler):
        result = handler(self)
        if self.nonstudent_output_policy is None:
            result.pop("nonstudent_output_policy", None)
        if self.student_output_policy is None:
            result.pop("student_output_policy", None)
        if self.model_timing_policy is None:
            result.pop("model_timing_policy", None)
        for key in ("initial_context_policy", "provider_422_policy", "provider_400_refusal_policy"):
            if getattr(self, key) is None:
                result.pop(key, None)
        return result

    @model_validator(mode="after")
    def explicit_local_bound(self):
        if self.initial_context_policy is not None and self.role != "nonstudent":
            raise ValueError(
                "teacher initial context is nonstudent-only; student context belongs to its protocol"
            )
        if self.nonstudent_output_policy is not None and self.role != "nonstudent":
            raise ValueError(
                "native JSON-object output policy is nonstudent-only; student wire must remain unchanged"
            )
        if self.student_output_policy is not None and self.role != "student":
            raise ValueError("native student framing cannot be applied to nonstudent roles")
        if self.generation.gateway is None or self.generation.forward_default is not None:
            raise ValueError(
                "v2 smoke transport requires the preserved explicit local gateway; no provider fallback"
            )
        if self.input_bound_policy == INPUT_POLICY:
            exceeds = (
                max(self.input_token_limit, self.generation.max_completion_tokens) > self.context_token_limit
            )
        else:
            exceeds = (
                self.input_token_limit + self.generation.max_completion_tokens > self.context_token_limit
            )
        if exceeds:
            raise ValueError("input plus output reservation exceeds the reviewed model context")
        if (
            isinstance(self.price, (CopilotCreditTariff, CopilotReportedUsage))
            and self.price.model_id != self.generation.deployment
        ):
            raise ValueError("Copilot tariff and exact deployment identity differ")
        return self


def validate_catalog_binding(spec: TransportSpec, observation: dict):
    """Validate availability metadata only; this does not establish entitlement, tokenizer framing or USD prices."""
    gateway = spec.generation.gateway
    if (
        gateway is None
        or observation.get("http_status") != 200
        or observation.get("endpoint") != gateway.base_url + "/models"
    ):
        raise ValueError(
            "model configuration requires the successful exact preserved-gateway catalog observation"
        )
    models = observation.get("models")
    if not isinstance(models, list) or any(not isinstance(model, dict) for model in models):
        raise ValueError("catalog observation is missing its advertised model inventory")
    matches = [model for model in models if model.get("id") == spec.generation.deployment]
    if len(matches) != 1 or json_digest(matches[0]) != spec.capability_evidence:
        raise ValueError(
            "exact advertised model/capability identity is absent or changed; no alias substitution"
        )
    model = matches[0]
    if isinstance(spec.price, CopilotCreditTariff):
        spec.price.corroborate_catalog(model)
    if isinstance(spec.price, CopilotReportedUsage) and (
        spec.price.evidence != json_digest(model)
        or model.get("policy", {}).get("state") != "enabled"
        or model.get("capabilities", {}).get("tokenizer") != "o200k_base"
    ):
        raise ValueError("reported-only testing usage requires the exact enabled catalog model/tokenizer")
    capabilities = model.get("capabilities", {})
    if not isinstance(capabilities, dict):
        raise ValueError("catalog model capabilities must be an object")
    limits = capabilities.get("limits", {})
    supports = capabilities.get("supports", {})
    if not isinstance(limits, dict) or not isinstance(supports, dict):
        raise ValueError("catalog model limits/supports must be objects")
    endpoints = model.get("supported_endpoints", [])
    efforts = supports.get("reasoning_effort", [])
    if not isinstance(endpoints, list) or not isinstance(efforts, list):
        raise ValueError("catalog model endpoints/reasoning efforts must be arrays")
    numbers = tuple(
        limits.get(key) for key in ("max_prompt_tokens", "max_output_tokens", "max_context_window_tokens")
    )
    if any(type(value) is not int or value <= 0 for value in numbers):
        raise ValueError("catalog model has incomplete input/output/context limits")
    if (
        "/responses" not in endpoints
        or supports.get("tool_calls") is not True
        or supports.get("structured_outputs") is not True
        or spec.generation.reasoning_effort not in efforts
        or spec.input_token_limit > numbers[0]
        or spec.generation.max_completion_tokens > numbers[1]
        or spec.context_token_limit > numbers[2]
    ):
        raise ValueError(
            "configured Responses/reasoning/input/output/context settings exceed advertised capabilities"
        )
    return {
        "model_id": model["id"],
        "advertised_tokenizer": capabilities.get("tokenizer"),
        "metadata_only": True,
        "entitlement_verified": False,
        "inference_verified": False,
        "billing_currency_verified": False,
    }
