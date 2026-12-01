# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Bounded operational retry policy, provider error classification and reservation estimates."""

import re
from typing import Annotated

from pydantic import Field, model_validator

from ...snapshot.contracts import Contract
from .sdk import retry_after_seconds
from .spec import TransportSpec

_PROVIDER_REFUSAL_CODES = frozenset(
    {
        "content_filter",
        "content_filtered",
        "content_policy_violation",
        "safety_violation",
        "safety_refusal",
        "policy_violation",
        "responsible_ai_policy_violation",
        "content_policy_error",
        "model_refusal",
        "refusal",
    }
)


def confirmed_provider_refusal(body):
    if not isinstance(body, dict):
        return False
    fields = body.get("error", body)
    codes = {
        value.casefold()
        for key in ("code", "type")
        if isinstance(fields, dict) and isinstance(value := fields.get(key), str)
    }
    return bool(codes & _PROVIDER_REFUSAL_CODES)


def explicit_http400_policy_refusal(body):
    if not isinstance(body, dict):
        return False
    if "error" in body:
        if set(body) != {"error"}:
            return False
        fields = body["error"]
    else:
        fields = body
    if (
        not isinstance(fields, dict)
        or set(fields) - {"code", "type", "message", "param"}
        or fields.get("param") is not None
    ):
        return False
    code, kind, message = (fields.get(key) for key in ("code", "type", "message"))
    if any(value is not None and not isinstance(value, str) for value in (code, kind, message)):
        return False
    explicit = "Invalid prompt: your prompt was flagged as potentially violating our usage policy."
    messages = (
        explicit,
        explicit + " Please try again with a different prompt: "
        "https://platform.openai.com/docs/guides/reasoning#advice-on-prompting",
    )
    if message is not None and message not in messages:
        return False
    if confirmed_provider_refusal(fields):
        return (code is None or code in _PROVIDER_REFUSAL_CODES) and (
            kind is None or kind == "invalid_request_error" or kind in _PROVIDER_REFUSAL_CODES
        )
    return code == "invalid_request_body" and kind in (None, "invalid_request_error") and message in messages


class TeacherRetryPolicy(Contract):
    max_operational_retries: Annotated[int, Field(ge=0)] = 2
    backoff_seconds: Annotated[float, Field(ge=0)] = 0.25
    max_backoff_seconds: Annotated[float, Field(ge=0)] = 60.0

    @model_validator(mode="after")
    def bounded_backoff(self):
        if self.backoff_seconds > self.max_backoff_seconds:
            raise ValueError("configured teacher backoff exceeds its finite maximum")
        return self


def _temporary_rate_limit(error):
    body = getattr(error, "body", None)
    fields = body.get("error", body) if isinstance(body, dict) else {}
    codes = {
        value.casefold()
        for key in ("code", "type")
        if isinstance(fields, dict) and isinstance(value := fields.get(key), str)
    }
    terminal = {
        "insufficient_quota",
        "quota_exceeded",
        "billing_hard_limit_reached",
        "billing_not_active",
        "billing_error",
        "account_deactivated",
        "invalid_api_key",
        "authentication_error",
        "permission_denied",
        "payment_required",
        "organization_quota_exceeded",
    }
    if codes & terminal:
        return False, 0.0
    response = getattr(error, "response", None)
    headers = response.headers if response is not None else {}
    raw_ms = headers.get("retry-after-ms")
    raw = headers.get("retry-after")
    if raw_ms is not None and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", raw_ms.strip()):
        return False, 0.0
    try:
        delay = (
            retry_after_seconds(raw_ms) / 1000
            if raw_ms is not None
            else retry_after_seconds(raw)
            if raw is not None
            else 0.0
        )
    except (ValueError, TypeError, OverflowError):
        return False, 0.0
    return bool(
        raw_ms is not None
        or raw is not None
        or codes
        & {
            "rate_limit",
            "rate_limit_error",
            "rate_limit_exceeded",
            "requests_per_minute",
            "tokens_per_minute",
        }
    ), delay


def planned_teacher_envelope(
    spec: TransportSpec, logical_requests: int, *, output_tokens=None, retry_policy=None
):
    policy = retry_policy or TeacherRetryPolicy()
    output = spec.generation.max_completion_tokens if output_tokens is None else output_tokens
    if (
        spec.role != "nonstudent"
        or type(logical_requests) is not int
        or logical_requests < 0
        or type(output) is not int
        or not 0 < output <= spec.generation.max_completion_tokens
    ):
        raise ValueError("prospective teacher envelope requires finite role-bound request/output counts")
    attempts = logical_requests * (1 + policy.max_operational_retries)
    return {
        "model_requests": attempts,
        "nonstudent_requests": attempts,
        "retries": logical_requests * policy.max_operational_retries,
        "input_tokens": attempts * spec.input_token_limit,
        "output_tokens": attempts * output,
        "total_tokens": attempts * (spec.input_token_limit + output),
        "spend_microusd": attempts * spec.price.cost(spec.input_token_limit, output),
    }
