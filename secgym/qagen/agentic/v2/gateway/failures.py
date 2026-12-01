# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Typed request failures and retention of their original transport evidence."""

import asyncio
import hashlib
import json
from typing import Literal, TypedDict


class ProviderRequestCancelled(asyncio.CancelledError):
    pass


class ProviderCompletionError(RuntimeError):
    pass


class LocalModelFailure:
    local_response_origin: dict[str, object] | None = None


class ResponseOutputLimit(LocalModelFailure, ValueError):
    def __init__(self, request_id, input_sha256, response, output_limit, *, role, include_commentary=False):
        self.request_id, self.input_sha256 = request_id, input_sha256
        self.response, self.output_limit = response, output_limit
        messages = [item for item in response["output"] if item["type"] == "message"]
        final = [item for item in messages if item.get("phase") == "final_answer"]
        selected = (
            messages
            if include_commentary
            else final
            if len(final) == 1
            else messages
            if len(messages) == 1 and messages[0].get("phase") is None
            else []
        )
        if include_commentary:
            self.partial_text = json.dumps(
                [
                    {
                        "phase": item.get("phase"),
                        "status": item.get("status"),
                        "text": "".join(part["text"] for part in item["content"]),
                    }
                    for item in selected
                ],
                ensure_ascii=False,
            )
        else:
            self.partial_text = "".join(part["text"] for item in selected for part in item["content"])
        super().__init__(role + " response is incomplete at its authenticated requested output cap")


class StudentOutputLimit(ResponseOutputLimit):
    def __init__(self, request_id, input_sha256, response, output_limit):
        super().__init__(request_id, input_sha256, response, output_limit, role="student")


class AuthorOutputLimit(ResponseOutputLimit):
    def __init__(self, request_id, input_sha256, response, output_limit):
        super().__init__(
            request_id, input_sha256, response, output_limit, role="author", include_commentary=True
        )


class ScoutOutputLimit(ResponseOutputLimit):
    def __init__(self, request_id, input_sha256, response, output_limit):
        super().__init__(
            request_id, input_sha256, response, output_limit, role="scout", include_commentary=True
        )


class AuthorLengthRewriteLimit(LocalModelFailure, ProviderCompletionError):
    def __init__(self, message, origin=None):
        self.local_response_origin = origin
        super().__init__(message)


class ScoutLengthRewriteLimit(AuthorLengthRewriteLimit):
    pass


def _bind_local_failure(error, client, path, model, body_hash, fault, receipt):
    def artifact(member):
        body = member.read_bytes()
        return {
            "path": str(member.resolve()),
            "sha256": hashlib.sha256(body).hexdigest(),
            "size_bytes": len(body),
            "kind": "json",
        }

    error.local_response_origin = {
        "version": "verified-local-model-response-v1",
        "fault": fault,
        "request_id": path.name.replace("model-", "model:", 1),
        "model": model,
        "role": client.spec.role,
        "input_sha256": body_hash,
        "request": artifact(path / "request.json"),
        "receipt": artifact(receipt),
        "ledger": str(client.ledger.path.resolve()),
    }
    return error


class ResponseHistoryMismatch(ValueError):
    def __init__(self, diagnostics):
        self.diagnostics = diagnostics
        self.retention_errors = []
        super().__init__("saved Responses reasoning is not attached to its exact assistant context")


class RequestTimeoutDiagnostics(TypedDict):
    request_id: str
    model: str
    tag: str | None
    configured_timeout_seconds: float
    effective_timeout_seconds: float
    elapsed_seconds: float
    deadline_source: Literal["configured_request_timeout", "remaining_work_deadline"]
    timeout_source: Literal["local_async_wait", "sdk_api_timeout", "worker_timeout"]
    worker_joined: bool
    worker_cancelled: bool
    usage_unsettled: bool
    remote_completion: Literal["unknown"]


class RequestRetentionError(TypedDict):
    stage: Literal["unknown_accounting", "error_publication"]
    type: str
    detail: str


class OperationalRetryContext(TypedDict):
    request_id: str
    input_sha256: str
    continuation_allowed: bool
    retry_after_seconds: float


class ProviderRequestTimeout(LocalModelFailure, TimeoutError):
    def __init__(self, diagnostics: RequestTimeoutDiagnostics):
        self.diagnostics = diagnostics
        self.retention_errors: list[RequestRetentionError] = []
        self.retry_context: OperationalRetryContext | None = None
        super().__init__("Responses request timed out; " + json.dumps(diagnostics, sort_keys=True))


class ProviderAPITimeout(LocalModelFailure, ProviderCompletionError):
    def __init__(self, diagnostics: RequestTimeoutDiagnostics):
        self.diagnostics = diagnostics
        self.retention_errors: list[RequestRetentionError] = []
        self.retry_context: OperationalRetryContext | None = None
        super().__init__("Responses SDK/API timeout; " + json.dumps(diagnostics, sort_keys=True))


class ProviderTransientError(LocalModelFailure, ProviderCompletionError):
    def __init__(self, request_id, model, tag, error_type, status):
        self.request_context = {
            "request_id": request_id,
            "model": model,
            "tag": tag,
            "error_type": error_type,
            "status": status,
        }
        self.retention_errors: list[RequestRetentionError] = []
        self.retry_context: OperationalRetryContext | None = None
        super().__init__(
            "Transient provider transport failure; " + json.dumps(self.request_context, sort_keys=True)
        )


class ProviderUnclassified422(ProviderTransientError):
    """Unclassified HTTP422, not evidence of a safety refusal."""


class ProviderPolicyRefusal(ProviderTransientError):
    """Structured provider safety/policy refusal; never a retry target."""


def _note_provider_retention_error(
    primary: ProviderRequestTimeout | ProviderAPITimeout | ProviderTransientError,
    stage: Literal["unknown_accounting", "error_publication"],
    error: Exception,
):
    detail = str(error)[:500]
    primary.retention_errors.append({"stage": stage, "type": type(error).__name__, "detail": detail})
    primary.add_note(f"{stage}: {type(error).__name__}: {detail}")


class ProviderContentFiltered(LocalModelFailure, ProviderCompletionError):
    """Explicit content-filter response whose reported usage has already been settled."""


class ReceivedJSONError(ValueError):
    """A fully charged/persisted response with valid envelope but invalid role JSON."""

    def __init__(self, text, response, cause):
        self.text, self.response, self.cause = text, response, cause
        super().__init__(str(cause))
