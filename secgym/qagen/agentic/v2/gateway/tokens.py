# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Conservative Responses input reservations; opaque reasoning is not text-tokenized as plaintext."""

import importlib.metadata
import json
from pathlib import Path

from ...snapshot.ledger import file_sha256
from ..protocol import json_digest

INPUT_POLICY = "catalog-context-ceiling-o200k-diagnostic-v1"


class ResponsesInputBound:
    def __init__(self, advertised, *, output_limit):
        import tiktoken

        self.advertised = json.loads(json.dumps(advertised))
        capabilities = advertised.get("capabilities", {})
        limits = capabilities.get("limits", {})
        if capabilities.get("tokenizer") != "o200k_base":
            raise ValueError("reviewed Responses bound requires the advertised o200k_base tokenizer")
        context, prompt, output = (
            limits.get(key) for key in ("max_context_window_tokens", "max_prompt_tokens", "max_output_tokens")
        )
        if (
            any(type(value) is not int or value <= 0 for value in (context, prompt, output, output_limit))
            or output_limit >= context
            or output_limit > output
        ):
            raise ValueError("explicit positive advertised input/context/output limits are required")
        self.ceiling = min(prompt, context)
        self.output_limit = output_limit
        self.encoding = tiktoken.get_encoding("o200k_base")
        self.implementation = file_sha256(Path(__file__))
        self.tokenizer_version = importlib.metadata.version("tiktoken")

    @property
    def identity(self):
        return json_digest(
            {
                "policy": INPUT_POLICY,
                "implementation": self.implementation,
                "catalog_model": json_digest(self.advertised),
                "output_limit": self.output_limit,
                "input_ceiling": self.ceiling,
                "tokenizer": "o200k_base",
                "tiktoken": self.tokenizer_version,
            }
        )

    def diagnostics(self, body):
        if body.get("model") != self.advertised.get("id"):
            raise ValueError("input-bound model identity differs from the exact advertised model")
        output = body.get("max_output_tokens")
        if type(output) is not int or not 0 < output <= self.output_limit:
            raise ValueError("request output setting exceeds the bound context reservation")
        if not isinstance(body.get("input"), list):
            raise ValueError("Responses input must be an explicit item list")
        serialized = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        count = len(self.encoding.encode(serialized, disallowed_special=()))
        if count > self.ceiling:
            raise ValueError("visible request alone exceeds the conservative input ceiling")
        return {
            "policy": INPUT_POLICY,
            "reservation": self.ceiling,
            "visible_json_o200k_tokens": count,
            "encrypted_reasoning_replayed": any(
                item.get("type") == "reasoning" and bool(item.get("encrypted_content"))
                for item in body["input"]
                if isinstance(item, dict)
            ),
            "provider_framing_tokens": "unknown; covered by full advertised input/context ceiling, not guessed overhead",
            "opaque_reasoning_token_count": "unknown; ciphertext length is not a plaintext-token estimate",
            "metadata_bound_only": True,
        }

    def __call__(self, body):
        return self.diagnostics(body)["reservation"]


def native_input_counter(ledger, spec, advertised):
    if ledger.limits.model_accounting_policy == "pipeline-testing":
        return None
    counter = ResponsesInputBound(advertised, output_limit=spec.generation.max_completion_tokens)
    if counter.identity != spec.token_counter_identity or counter.ceiling != spec.input_token_limit:
        raise ValueError("native input bound does not match the catalog/context-reservation policy")
    return counter
