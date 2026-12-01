# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Strict Responses output parsing and role-specific visible output framing."""

import hashlib
import json
import re

from ..protocol import json_digest
from .spec import STUDENT_FRAMING_POLICY


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("model JSON contains duplicate keys")
        result[key] = value
    return result


def native_student_json(text):
    offset = len(text) - len(text.lstrip())
    window = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", window, re.S)
    fenced = fence is not None
    if fence is not None:
        content = fence.group(1)
        offset += fence.start(1) + len(content) - len(content.lstrip())
        window = content.strip()

    def constant(value):
        raise ValueError("nonfinite model JSON: " + value)

    options = {"object_pairs_hook": _unique_json, "parse_constant": constant}
    route = "whole"
    start, end = 0, len(window)
    try:
        value = json.loads(window, **options)
    except json.JSONDecodeError:
        start = min([i for i in (window.find("{"), window.find("[")) if i >= 0], default=-1)
        if start < 0:
            raise
        end = max(window.rfind("}"), window.rfind("]")) + 1
        try:
            value = json.loads(window[start:end], **options)
            route = "envelope"
        except json.JSONDecodeError:
            value, length = json.JSONDecoder(**options).raw_decode(window[start:])
            end = start + length
            route = "first-literal"
    json.dumps(value, allow_nan=False)
    begin, finish = offset + start, offset + end
    return value, {
        "policy": STUDENT_FRAMING_POLICY,
        "route": ("fence/" if fenced else "") + route,
        "received_text_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "received_text_chars": len(text),
        "selected_start": begin,
        "selected_end": finish,
        "offset_unit": "unicode_codepoints",
        "selected_span_sha256": hashlib.sha256(text[begin:finish].encode()).hexdigest(),
        "selected_value_sha256": json_digest(value),
    }


def _response_text(raw: dict) -> str:
    """Select the completed API answer phase, never a message based on its JSON contents."""
    if (
        raw.get("status") != "completed"
        or raw.get("error") is not None
        or raw.get("incomplete_details") is not None
    ):
        raise ValueError("Responses JSON requires a completed, error-free, untruncated envelope")
    output = raw.get("output")
    if not isinstance(output, list) or not output:
        raise ValueError("Responses JSON requires explicit output items")
    messages = []
    for item in output:
        if not isinstance(item, dict) or item.get("type") not in ("message", "reasoning"):
            raise ValueError("unexpected Responses output item; no tool/function action output is accepted")
        if item.get("type") == "reasoning":
            if item.get("status") not in (None, "completed"):
                raise ValueError("incomplete Responses reasoning output")
            continue
        if (
            item.get("role") != "assistant"
            or item.get("status") != "completed"
            or item.get("phase") not in (None, "commentary", "final_answer")
            or item.get("refusal") is not None
        ):
            raise ValueError("Responses message has an unsupported role, status, phase or refusal")
        content = item.get("content")
        if (
            not isinstance(content, list)
            or not content
            or any(
                not isinstance(part, dict)
                or part.get("type") != "output_text"
                or not isinstance(part.get("text"), str)
                or part.get("refusal") is not None
                for part in content
            )
        ):
            raise ValueError("refused, missing or non-text Responses message")
        messages.append(item)
    if len(messages) == 1 and messages[0].get("phase") is None:
        selected = messages[0]
    else:
        finals = [message for message in messages if message.get("phase") == "final_answer"]
        if len(finals) != 1 or any(message.get("phase") is None for message in messages):
            raise ValueError(
                "Responses JSON requires one unambiguous final_answer phase or one legacy unphased message"
            )
        selected = finals[0]
    return "".join(part["text"] for part in selected["content"])


def length_rewrite_feedback(partial_text, *, visible_label="final-answer"):
    return {
        "role": "user",
        "content": "Your previous response reached the output length limit and was incomplete. "
        "It was not accepted as an action or final answer. Produce one shorter complete JSON object "
        "for your next action or final answer, following the same schema and output limit. "
        "This is only length feedback, not correctness or evidence feedback.\n"
        "Previous incomplete visible "
        + visible_label
        + " text, quoted only as a diagnostic:\n"
        + json.dumps(partial_text, ensure_ascii=False),
    }


def _authenticated_output_limit(raw, model, output_limit, token_actual):
    if (
        raw.get("model") != model
        or raw.get("status") != "incomplete"
        or raw.get("error") is not None
        or raw.get("incomplete_details") != {"reason": "max_output_tokens"}
        or token_actual.get("output_tokens") != output_limit
    ):
        return False
    output = raw.get("output")
    if not isinstance(output, list) or not output:
        return False
    for item in output:
        if not isinstance(item, dict) or item.get("type") not in ("message", "reasoning"):
            return False
        if item["type"] == "reasoning":
            continue
        if (
            item.get("role") != "assistant"
            or item.get("refusal") is not None
            or item.get("phase") not in (None, "commentary", "final_answer")
            or item.get("status") not in ("completed", "incomplete")
            or not isinstance(item.get("content"), list)
            or any(
                not isinstance(part, dict)
                or part.get("type") != "output_text"
                or not isinstance(part.get("text"), str)
                or part.get("refusal") is not None
                for part in item["content"]
            )
        ):
            return False
    return True
