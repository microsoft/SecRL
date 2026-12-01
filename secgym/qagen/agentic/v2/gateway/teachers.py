# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Explicit accounted native teacher cache; independent students never use this adapter."""

import json
import sqlite3
import sys
from contextlib import contextmanager
from copy import deepcopy

from ..protocol import json_digest
from ..runtime.io import publish
from .client import MeteredJSONClient
from .failures import ReceivedJSONError
from .framing import _unique_json
from .router import MeteredRoleRouter
from .sdk import replay_output


def metered_model(provider, model):
    if isinstance(provider, MeteredRoleRouter):
        return provider.client_for(model)
    if isinstance(provider, MeteredJSONClient) and provider.spec.generation.deployment == model:
        return provider
    raise ValueError("native client capability requires an exact metered model route")


def strict_object_json(text):
    value = json.loads(
        text,
        object_pairs_hook=_unique_json,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite model JSON: " + value)),
    )
    if not isinstance(value, dict):
        raise ValueError("native role requires one whole JSON object")
    return value


NATIVE_SQL_FEEDBACK_POLICY = "native-qsql-sql-only-v1"
NATIVE_COMPACTION_PREFIX_POLICY = "native-compaction-authenticated-prefix-v1"


class NativeConversationHistory:
    def __init__(self):
        self.contexts = {}

    def _binding(self, provider, model, messages, tag):
        if not isinstance(tag, str) or not tag.startswith(("explore:", "scout:", "refute:")):
            return None
        client = metered_model(provider, model)
        if client.spec.initial_context_policy is None:
            return None
        if client.spec.role != "nonstudent":
            raise ValueError("native conversation restoration is nonstudent-only")
        first = next(
            (index for index, message in enumerate(messages) if message.get("role") == "assistant"),
            len(messages),
        )
        return client, (model, json_digest(messages[:first])), first

    def restore(self, provider, model, messages, tag):
        binding = self._binding(provider, model, messages, tag)
        if binding is None:
            return messages
        client, key, first = binding
        saved = self.contexts.get(key)
        if saved is None or first == len(messages):
            return messages
        history = client.history.get(json_digest(saved["messages"]))
        if history is None or json_digest(history) != saved["history_sha256"]:
            raise ValueError("native compaction lacks its unchanged authenticated response history")
        prefix = [
            *saved["messages"],
            {"role": "assistant", "content": json.dumps(saved["value"], default=str)},
        ]
        if len(messages) < len(prefix):
            raise ValueError("native compaction discarded authenticated conversation turns")
        restored = [dict(message) for message in messages]
        for index, original in enumerate(prefix):
            if restored[index] == original:
                continue
            text = original.get("content")
            header = text.split("\n", 1)[0] if isinstance(text, str) else ""
            observation = (
                original.get("role") == "user"
                and isinstance(text, str)
                and "\n" in text
                and header.startswith("[")
                and header.partition("] ")[0][1:].isdigit()
                and header.endswith(") ->")
            )
            stub = {"role": "user", "content": header + " (output removed; rely on your notes)"}
            if not observation or restored[index] != stub:
                raise ValueError("native history changed outside exact observation compaction")
            restored[index] = dict(original)
        return restored

    def remember(self, provider, model, messages, value, tag):
        binding = self._binding(provider, model, messages, tag)
        if binding is None:
            return
        client, key, _ = binding
        history = client.history.get(json_digest(messages))
        if (
            history is None
            or history.get("value") != value
            or history.get("initial_context_policy") != client.spec.initial_context_policy
        ):
            raise ValueError("native conversation lacks its exact purpose-bound received response")
        self.contexts[key] = {
            "messages": deepcopy(messages),
            "value": deepcopy(value),
            "history_sha256": json_digest(history),
        }


def preserve_native_sql_feedback(provider, model, messages, value):
    client = metered_model(provider, model)
    history = client.history.get(json_digest(messages))
    if (
        not isinstance(value, dict)
        or "sql" not in value
        or history is None
        or history.get("received_value", history.get("value")) != value
    ):
        raise ValueError("native SQL feedback lacks its exact received response binding")
    client.remember_response(
        messages,
        {
            **history,
            "received_value": value,
            "value": {"sql": value["sql"]},
            "native_projection": NATIVE_SQL_FEEDBACK_POLICY,
        },
    )


@contextmanager
def native_json_scope(modules, enabled):
    module = sys.modules[modules["agent"].LLM.__module__]
    original = module.parse_json
    try:
        if enabled:
            module.parse_json = strict_object_json
        yield
    finally:
        module.parse_json = original


async def repair_native_json(source, provider, model, messages, kwargs, dispatch, retries):
    client = metered_model(provider, model)
    if client.spec.role != "nonstudent":
        raise ValueError("independent students cannot use native JSON repair")
    native = source.modules["agent"].LLM
    base = [dict(message) for message in messages]
    prefix = client._inputs(base)
    calls = 0
    last_error = None
    last_inputs = None
    last_output = None

    class Proxy:
        async def achat(self, model, current, **options):
            nonlocal calls, last_error, last_inputs, last_output
            if calls:
                operation = source.ledger.next_id("native-json-repair")
                try:
                    source.ledger.reserve(operation, "native_json_repair", {"retries": 1})
                except (ValueError, OSError, RuntimeError) as error:
                    raise error from last_error
                source.ledger.settle(operation, {"retries": 1})
            calls += 1
            base[:] = [dict(message) for message in current]
            try:
                value = await dispatch(model, current, **{**options, "capture_invalid_json": True})
            except ReceivedJSONError as error:
                last_error = error
                return error.text
            last_inputs = list(client.last_request_inputs)
            last_output = client.last_response["output"]
            return json.dumps(value)

    options = {key: value for key, value in kwargs.items() if key not in ("required", "retries")}
    value = await native.achat_json(
        Proxy(), model, base, required=kwargs.get("required"), retries=retries, **options
    )
    if calls > 1:
        if last_inputs[: len(prefix)] != prefix:
            raise ValueError("native JSON repair lost its exact original wire prefix")
        client.remember_response(
            messages,
            {
                "value": value,
                "input_sequence": [
                    *last_inputs[len(prefix) :],
                    *replay_output(last_output, preserve_message_phase=True),
                ],
                **(
                    {"initial_context_policy": client.spec.initial_context_policy}
                    if client.spec.initial_context_policy is not None
                    else {}
                ),
            },
        )
    return value


class NativeTeacherCache:
    def __init__(self, source, provider, models):
        if source.ledger is None:
            raise ValueError("native teacher caching requires an explicit lifetime ledger")
        self.source, self.ledger, self.provider = source, source.ledger, provider
        self.models = frozenset(models)
        self.native = sys.modules[source.modules["agent"].LLM.__module__]
        self.root = source.root / "native-runs" / "teacher-cache"
        self.cache = None
        self.owner = None
        self.close_error = None
        self.hits = 0

    def _client(self, model):
        return metered_model(self.provider, model)

    def _open(self):
        if self.close_error is not None:
            raise self.close_error
        if self.cache is not None:
            return
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        owner = self.ledger.next_id("native-teacher-cache")
        self.ledger.session_opening(owner, "native-teacher-cache")
        path = self.root / "cache.sqlite"
        try:
            if not path.exists():
                operation = self.ledger.next_id("native-cache-publication")
                self.ledger.reserve(operation, "publication", {"publication_ops": 1})
                self.ledger.settle(operation, {"publication_ops": 1})
            self.cache = self.native.Cache(path)
            self.owner = owner
            self.ledger.session_opened(owner)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            if self.cache is None:
                self.ledger.session_acquisition_failed(
                    owner,
                    error={"error": str(error)},
                    cleanup_proven=False,
                    owned_files_started=path.exists(),
                )
            raise

    def key(self, model, messages, kwargs):
        client = self._client(model)
        if client.spec.role != "nonstudent":
            raise ValueError("native teacher cache cannot serve independent students")
        parameters = {
            "transport": client.transport_fingerprint,
            "source": self.source.lease.identity.model_dump(mode="json"),
            "scope": self.source.scope.model_dump(mode="json"),
            "window": self.source.window.model_dump(mode="json"),
            "required": kwargs.get("required"),
            "output": kwargs.get("max_tokens"),
            "requested_temperature": kwargs.get("temperature"),
            "reasoning_effort": kwargs.get("reasoning_effort"),
        }
        if self.source.start.kind == "alert":
            parameters["legitimate_public_start"] = self.source.start.binding()
        return self.native.LLM.key(model, messages, parameters), client, parameters

    def get(self, model, messages, kwargs):
        self._open()
        key, client, _ = self.key(model, messages, kwargs)
        size = self.cache.db.execute(
            "SELECT length(CAST(response AS BLOB))+length(CAST(usage AS BLOB)) FROM cache WHERE k=?", [key]
        ).fetchone()
        if size is None:
            return None
        operation = self.ledger.next_id("native-cache-read")
        self.ledger.reserve(operation, "native_cache_read", {"bytes_read": size[0]})
        try:
            cached = self.cache.get(key)
            value = json.loads(cached["content"])
        except (ValueError, OSError, RuntimeError, sqlite3.Error) as error:
            self.ledger.unknown(operation, {"error": str(error)})
            raise
        self.ledger.settle(operation, {"bytes_read": size[0]})
        digest = json_digest(value)
        expected = self.ledger.publication_digest(self.root / f"{key}-{digest}.json")
        if (
            digest != expected
            or value["transport"] != client.transport_fingerprint
            or value["model"] != model
        ):
            raise ValueError(
                "native teacher cache differs from its authenticated exact request/model binding"
            )
        client.remember_response(
            messages, value.get("history", {"value": value["value"], "output": value["output"]})
        )
        self.hits += 1
        return value["value"]

    def put(self, model, messages, kwargs, value):
        self._open()
        key, client, parameters = self.key(model, messages, kwargs)
        raw = client.last_response
        if raw is None:
            raise ValueError("native cache cannot certify a response without its metered raw result")
        entry = {
            "model": model,
            "transport": client.transport_fingerprint,
            "value": value,
            "output": raw["output"],
            "history": client.history[json_digest(messages)],
        }
        request = {"messages": messages, "params": parameters, "tag": kwargs.get("tag")}
        content = json.dumps(entry)
        usage = raw["usage"]
        size = sum(len(json.dumps(item).encode()) for item in (request, usage)) + len(content.encode())
        operation = self.ledger.next_id("native-cache-write")
        self.ledger.reserve(operation, "publication", {"publication_ops": 1, "bytes_written": size})
        try:
            self.cache.put(key, model, request, content, usage)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            self.ledger.unknown(operation, {"error": str(error)}, known={"publication_ops": 1})
            raise
        self.ledger.settle(operation, {"publication_ops": 1, "bytes_written": size})
        publish(self.ledger, self.root / f"{key}-{json_digest(entry)}.json", entry)

    def close(self):
        if self.close_error is not None:
            raise self.close_error
        if self.cache is None:
            return
        errors = []
        started = False
        try:
            self.ledger.start_cleanup(self.owner)
            started = True
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            errors.append(error)
        try:
            self.cache.db.close()
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            errors.append(error)
        if started:
            try:
                self.ledger.session_closed(self.owner, error=str(errors[0]) if errors else None)
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
                errors.append(error)
        if errors:
            self.close_error = errors[0]
            raise errors[0]
        self.cache = None
