# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Responses transport for the explicitly configured generation gateway."""

import math
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Literal

from pydantic import model_serializer

from .contracts import Contract, Identifier, PositiveInt
from .gateway import GatewayConfig, gateway_key


class AzureGenerationConfig(Contract):
    env_file: Path
    gateway: GatewayConfig
    deployment: Identifier
    timeout_seconds: PositiveInt
    max_completion_tokens: PositiveInt
    reasoning_effort: Literal["low", "medium", "high"] | None = None
    forward_default: None = None

    @model_serializer(mode="wrap")
    def omit_unused_forward_default(self, handler):
        data = handler(self)
        data.pop("forward_default", None)
        return data


class AzureGenerationClient:
    def __init__(self, config: AzureGenerationConfig, *, asynchronous: bool):
        from openai import AsyncOpenAI, DefaultAsyncHttpxClient

        if not asynchronous:
            raise ValueError("generation requires an explicitly metered asynchronous gateway")
        self.config = AzureGenerationConfig.model_validate(config)
        self.client = AsyncOpenAI(
            base_url=self.config.gateway.base_url,
            api_key=gateway_key(self.config.gateway, self.config.env_file),
            timeout=self.config.timeout_seconds,
            max_retries=0,
            http_client=DefaultAsyncHttpxClient(trust_env=False, follow_redirects=False),
        )

    async def close(self):
        await self.client.close()


def retry_after_seconds(raw: str, *, now: datetime | None = None) -> float:
    try:
        delay=float(raw)
    except ValueError:
        target=parsedate_to_datetime(raw)
        if target.tzinfo is None:
            target=target.replace(tzinfo=timezone.utc)
        delay=(target-(now or datetime.now(timezone.utc))).total_seconds()
    if not math.isfinite(delay):
        raise ValueError("Retry-After must specify a finite delay")
    return max(0.0,delay)


def replay_output(items: list[dict], *, preserve_message_phase: bool = False) -> list[dict]:
    fields = {
        "reasoning": ("id", "type", "summary", "encrypted_content"),
        "function_call": ("id", "type", "call_id", "name", "arguments"),
        "message": ("id", "type", "role", "content") + (("phase",) if preserve_message_phase else ()),
    }
    replay = []
    for item in items:
        if item["type"] not in fields:
            raise ValueError("unexpected response item type for the configured function-tool workflow")
        replay.append({key: item[key] for key in fields[item["type"]] if item.get(key) is not None})
    return replay
