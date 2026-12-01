# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Native validation client budget and operational errors."""

from ..evaluation.solver import JsonClient


class _BoundedClient:
    def __init__(self, client: JsonClient, cap: int, message_adapter=None):
        self.client, self.cap, self.calls = client, cap, 0
        self.message_adapter = message_adapter

    async def achat_json(self, model, messages, **kwargs):
        if self.calls >= self.cap:
            raise RuntimeError("owned slice model-call cap exhausted")
        self.calls += 1
        if self.message_adapter is not None:
            messages = self.message_adapter(messages, tag=kwargs.get("tag", ""))
        return await self.client.achat_json(model, messages, **{**kwargs, "use_cache": False, "retries":0})


class ValidationOperationalError(RuntimeError):
    def __init__(self,details):
        self.details=details
        super().__init__(details["primary_cause"])
