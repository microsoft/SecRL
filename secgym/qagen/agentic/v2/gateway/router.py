# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Exact teacher role routing under a shared resource ledger."""

from .client import MeteredJSONClient
from .retry import TeacherRetryPolicy
from .sdk import ResponsesBackend
from .spec import validate_catalog_binding
from .tokens import INPUT_POLICY, native_input_counter


class MeteredRoleRouter:
    """Exact nonstudent model routing under one ledger, with no default-model fallback."""

    transport_role = "nonstudent"

    def __init__(self, ledger, specs, catalog, *, backend_factory=ResponsesBackend, retry_policy=None):
        self.ledger = ledger
        self.specs = {spec.generation.deployment: spec for spec in specs}
        if len(self.specs) != len(specs) or not specs:
            raise ValueError("nonstudent routing needs explicit distinct model configurations")
        self.counters = {}
        self.clients = {}
        self.backend_factory = backend_factory
        self.retry_policy = retry_policy or TeacherRetryPolicy(max_operational_retries=0)
        self.closed = False
        for model, spec in self.specs.items():
            if spec.role != "nonstudent" or spec.input_bound_policy != INPUT_POLICY:
                raise ValueError("nonstudent routing requires explicit qualified role/input-bound settings")
            validate_catalog_binding(spec, catalog)
            advertised = next(item for item in catalog["models"] if item["id"] == model)
            self.counters[model] = native_input_counter(ledger, spec, advertised)

    async def achat_json(self, model, messages, **kwargs):
        if self.closed or model not in self.specs:
            raise ValueError("nonstudent role requests an unbound model or closed router; no alias fallback")
        return await self.client_for(model).achat_json(model, messages, **kwargs)

    def client_for(self, model):
        if self.closed or model not in self.specs:
            raise ValueError("nonstudent role requests an unbound model or closed router; no alias fallback")
        if model not in self.clients:
            self.clients[model] = MeteredJSONClient(
                self.ledger,
                self.specs[model],
                session_id="nonstudent:" + model,
                input_counter=self.counters[model],
                backend_factory=self.backend_factory,
                retry_policy=self.retry_policy,
            )
        return self.clients[model]

    def close(self):
        if not self.closed:
            errors = []
            for client in self.clients.values():
                try:
                    client.close()
                except (ValueError, RuntimeError, OSError) as error:
                    errors.append(f"{type(error).__name__}: {error}")
            self.closed = True
            if errors:
                raise RuntimeError("nonstudent session cleanup failed: " + "; ".join(errors))

    async def aclose(self):
        if not self.closed:
            errors = []
            for client in self.clients.values():
                try:
                    await client.aclose()
                except (ValueError, RuntimeError, OSError) as error:
                    errors.append(f"{type(error).__name__}: {error}")
            self.closed = True
            if errors:
                raise RuntimeError("nonstudent session cleanup failed: " + "; ".join(errors))
