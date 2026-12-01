# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Explicitly bound and authenticated loopback model gateway."""

from ipaddress import ip_address
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import SerializerFunctionWrapHandler, model_serializer, model_validator

from .contracts import Contract, Digest, Identifier, Text


class GatewayConfig(Contract):
    provider: Literal["copilot-api"] = "copilot-api"
    protocol: Literal["responses"] = "responses"
    base_url: Text
    version: Text
    image_sha256: Digest
    api_key_variable: Identifier = "SECRL_GATEWAY_API_KEY"

    @model_validator(mode="after")
    def local_authenticated_endpoint(self):
        url = urlsplit(self.base_url)
        if (url.scheme != "http" or url.hostname is None or url.username is not None
            or url.password is not None or url.query or url.fragment or url.path != "/v1"):
            raise ValueError("the Copilot gateway requires an explicit loopback HTTP /v1 endpoint without credentials")
        try:
            loopback = ip_address(url.hostname).is_loopback
            port = url.port
        except ValueError as error:
            raise ValueError("the Copilot gateway requires a literal loopback IP and valid port") from error
        if not loopback or port is None or port == 0:
            raise ValueError("the Copilot gateway requires a literal loopback IP and explicit port")
        return self


class GatewayOptIn(Contract):
    gateway: GatewayConfig | None = None

    @model_serializer(mode="wrap")
    def omit_legacy_gateway(self, handler: SerializerFunctionWrapHandler) -> dict:
        data = handler(self)
        if self.gateway is None:
            data.pop("gateway", None)
        return data


def gateway_key(config: GatewayConfig, env_file: Path) -> str:
    from dotenv import dotenv_values

    key = dotenv_values(env_file).get(config.api_key_variable)
    if not key or not key.strip():
        raise ValueError(f"the explicit endpoint env file requires {config.api_key_variable}")
    return key
