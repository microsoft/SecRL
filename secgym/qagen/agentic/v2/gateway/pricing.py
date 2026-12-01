# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Official Copilot credit-equivalent bounds, separate from a user's cash invoice."""

from typing import Annotated, Literal

from pydantic import Field, model_validator

from ...snapshot.contracts import Contract, Digest

COPILOT_PRICING_URL = "https://docs.github.com/en/copilot/reference/copilot-billing/models-and-pricing.md"


class TokenPrice(Contract):
    input_microusd_per_million: Annotated[int, Field(ge=0)]
    cached_input_microusd_per_million: Annotated[int, Field(ge=0)]
    output_microusd_per_million: Annotated[int, Field(ge=0)]
    evidence: Digest

    @model_validator(mode="after")
    def cached_rate(self):
        if not any(
            (
                self.input_microusd_per_million,
                self.cached_input_microusd_per_million,
                self.output_microusd_per_million,
            )
        ):
            raise ValueError(
                "unknown or credit-denominated pricing cannot be replaced with a zero-USD tariff"
            )
        if self.cached_input_microusd_per_million > self.input_microusd_per_million:
            raise ValueError("the reserved full-input price must cover the cached-input price")
        return self

    def cost(self, inputs, outputs, *, cached=0):
        numerator = (
            (inputs - cached) * self.input_microusd_per_million
            + cached * self.cached_input_microusd_per_million
            + outputs * self.output_microusd_per_million
        )
        return (numerator + 999999) // 1000000


def _reported_copilot_cost(raw):
    usage = raw.get("copilot_usage")
    nano_aiu = usage.get("total_nano_aiu") if isinstance(usage, dict) else None
    if type(nano_aiu) is not int or nano_aiu <= 0:
        raise ValueError(
            "completed Copilot request lacks a positive reported nano-AIU charge; cost remains unknown, not zero"
        )
    return (nano_aiu + 99999) // 100000


class CopilotReportedUsage(Contract):
    """Testing-only settlement without an unevidenced model reservation tariff."""

    version: Literal["copilot-reported-usage-only-v1"] = "copilot-reported-usage-only-v1"
    model_id: Literal["gpt-6.1-sol"]
    evidence: Digest

    def cost(self, inputs, outputs, *, cached=0):
        raise ValueError("reported-only testing usage has no reservation tariff")

    def reported_cost(self, raw):
        return _reported_copilot_cost(raw)


class CopilotTariffTier(Contract):
    name: Literal["default", "long_context"]
    input_threshold: Annotated[int, Field(gt=0)] | None
    input_microusd_per_million: Annotated[int, Field(gt=0)]
    cached_input_microusd_per_million: Annotated[int, Field(ge=0)]
    cache_write_microusd_per_million: Annotated[int, Field(gt=0)]
    output_microusd_per_million: Annotated[int, Field(gt=0)]


class CopilotCreditTariff(Contract):
    version: Literal["copilot-official-credit-envelope-v1"] = "copilot-official-credit-envelope-v1"
    model_id: Literal["gpt-5.6-luna", "gpt-6.2-astra", "gpt-5.6-sol"]
    official_pricing_url: Literal[
        "https://docs.github.com/en/copilot/reference/copilot-billing/models-and-pricing.md"
    ] = COPILOT_PRICING_URL
    official_pricing_sha256: Digest
    evidence: Digest
    token_batch_size: Literal[1000000] = 1000000
    microusd_per_ai_credit: Literal[10000] = 10000
    nano_aiu_per_usd: Literal[100000000000] = 100000000000
    reported_unit_basis: Literal["pinned-gateway-nano-aiu-to-official-copilot-credit-equivalent"] = (
        "pinned-gateway-nano-aiu-to-official-copilot-credit-equivalent"
    )
    discount_policy: Literal["no-auto-fusion-or-allowance-discount-assumed"] = (
        "no-auto-fusion-or-allowance-discount-assumed"
    )
    tiers: tuple[CopilotTariffTier, ...]

    @model_validator(mode="after")
    def complete_rates(self):
        if tuple(tier.name for tier in self.tiers) != ("default", "long_context"):
            raise ValueError("the Copilot envelope needs both exact official context tiers")
        if self.tiers[0].input_threshold is None or self.tiers[1].input_threshold is not None:
            raise ValueError(
                "default tier must have its official threshold; long context is the remaining range"
            )
        for tier in self.tiers:
            if tier.cached_input_microusd_per_million > tier.input_microusd_per_million:
                raise ValueError("full input reservation must cover cache-read rates")
        return self

    def cost(self, inputs, outputs, *, cached=0):
        """Bound either additive or replacement cache-write accounting, without discounts."""
        input_rate = max(
            tier.input_microusd_per_million + tier.cache_write_microusd_per_million for tier in self.tiers
        )
        output_rate = max(tier.output_microusd_per_million for tier in self.tiers)
        return (
            inputs * input_rate + outputs * output_rate + self.token_batch_size - 1
        ) // self.token_batch_size

    def reported_cost(self, raw):
        return _reported_copilot_cost(raw)

    def corroborate_catalog(self, entry):
        """Compare evidence; catalog fields themselves are not treated as USD rates."""
        if entry.get("id") != self.model_id:
            raise ValueError("Copilot tariff belongs to a different exact model")
        billing = entry.get("billing")
        prices = billing.get("token_prices") if isinstance(billing, dict) else None
        if not isinstance(prices, dict) or prices.get("batch_size") != self.token_batch_size:
            raise ValueError("catalog pricing evidence has an unrecognized token batch")
        fields = {
            "input_price": "input_microusd_per_million",
            "cache_read_price": "cached_input_microusd_per_million",
            "cache_write_price": "cache_write_microusd_per_million",
            "output_price": "output_microusd_per_million",
        }
        for tier in self.tiers:
            advertised = prices.get(tier.name)
            if not isinstance(advertised, dict):
                raise ValueError("catalog pricing evidence is missing a required context tier")
            for catalog_field, rate_field in fields.items():
                value = advertised.get(catalog_field)
                if type(value) is not int or value * self.microusd_per_ai_credit != getattr(tier, rate_field):
                    raise ValueError(
                        "catalog credit-equivalent numbers contradict the official Copilot rates"
                    )
            if (
                tier.input_threshold is not None
                and advertised.get("max_prompt_tokens") != tier.input_threshold
            ):
                raise ValueError("catalog context threshold contradicts official Copilot pricing")
        return {
            "numeric_credit_equivalent_correspondence": True,
            "catalog_currency_assumed": False,
            "reservation_basis": "official undiscounted Copilot USD-equivalent upper envelope",
            "settlement_basis": "reported nano-AIU converted by the pinned gateway convention",
            "cash_invoice_measured": False,
        }
