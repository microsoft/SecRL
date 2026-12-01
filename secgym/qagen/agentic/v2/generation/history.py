# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Authenticated native selection history and retained measurement contracts."""

from typing import Annotated, Literal

from pydantic import Field, PrivateAttr, model_serializer, model_validator

from ...snapshot.contracts import Contract, Digest, Identifier, PublicScope, TimeWindow
from ..evaluation.checkpoints import FrozenQuestion, native_protocol_bindings
from ..protocol import EvaluationProtocol, json_digest
from ..runtime.io import SourceArtifact, SourceSpec
from ..source.prepared import PreparedSourceRef
from .upstream import load_upstream


class NativeOperationalExclusion(Contract):
    item_id: Identifier
    item_sha256: Digest
    selected_lineage_sha256: Digest
    error: dict
    outcome: SourceArtifact
    cases: SourceArtifact
    ledger: SourceArtifact
    origin_config: SourceArtifact | None = None
    provider_request: SourceArtifact | None = None
    provider_error: SourceArtifact | None = None

    @model_serializer(mode="wrap")
    def omit_legacy_origin(self, handler):
        data = handler(self)
        if self.origin_config is None:
            data.pop("origin_config", None)
        if self.provider_request is None:
            data.pop("provider_request", None)
        if self.provider_error is None:
            data.pop("provider_error", None)
        return data

    @model_validator(mode="after")
    def bounded_environment_origin(self):
        operational = self.error.get("operational")
        provider = self.provider_request is not None and self.provider_error is not None
        if (self.provider_request is None) != (self.provider_error is None):
            raise ValueError("provider interruption requires both exact original request and error receipts")
        if provider:
            if set(self.error) != {"type", "detail"} or any(
                not isinstance(self.error[key], str) or not self.error[key] for key in ("type", "detail")
            ):
                raise ValueError(
                    "pre-author transport interruption requires its exact retained operational error"
                )
        elif (
            self.error.get("type") != "ValidationOperationalError"
            or not isinstance(operational, dict)
            or operational.get("error_kind") != "environment"
            or operational.get("error_code") != "native_evidence_lookup"
            or operational.get("cause_type") != "OutOfMemoryException"
        ):
            raise ValueError("operational exclusion requires the exact native evidence-lookup memory failure")
        documents = (
            self.outcome,
            self.cases,
            *((self.origin_config,) if self.origin_config is not None else ()),
            *((self.provider_request, self.provider_error) if provider else ()),
        )
        if (
            self.ledger.kind != "database"
            or self.ledger.size_bytes > 64 * 1024 * 1024
            or any(doc.kind != "json" or doc.size_bytes > 16 * 1024 * 1024 for doc in documents)
        ):
            raise ValueError(
                "operational exclusion requires finite original outcome/cases/resource-ledger artifacts"
            )
        paths = [doc.path for doc in (*documents, self.ledger)]
        if len(set(paths)) != len(paths) or any(path != path.resolve() for path in paths):
            raise ValueError("operational exclusion requires distinct resolved original artifacts")
        return self


class NativeOperationalExclusions(Contract):
    version: Literal["native-operational-exclusions-v1"] = "native-operational-exclusions-v1"
    entries: Annotated[tuple[NativeOperationalExclusion, ...], Field(min_length=1, max_length=32)]


class NativePartialMeasurement(Contract):
    """Authenticated selection controls, never a native case disposition or a resumable trial."""

    frozen: FrozenQuestion
    selected_lineage_sha256: Digest
    slot_id: Annotated[str, Field(pattern=r"^L[0-9]+$")]
    evidence: SourceArtifact


class NativeSelectionProtocol(Contract):
    policy: Literal["native-history-selection-only-v1"] = "native-history-selection-only-v1"
    original: EvaluationProtocol
    prospective: EvaluationProtocol


class NativeSelectionSourceRepublication(Contract):
    policy: Literal["native-source-republication-selection-only-v1"] = (
        "native-source-republication-selection-only-v1"
    )
    original: PreparedSourceRef
    prospective: PreparedSourceRef
    accepted_publication: SourceArtifact
    revision_request: SourceArtifact
    reviewed_adapter_delta: dict[str, dict[str, Digest]]
    catalog_transition: Literal["identical", "private-memory-public-attachment-v1"] = "identical"

    @model_validator(mode="after")
    def bounded(self):
        if self.original == self.prospective or not 1 <= len(self.reviewed_adapter_delta) <= 9:
            raise ValueError(
                "selection republication requires distinct prepared refs and explicit reviewed builder deltas"
            )
        if any(
            doc.kind != "json" or doc.size_bytes > 16 * 1024 * 1024 or doc.path != doc.path.resolve()
            for doc in (self.accepted_publication, self.revision_request)
        ):
            raise ValueError("selection republication requires finite resolved publication/revision metadata")
        if any(
            set(delta) == {"current"} or len(delta) != 2 or "current" not in delta
            for delta in self.reviewed_adapter_delta.values()
        ):
            raise ValueError("every reviewed builder delta requires its exact original and current digests")
        return self


class NativeRunHistory(Contract):
    source: SourceSpec
    scope: PublicScope
    window: TimeWindow
    prepared_source: PreparedSourceRef
    scouts: tuple[dict, ...]
    items: tuple[dict, ...]
    operational_exclusions: tuple[NativeOperationalExclusion, ...] = ()
    partial_measurements: tuple[NativePartialMeasurement, ...] = ()
    selection_protocol: NativeSelectionProtocol | None = None
    source_republication: NativeSelectionSourceRepublication | None = None
    _authenticated_republication: NativeSelectionSourceRepublication | None = PrivateAttr(default=None)

    @model_serializer(mode="wrap")
    def omit_unused_exclusions(self, handler):
        data = handler(self)
        if not self.operational_exclusions:
            data.pop("operational_exclusions", None)
        if not self.partial_measurements:
            data.pop("partial_measurements", None)
        if self.selection_protocol is None:
            data.pop("selection_protocol", None)
        if self.source_republication is None:
            data.pop("source_republication", None)
        return data

    def check(self, config, *, revalidate_id=None, retained_frozen_id=None):
        prepared_matches = self.prepared_source == config.prepared_source
        if self.source_republication is not None:
            proof = self.source_republication
            if self._authenticated_republication != proof:
                raise ValueError(
                    "selection republication requires authentication by the normal metadata loader"
                )
            if revalidate_id is not None or retained_frozen_id is not None:
                raise ValueError(
                    "selection republication cannot revalidate or reuse an old evaluation or panel"
                )
            if (
                self.prepared_source not in (proof.original, proof.prospective)
                or config.prepared_source != proof.prospective
            ):
                raise ValueError(
                    "selection republication differs from its authenticated original/prospective refs"
                )
            prepared_matches = True
        if (
            self.source != config.source
            or self.scope != config.scope
            or self.window != config.window
            or not prepared_matches
        ):
            raise ValueError(
                "native resume history differs from the exact source/scope/window/prepared identity"
            )
        original_protocol = config.protocol
        if self.selection_protocol is not None:
            if (
                self.selection_protocol.prospective != config.protocol
                or revalidate_id is not None
                or retained_frozen_id is not None
            ):
                raise ValueError(
                    "selection-only protocol history cannot revalidate or reuse an old evaluation"
                )
            original_protocol = self.selection_protocol.original
        ids = [item["id"] for item in self.items]
        if len(set(ids)) != len(ids) or any(item.get("status") in (None, "pending") for item in self.items):
            raise ValueError("native resume history requires unique retained terminal dispositions")
        modules = load_upstream(config.upstream_checkout)
        partial_ids = [entry.frozen.identity for entry in self.partial_measurements]
        partial_paths = [entry.selected_lineage_sha256 for entry in self.partial_measurements]
        if len(set(partial_ids)) != len(partial_ids) or len(set(partial_paths)) != len(partial_paths):
            raise ValueError("partial measurement protections require unique frozen tasks and consumed paths")
        for entry in self.partial_measurements:
            frozen = entry.frozen
            if (
                frozen.source != config.source.expected.model_dump(mode="json")
                or frozen.scope != config.scope
                or frozen.window != config.window
                or frozen.protocol != native_protocol_bindings(original_protocol)
                or not any(
                    json_digest(modules["stage_leads"]._key(card)) == entry.selected_lineage_sha256
                    for card in self.scouts
                )
            ):
                raise ValueError(
                    "partial measurement protection differs from source/scope/window/protocol/scouts"
                )
        exclusions = {entry.item_id: entry for entry in self.operational_exclusions}
        if len(exclusions) != len(self.operational_exclusions) or set(exclusions) - set(ids):
            raise ValueError("operational exclusion identifiers are duplicated or unavailable")
        for item in self.items:
            entry = exclusions.get(item["id"])
            if (
                entry is not None
                and entry.provider_error is not None
                and (
                    config.resources.model_accounting_policy != "pipeline-testing"
                    or any(
                        item.get(key)
                        for key in (
                            "briefing",
                            "question",
                            "answer",
                            "secrl_frozen_revision",
                            "secrl_native_verdict",
                        )
                    )
                )
            ):
                raise ValueError(
                    "provider interruption is testing-only pre-author used-path retention, never authored-task recovery"
                )
            if entry is not None and (
                item["status"] != "error"
                or item.get("secrl_frozen_revision")
                or item["id"] == revalidate_id
                or json_digest(item) != entry.item_sha256
                or not item.get("lead")
                or json_digest(modules["stage_leads"]._key(item["lead"])) != entry.selected_lineage_sha256
            ):
                raise ValueError(
                    "operational exclusion is exact-item/used-path-only, never a revalidation or changed disposition"
                )
        for item in self.items:
            if (
                item["id"] == revalidate_id
                and not item.get("secrl_frozen_revision")
                and (
                    item.get("secrl_native_verdict")
                    or any(
                        not isinstance(item.get(key), str) or not item[key].strip()
                        for key in ("briefing", "question")
                    )
                    or not isinstance(item.get("answer"), dict)
                    or not item["answer"]
                )
            ):
                raise ValueError(
                    "unmeasured revalidation requires its complete authored task core and no native verdict"
                )
            if (
                item["id"] == revalidate_id
                and item.get("secrl_frozen_revision")
                and item["secrl_frozen_revision"] != retained_frozen_id
            ):
                raise ValueError(
                    "measured revalidation requires its exact authenticated complete-panel inventory"
                )
            if item.get("status") != "error":
                continue
            frozen = bool(item.get("secrl_frozen_revision"))
            if (
                frozen
                and item["id"] == revalidate_id
                and item["secrl_frozen_revision"] != retained_frozen_id
                or not frozen
                and item["id"] != revalidate_id
                and item["id"] not in exclusions
            ):
                raise ValueError(
                    "native error history is exclusion-only after measurement or an exact unmeasured target"
                )
        report = modules["stage_finalize"].R
        for item in self.items:
            if not isinstance(item.get("explorer"), str) or not item["explorer"].strip():
                raise ValueError("native history report requires actual explorer metadata: " + item["id"])
            if type(item.get("n_actions")) is not int or item["n_actions"] < 0:
                raise ValueError(
                    "native history report requires actual nonnegative author action count: " + item["id"]
                )
            try:
                report._item(item)
            except (KeyError, TypeError, AttributeError) as error:
                raise ValueError(
                    "native history cannot render the pinned report item: " + item["id"]
                ) from error
