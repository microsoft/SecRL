# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Finite native qualification workflow; importing or preparing configuration dispatches nothing."""

import argparse
import asyncio
import json
import math
from pathlib import Path
import shutil
import sqlite3
from types import SimpleNamespace
from typing import Annotated,Literal

from pydantic import Field,PrivateAttr,model_validator,model_serializer

from ..contracts import Contract,Digest,Identifier,PublicScope,Text,TimeWindow,fingerprint
from ..query import QueryLimits
from .lifecycle import OwnershipAcquisitionError
from .native_pipeline import NativePipeline
from .integration import ValidationOperationalError
from .native_replay import import_retained_panel,load_native_evaluation
from .native_sql import NativePublicQueryEngine
from .native_trials import NativeSolverStage
from .native_checkpoints import (canonical_native_question,CheckpointScoringPolicy,GROUNDED_CP_POLICY,
                                FrozenQuestion,native_protocol_bindings)
from .protocol import EvaluationProtocol,NATIVE_FRAMING_PROTOCOL_VERSIONS,json_digest
from .resources import LifetimeLedger,ResourceExhausted,RunLimits
from .runtime import SourceArtifact,SourceSpec,VerifiedSourceSession,publish
from .source import OwnedSourceBridge
from .transport import (NATIVE_JSON_POLICY,STUDENT_FRAMING_POLICY,MeteredJSONClient,MeteredRoleRouter,ProviderAPITimeout,
                        ProviderRequestTimeout,ProviderTransientError,ResponseHistoryMismatch,
                        TeacherRetryPolicy,TransportSpec,validate_catalog_binding)
from .transport import LocalModelFailure,NATIVE_MODEL_TIMING_POLICY,native_input_counter
from .pricing import CopilotCreditTariff,CopilotReportedUsage
from .upstream import load_upstream
from .prepared import PreparedSourceRef,PreparedSourceLease


def _error_details(error:BaseException):
    details:dict[str,object]={"type":type(error).__name__,"detail":str(error)}
    if isinstance(error,ValidationOperationalError):
        details["operational"]=error.details
    if isinstance(error,(ProviderRequestTimeout,ProviderAPITimeout)):
        details["timeout"]=error.diagnostics
    if isinstance(error,ProviderTransientError):
        details["request_context"]=error.request_context
    if isinstance(error,ResponseHistoryMismatch):
        details["history_mismatch"]=error.diagnostics
        if error.retention_errors:
            details["retention_errors"]=error.retention_errors
    if isinstance(error,(ProviderRequestTimeout,ProviderAPITimeout,ProviderTransientError)):
        if error.retention_errors:
            details["retention_errors"]=error.retention_errors
    if isinstance(error,LocalModelFailure) and error.local_response_origin is not None:
        details["local_response_origin"]=error.local_response_origin
    return details


def native_llm_timeout_seconds(checkout):
    value=load_upstream(checkout)["settings"].get_settings().llm.timeout_s
    if type(value) not in (int,float) or not math.isfinite(value) or value<=0 or int(value)!=value:
        raise ValueError("the native LLM timeout must be a positive whole number of seconds for this transport")
    return int(value)


class NativeRunConfig(Contract):
    version: Literal["secrl-native-qualification-v1"] = "secrl-native-qualification-v1"
    execution: Literal["owned-native-test","bounded-native-qualification"]
    upstream_checkout: Path
    source: SourceSpec
    scope: PublicScope
    window: TimeWindow
    alert_id: Text | None = None
    supplied_ioc: Text | None = None
    hypothesis: Text | None = None
    row_limit: Annotated[int,Field(gt=0)]
    edge_limit: Annotated[int,Field(gt=0)]
    bulk_limits: QueryLimits
    roles: dict[str,list[str]|str]
    teacher_specs: tuple[TransportSpec,...]
    student_specs: tuple[TransportSpec,...]
    catalog: dict
    protocol: EvaluationProtocol
    resources: RunLimits
    scout_actions: Annotated[int,Field(gt=0)]
    scout_revision_actions: Annotated[int,Field(ge=0)]
    author_actions: Annotated[int,Field(gt=0)]
    author_repairs: Annotated[int,Field(ge=0,le=1)]
    checkpoint_actions: Annotated[int,Field(gt=0)]
    max_checkpoints: Annotated[int,Field(gt=0,le=4)]
    run_name: Text = "qualification"
    minimum_free_bytes: Annotated[int,Field(ge=0)] = 0
    teacher_retry_policy: TeacherRetryPolicy = TeacherRetryPolicy()
    teacher_logical_call_limit: Annotated[int,Field(gt=0)] | None = None
    scout_output_tokens: Annotated[int,Field(gt=0)] | None = None
    author_output_tokens: Annotated[int,Field(gt=0)] | None = None
    author_length_rewrite_policy: Literal["native-author-length-rewrite-v1"] | None = None
    scout_length_rewrite_policy: Literal["native-scout-length-rewrite-v1"] | None = None
    tenant_start_context_policy: Literal["native-tenant-author-start-context-v1"] | None = None
    prepared_source: PreparedSourceRef | None = None
    g1_program_derivations: Literal[1,2] = 1
    checkpoint_scoring_policy: CheckpointScoringPolicy = GROUNDED_CP_POLICY

    @model_serializer(mode="wrap")
    def omit_unused_prepared_source(self,handler):
        data=handler(self)
        if self.prepared_source is None:
            data.pop("prepared_source",None)
        if self.g1_program_derivations==1:
            data.pop("g1_program_derivations",None)
        if self.checkpoint_scoring_policy==GROUNDED_CP_POLICY:
            data.pop("checkpoint_scoring_policy",None)
        if self.author_output_tokens is None:
            data.pop("author_output_tokens",None)
        if self.author_length_rewrite_policy is None:
            data.pop("author_length_rewrite_policy",None)
        if self.scout_length_rewrite_policy is None:
            data.pop("scout_length_rewrite_policy",None)
        if self.tenant_start_context_policy is None:
            data.pop("tenant_start_context_policy",None)
        return data

    def with_teacher_runtime(self,*,resources:RunLimits,timeout_seconds:int|None=None,retry_policy:TeacherRetryPolicy|None=None,
                             scout_output_tokens:int|None=None,author_output_tokens:int|None=None,
                             author_length_rewrite_policy:Literal["native-author-length-rewrite-v1"]|None=None,
                             scout_length_rewrite_policy:Literal["native-scout-length-rewrite-v1"]|None=None,
                             tenant_start_context_policy:Literal["native-tenant-author-start-context-v1"]|None=None):
        data=self.model_dump(mode="json")
        delegated=any(spec.model_timing_policy==NATIVE_MODEL_TIMING_POLICY for spec in self.teacher_specs)
        if timeout_seconds is None:
            timeout_seconds=native_llm_timeout_seconds(self.upstream_checkout) if delegated else 240
        if delegated and timeout_seconds!=native_llm_timeout_seconds(self.upstream_checkout):
            raise ValueError("native SDK timing cannot be replaced by a SecRL teacher cutoff")
        for spec in data["teacher_specs"]:
            spec["generation"]["timeout_seconds"]=timeout_seconds
        data["teacher_retry_policy"]=(retry_policy or TeacherRetryPolicy()).model_dump(mode="json")
        data["resources"]=resources.model_dump(mode="json")
        if scout_output_tokens is not None:
            data["scout_output_tokens"]=scout_output_tokens
        if author_output_tokens is not None:
            data["author_output_tokens"]=author_output_tokens
        if author_length_rewrite_policy is not None:
            data["author_length_rewrite_policy"]=author_length_rewrite_policy
        if scout_length_rewrite_policy is not None:
            data["scout_length_rewrite_policy"]=scout_length_rewrite_policy
        if tenant_start_context_policy is not None:
            data["tenant_start_context_policy"]=tenant_start_context_policy
        return type(self).model_validate_json(json.dumps(data))

    def with_native_model_timing(self):
        timeout=native_llm_timeout_seconds(self.upstream_checkout)
        data=self.model_dump(mode="json")
        for collection in ("teacher_specs","student_specs"):
            for spec in data[collection]:
                spec["generation"]["timeout_seconds"]=timeout
                spec["model_timing_policy"]=NATIVE_MODEL_TIMING_POLICY
        data["protocol"].update(model_timeout_seconds=timeout,wall_limit_seconds=None)
        students={spec["generation"]["deployment"]:spec for spec in data["student_specs"]}
        for model in data["protocol"]["models"]:
            model["settings"]["transport_fingerprint"]=fingerprint(
                TransportSpec.model_validate_json(json.dumps(students[model["model_id"]])))
        return type(self).model_validate_json(json.dumps(data))

    @model_validator(mode="after")
    def exact_bindings(self):
        if self.resources.resource_policy!="bounded":
            raise ValueError("native execution requires bounded resources, not metadata accounting-only")
        if self.protocol.model_accounting_policy!=self.resources.model_accounting_policy:
            raise ValueError("native protocol must prospectively bind the same model-accounting policy as its resources")
        native_timing=any(spec.model_timing_policy is not None for spec in (*self.teacher_specs,*self.student_specs))
        if native_timing:
            timeout=native_llm_timeout_seconds(self.upstream_checkout)
            if (self.resources.model_accounting_policy!="pipeline-testing" or self.protocol.wall_limit_seconds is not None
                    or self.protocol.model_timeout_seconds!=timeout or any(
                        spec.model_timing_policy!=NATIVE_MODEL_TIMING_POLICY or spec.generation.timeout_seconds!=timeout
                        for spec in (*self.teacher_specs,*self.student_specs))):
                raise ValueError("future native model timing requires SDK-only pinned timeout bindings and no student trial cutoff")
        elif self.protocol.wall_limit_seconds is None:
            raise ValueError("a disabled student trial cutoff requires explicit native SDK timing")
        if self.resources.model_accounting_policy!="pipeline-testing" and any(
                isinstance(spec.price,CopilotReportedUsage) for spec in (*self.teacher_specs,*self.student_specs)):
            raise ValueError("reported-only model usage is pipeline-testing-only; enforced admission requires a tariff")
        if "/" in self.run_name or "\\" in self.run_name or self.run_name in (".",".."):
            raise ValueError("native run name must remain within its private output root")
        if self.teacher_logical_call_limit is not None and self.teacher_logical_call_limit>self.resources.caps["nonstudent_requests"]:
            raise ValueError("logical teacher calls exceed the finite transport-attempt allowance")
        planned=[model.model_id for model in self.protocol.models for _ in range(3)]
        if self.roles.get("solvers")!=planned:
            raise ValueError("native qualification routes must equal the exact nine-trial schedule")
        teachers={spec.generation.deployment:spec for spec in self.teacher_specs}
        students={spec.generation.deployment:spec for spec in self.student_specs}
        expected={model for role,value in self.roles.items() if role!="solvers"
                  for model in (value if isinstance(value,list) else [value]) if model}
        if set(teachers)!=expected or len(teachers)!=len(self.teacher_specs) or any(
            spec.role!="nonstudent" for spec in self.teacher_specs
        ):
            raise ValueError("every configured native teacher route needs one explicit nonstudent transport")
        scout_models=[*self.roles.get("explore",[]),*([self.roles["fallback"]] if self.roles.get("fallback") else [])]
        if self.scout_output_tokens is not None and any(
            self.scout_output_tokens>teachers[model].generation.max_completion_tokens for model in scout_models
        ):
            raise ValueError("scout output allocation exceeds its exact teacher transport ceiling")
        if self.author_output_tokens is not None and any(
            self.author_output_tokens>teachers[model].generation.max_completion_tokens for model in scout_models
        ):
            raise ValueError("author output allocation exceeds its exact teacher transport ceiling")
        if self.author_length_rewrite_policy is not None and self.author_output_tokens is None:
            raise ValueError("author length rewrite requires its explicit existing output allocation")
        if self.scout_length_rewrite_policy is not None and self.scout_output_tokens is None:
            raise ValueError("scout length rewrite requires its explicit existing output allocation")
        if self.tenant_start_context_policy is not None and self.scope.mode!="tenant":
            raise ValueError("tenant author start context cannot change incident behavior")
        if set(students)!={model.model_id for model in self.protocol.models} or len(students)!=3:
            raise ValueError("every scheduled student needs one exact transport")
        for model in self.protocol.models:
            spec=students[model.model_id]
            if (spec.role!="student" or model.settings.get("transport_fingerprint")!=fingerprint(spec)
                    or spec.generation.max_completion_tokens!=self.protocol.output_token_limit
                    or spec.generation.timeout_seconds>self.protocol.model_timeout_seconds):
                raise ValueError("student settings differ from the frozen effective protocol")
            expected=STUDENT_FRAMING_POLICY if self.protocol.version in NATIVE_FRAMING_PROTOCOL_VERSIONS else None
            if spec.student_output_policy!=expected:
                raise ValueError("student framing policy differs from its explicit protocol version")
            if spec.provider_422_policy!=self.protocol.student_provider_422_policy:
                raise ValueError("student HTTP422 policy differs from its frozen protocol")
            if spec.provider_400_refusal_policy!=self.protocol.student_provider_400_refusal_policy:
                raise ValueError("student HTTP400 refusal policy differs from its frozen protocol")
            validate_catalog_binding(spec,self.catalog)
        if self.scope.mode=="incident":
            if self.alert_id is None or self.supplied_ioc is not None or self.hypothesis is not None:
                raise ValueError("incident qualification requires its actual source alert only")
        elif self.alert_id is not None or self.supplied_ioc is None or self.hypothesis is None:
            raise ValueError("tenant qualification requires its supplied IOC/hypothesis, not a fake alert")
        if self.execution=="bounded-native-qualification":
            if (self.protocol.output_token_limit!=16384 or self.source.query_limits.timeout_ms!=30000
                    or self.minimum_free_bytes==0
                    or any(spec.generation.reasoning_effort!="medium" or spec.generation.max_completion_tokens!=16384
                           or not (isinstance(spec.price,CopilotCreditTariff)
                                   or self.resources.model_accounting_policy=="pipeline-testing"
                                   and isinstance(spec.price,CopilotReportedUsage))
                           for spec in (*self.teacher_specs,*self.student_specs))
                    or any(spec.nonstudent_output_policy!=NATIVE_JSON_POLICY for spec in self.teacher_specs)):
                raise ValueError("real qualification requires medium/16K/30s source SQL/official-credit/native teacher-JSON bindings and a nonzero free-space guard")
        return self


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
    def omit_legacy_origin(self,handler):
        data=handler(self)
        if self.origin_config is None:
            data.pop("origin_config",None)
        if self.provider_request is None:
            data.pop("provider_request",None)
        if self.provider_error is None:
            data.pop("provider_error",None)
        return data

    @model_validator(mode="after")
    def bounded_environment_origin(self):
        operational=self.error.get("operational")
        provider=(self.provider_request is not None and self.provider_error is not None)
        if (self.provider_request is None)!=(self.provider_error is None):
            raise ValueError("provider interruption requires both exact original request and error receipts")
        if provider:
            if (set(self.error)!={"type","detail"} or any(
                    not isinstance(self.error[key],str) or not self.error[key] for key in ("type","detail"))):
                raise ValueError("pre-author transport interruption requires its exact retained operational error")
        elif (self.error.get("type")!="ValidationOperationalError" or not isinstance(operational,dict)
                or operational.get("error_kind")!="environment"
                or operational.get("error_code")!="native_evidence_lookup"
                or operational.get("cause_type")!="OutOfMemoryException"):
            raise ValueError("operational exclusion requires the exact native evidence-lookup memory failure")
        documents=(self.outcome,self.cases,*((self.origin_config,) if self.origin_config is not None else ()),
                   *((self.provider_request,self.provider_error) if provider else ()))
        if (self.ledger.kind!="database" or self.ledger.size_bytes>64*1024*1024
                or any(doc.kind!="json" or doc.size_bytes>16*1024*1024 for doc in documents)):
            raise ValueError("operational exclusion requires finite original outcome/cases/resource-ledger artifacts")
        paths=[doc.path for doc in (*documents,self.ledger)]
        if len(set(paths))!=len(paths) or any(path!=path.resolve() for path in paths):
            raise ValueError("operational exclusion requires distinct resolved original artifacts")
        return self


class NativeOperationalExclusions(Contract):
    version: Literal["native-operational-exclusions-v1"] = "native-operational-exclusions-v1"
    entries: Annotated[tuple[NativeOperationalExclusion,...],Field(min_length=1,max_length=32)]


class NativePartialMeasurement(Contract):
    """Authenticated selection controls, never a native case disposition or a resumable trial."""

    frozen: FrozenQuestion
    selected_lineage_sha256: Digest
    slot_id: Annotated[str,Field(pattern=r"^L[0-9]+$")]
    evidence: SourceArtifact


class NativeSelectionProtocol(Contract):
    policy: Literal["native-history-selection-only-v1"] = "native-history-selection-only-v1"
    original: EvaluationProtocol
    prospective: EvaluationProtocol


class NativeSelectionSourceRepublication(Contract):
    policy: Literal["native-source-republication-selection-only-v1"]="native-source-republication-selection-only-v1"
    original: PreparedSourceRef
    prospective: PreparedSourceRef
    accepted_publication: SourceArtifact
    revision_request: SourceArtifact
    reviewed_adapter_delta: dict[str,dict[str,Digest]]
    catalog_transition: Literal["identical","private-memory-public-attachment-v1"]="identical"

    @model_validator(mode="after")
    def bounded(self):
        if self.original==self.prospective or not 1<=len(self.reviewed_adapter_delta)<=9:
            raise ValueError("selection republication requires distinct prepared refs and explicit reviewed builder deltas")
        if any(doc.kind!="json" or doc.size_bytes>16*1024*1024 or doc.path!=doc.path.resolve()
               for doc in (self.accepted_publication,self.revision_request)):
            raise ValueError("selection republication requires finite resolved publication/revision metadata")
        if any(set(delta)=={"current"} or len(delta)!=2 or "current" not in delta
               for delta in self.reviewed_adapter_delta.values()):
            raise ValueError("every reviewed builder delta requires its exact original and current digests")
        return self


class NativeRunHistory(Contract):
    source: SourceSpec
    scope: PublicScope
    window: TimeWindow
    prepared_source: PreparedSourceRef
    scouts: tuple[dict,...]
    items: tuple[dict,...]
    operational_exclusions: tuple[NativeOperationalExclusion,...] = ()
    partial_measurements: tuple[NativePartialMeasurement,...] = ()
    selection_protocol: NativeSelectionProtocol | None=None
    source_republication: NativeSelectionSourceRepublication | None=None
    _authenticated_republication: NativeSelectionSourceRepublication | None=PrivateAttr(default=None)

    @model_serializer(mode="wrap")
    def omit_unused_exclusions(self,handler):
        data=handler(self)
        if not self.operational_exclusions:
            data.pop("operational_exclusions",None)
        if not self.partial_measurements:
            data.pop("partial_measurements",None)
        if self.selection_protocol is None:
            data.pop("selection_protocol",None)
        if self.source_republication is None:
            data.pop("source_republication",None)
        return data

    def check(self,config,*,revalidate_id=None,retained_frozen_id=None):
        prepared_matches=self.prepared_source==config.prepared_source
        if self.source_republication is not None:
            proof=self.source_republication
            if self._authenticated_republication!=proof:
                raise ValueError("selection republication requires authentication by the normal metadata loader")
            if revalidate_id is not None or retained_frozen_id is not None:
                raise ValueError("selection republication cannot revalidate or reuse an old evaluation or panel")
            if (self.prepared_source not in (proof.original,proof.prospective)
                    or config.prepared_source!=proof.prospective):
                raise ValueError("selection republication differs from its authenticated original/prospective refs")
            prepared_matches=True
        if (self.source!=config.source or self.scope!=config.scope or self.window!=config.window or not prepared_matches):
            raise ValueError("native resume history differs from the exact source/scope/window/prepared identity")
        original_protocol=config.protocol
        if self.selection_protocol is not None:
            if (self.selection_protocol.prospective!=config.protocol or revalidate_id is not None
                    or retained_frozen_id is not None):
                raise ValueError("selection-only protocol history cannot revalidate or reuse an old evaluation")
            original_protocol=self.selection_protocol.original
        ids=[item["id"] for item in self.items]
        if len(set(ids))!=len(ids) or any(item.get("status") in (None,"pending") for item in self.items):
            raise ValueError("native resume history requires unique retained terminal dispositions")
        modules=load_upstream(config.upstream_checkout)
        partial_ids=[entry.frozen.identity for entry in self.partial_measurements]
        partial_paths=[entry.selected_lineage_sha256 for entry in self.partial_measurements]
        if len(set(partial_ids))!=len(partial_ids) or len(set(partial_paths))!=len(partial_paths):
            raise ValueError("partial measurement protections require unique frozen tasks and consumed paths")
        for entry in self.partial_measurements:
            frozen=entry.frozen
            if (frozen.source!=config.source.expected.model_dump(mode="json") or frozen.scope!=config.scope
                    or frozen.window!=config.window or frozen.protocol!=native_protocol_bindings(original_protocol)
                    or not any(json_digest(modules["stage_leads"]._key(card))==entry.selected_lineage_sha256
                               for card in self.scouts)):
                raise ValueError("partial measurement protection differs from source/scope/window/protocol/scouts")
        exclusions={entry.item_id:entry for entry in self.operational_exclusions}
        if len(exclusions)!=len(self.operational_exclusions) or set(exclusions)-set(ids):
            raise ValueError("operational exclusion identifiers are duplicated or unavailable")
        for item in self.items:
            entry=exclusions.get(item["id"])
            if entry is not None and entry.provider_error is not None and (
                    config.resources.model_accounting_policy!="pipeline-testing"
                    or any(item.get(key) for key in ("briefing","question","answer","secrl_frozen_revision","secrl_native_verdict"))):
                raise ValueError("provider interruption is testing-only pre-author used-path retention, never authored-task recovery")
            if entry is not None and (item["status"]!="error" or item.get("secrl_frozen_revision")
                    or item["id"]==revalidate_id or json_digest(item)!=entry.item_sha256
                    or not item.get("lead") or json_digest(modules["stage_leads"]._key(item["lead"]))!=entry.selected_lineage_sha256):
                raise ValueError("operational exclusion is exact-item/used-path-only, never a revalidation or changed disposition")
        for item in self.items:
            if item["id"]==revalidate_id and not item.get("secrl_frozen_revision") and (
                    item.get("secrl_native_verdict")
                    or any(not isinstance(item.get(key),str) or not item[key].strip() for key in ("briefing","question"))
                    or not isinstance(item.get("answer"),dict) or not item["answer"]):
                raise ValueError("unmeasured revalidation requires its complete authored task core and no native verdict")
            if (item["id"]==revalidate_id and item.get("secrl_frozen_revision")
                    and item["secrl_frozen_revision"]!=retained_frozen_id):
                raise ValueError("measured revalidation requires its exact authenticated complete-panel inventory")
            if item.get("status")!="error":
                continue
            frozen=bool(item.get("secrl_frozen_revision"))
            if (frozen and item["id"]==revalidate_id and item["secrl_frozen_revision"]!=retained_frozen_id
                    or not frozen and item["id"]!=revalidate_id and item["id"] not in exclusions):
                raise ValueError("native error history is exclusion-only after measurement or an exact unmeasured target")
        report=modules["stage_finalize"].R
        for item in self.items:
            if not isinstance(item.get("explorer"),str) or not item["explorer"].strip():
                raise ValueError("native history report requires actual explorer metadata: "+item["id"])
            if type(item.get("n_actions")) is not int or item["n_actions"]<0:
                raise ValueError("native history report requires actual nonnegative author action count: "+item["id"])
            try:
                report._item(item)
            except (KeyError,TypeError,AttributeError) as error:
                raise ValueError("native history cannot render the pinned report item: "+item["id"]) from error


async def run_native(config:NativeRunConfig,output:Path,*,teacher_backend_factory=None,student_backend_factory=None,
                     prepared_lease=None,verified_source=None,native_history:NativeRunHistory|None=None,
                     panel_admission=None,revalidate_id=None,retained_panel=None,work_deadline=None,dispatch_claim=None,
                     consumed_claims=()):
    config=NativeRunConfig.model_validate_json(config.model_dump_json())
    if config.execution!="owned-native-test" and (teacher_backend_factory is not None or student_backend_factory is not None):
        raise ValueError("real qualification cannot substitute injected owned model backends")
    if prepared_lease is not None and (config.prepared_source is None or prepared_lease.reference!=config.prepared_source):
        raise ValueError("active prepared lease differs from the caller-bound expected manifest")
    if native_history is not None:
        native_history.check(config,revalidate_id=revalidate_id,
                             retained_frozen_id=retained_panel.frozen_fingerprint if retained_panel is not None else None)
    if retained_panel is not None and (native_history is None or revalidate_id is None or
        not any(item["id"]==revalidate_id and item.get("secrl_frozen_revision")==retained_panel.frozen_fingerprint
                for item in native_history.items)):
        raise ValueError("complete-panel recovery requires its explicit exact retained native target")
    if revalidate_id is not None and (native_history is None or
        sum(item["id"]==revalidate_id for item in native_history.items)!=1):
        raise ValueError("native revalidation requires its exact retained candidate")
    modules=load_upstream(config.upstream_checkout)
    type(modules["settings"].get_settings().roles).model_validate(config.roles)
    if output.exists():
        raise ValueError("native qualification requires one fresh output directory")
    if config.minimum_free_bytes and shutil.disk_usage(output.parent).free<config.minimum_free_bytes:
        raise ValueError("filesystem free-space metadata is below the declared native preparation guard")
    output.mkdir(parents=True,mode=0o700)
    ledger=LifetimeLedger(output/"resources"/"ledger.sqlite",config.resources,
                          **({"work_deadline":work_deadline} if work_deadline is not None else {}))
    session=source=router=stage=pipeline=owned_prepared=None
    primary=None
    cleanup=[]
    result={"version":config.version,"config_fingerprint":fingerprint(config),
            "candidate_status":"not_started","native_items":[],"evaluations":[],"generated_questions":0}
    try:
        publish(ledger,output/"config.json",config)
        session=VerifiedSourceSession(ledger,config.source,engine_type=NativePublicQueryEngine,
                                      verified_source=verified_source)
        if config.prepared_source is not None and prepared_lease is None:
            owned_prepared=PreparedSourceLease(ledger,config.prepared_source.base,config.prepared_source.window)
            prepared_lease=owned_prepared
        specs=tuple(sorted({(spec["etype"],spec["tbl"]) for spec in modules["graph"].SPECS
                            if spec["tbl"] in session.verifier.tables and session.verifier.tables[spec["tbl"]]["rows"]}))
        source=OwnedSourceBridge(config.upstream_checkout,session.verifier,output/"source",config.scope,config.window,
            spec_keys=specs,row_limit=config.row_limit,edge_limit=config.edge_limit,alert_id=config.alert_id,
            supplied_ioc=config.supplied_ioc,hypothesis=config.hypothesis,native_complete=True,
            resource_ledger=ledger,source_lease=session.source,bulk_limits=config.bulk_limits,prepared=prepared_lease)
        if retained_panel is not None:
            result["retained_panel_import"]=import_retained_panel(source,config.protocol,retained_panel,
                scoring_policy=config.checkpoint_scoring_policy)
        kwargs={"backend_factory":teacher_backend_factory} if teacher_backend_factory is not None else {}
        router=MeteredRoleRouter(ledger,config.teacher_specs,config.catalog,
                                retry_policy=config.teacher_retry_policy,**kwargs)
        students={spec.generation.deployment:spec for spec in config.student_specs}
        def client_for(plan):
            advertised=next(entry for entry in config.catalog["models"] if entry["id"]==plan.model.model_id)
            spec=students[plan.model.model_id]
            counter=native_input_counter(ledger,spec,advertised)
            options={"backend_factory":student_backend_factory} if student_backend_factory is not None else {}
            return MeteredJSONClient(ledger,spec,session_id="native-student:"+plan.trial_id,input_counter=counter,**options)
        stage=NativeSolverStage(source,config.protocol,client_for,lambda plan:session.student_port(plan.trial_id),
            checkpoint_model=config.roles["programs"][0],checkpoint_actions=config.checkpoint_actions,
            max_checkpoints=config.max_checkpoints,panel_admission=panel_admission,
            checkpoint_scoring_policy=config.checkpoint_scoring_policy,
            retained_frozen_only=retained_panel.frozen_fingerprint if retained_panel is not None else None,
            protected_questions=(tuple(canonical_native_question(source,item) for item in native_history.items
                if item.get("secrl_frozen_revision"))+tuple(entry.frozen.question for entry in native_history.partial_measurements))
                if native_history is not None else (),
            question_admission=(lambda question:dispatch_claim("question",question,ledger))
                if dispatch_claim is not None else None)
        tiers={"strong":[model.model_id for model in config.protocol.models if model.family in ("Astra","Sol")],
               "easy":[model.model_id for model in config.protocol.models if model.family=="Luna"]}
        pipeline=NativePipeline(source,router,config.roles,
                                call_cap=config.teacher_logical_call_limit or config.resources.caps["nonstudent_requests"],
                                solver_insertion=stage,tiers=tiers,scout_output_tokens=config.scout_output_tokens,
                                author_output_tokens=config.author_output_tokens,
                                author_length_rewrite_policy=config.author_length_rewrite_policy,
                                scout_length_rewrite_policy=config.scout_length_rewrite_policy,
                                tenant_start_context_policy=config.tenant_start_context_policy,
                                g1_program_derivations=config.g1_program_derivations)
        pipeline.settings.explore.scout.revise_budget=config.scout_revision_actions
        pipeline.settings.explore.pipeline.repairs=config.author_repairs
        pipeline.settings.explore.pipeline.repair_budget=config.author_actions
        common={"run":config.run_name,"incidents":[source.case.number]}
        await pipeline.stage("map",SimpleNamespace(**common,clusters=1))
        inherited=set()
        round_number=1
        if native_history is None:
            await pipeline.stage("scout",SimpleNamespace(**common,clusters=1,scout_budget=config.scout_actions,time_scout=True,rescout=""))
        else:
            # Native round 2 only refills failed slots; an accepted-only bank needs ordinary new-lead ranking.
            round_number=2 if any(item["status"]!="accepted" for item in native_history.items) else 1
            inherited={item["id"] for item in native_history.items}
            run=pipeline.settings.paths.runs/config.run_name
            async with pipeline.activated():
                pipeline.files.write_jsonl(run/f"scouts_{source.case.number}.jsonl",native_history.scouts)
                pipeline.files.write_jsonl(run/f"case_{source.case.number}.jsonl",native_history.items)
                (run/"run.json").write_text(json.dumps({"resumed_from":"caller-bound native history",
                                                       "resumed_ids":sorted(inherited)}))
        run=pipeline.settings.paths.runs/config.run_name
        if revalidate_id is not None:
            targets=[item for item in native_history.items if item["id"]==revalidate_id]
            pipeline.files.write_jsonl(run/"revalidation-input.jsonl",targets)
            validated=await pipeline.revalidate(targets,run/"revalidation")
            if len(validated)!=1 or validated[0]["id"]!=revalidate_id:
                raise ValueError("native revalidation must return its one exact retained target")
            retained=[validated[0] if item["id"]==revalidate_id else item for item in native_history.items]
            pipeline.files.write_jsonl(run/f"case_{source.case.number}.jsonl",retained)
            result["selected_native_lineage_sha256"]=[
                json_digest(pipeline.modules["stage_leads"]._key(targets[0]["lead"]))]
            result["revalidated_retained_id"]=revalidate_id
            inherited.discard(revalidate_id)
        else:
            await pipeline.stage("check-leads",SimpleNamespace(**common))
            partials=native_history.partial_measurements if native_history is not None else ()
            if partials or consumed_claims:
                # Filter only compiled selection input; retain the full original scout and case banks.
                checked=pipeline.modules["stage_leads"].leads_file(run,source.case.number)
                excluded={entry.selected_lineage_sha256 for entry in partials}|{entry["lineage"] for entry in consumed_claims}
                cards=pipeline.files.read_jsonl(checked)
                pipeline.files.write_jsonl(checked,[card for card in cards
                    if json_digest(pipeline.modules["stage_leads"]._key(card)) not in excluded])
            await pipeline.stage("select",SimpleNamespace(**common,round=round_number,leads=1,ext=0,join=0))
            selected_path=run/f"selected_{source.case.number}_r{round_number}.jsonl"
            selected=pipeline.files.read_jsonl(selected_path)
            if partials or consumed_claims:
                reserved=([entry.slot_id for entry in partials]+[entry["slot_id"] for entry in consumed_claims]+
                          [item["id"].rsplit("-",1)[-1] for item in native_history.items] if native_history is not None
                          else [entry["slot_id"] for entry in consumed_claims])
                next_slot=1+max(int(slot[1:]) for slot in reserved)
                for slot in selected:
                    slot["id"]=f"L{max(next_slot,int(slot['id'][1:])):02d}"
                    next_slot=int(slot["id"][1:])+1
                pipeline.files.write_jsonl(selected_path,selected)
                publish(ledger,output/"partial-measurement-selection-controls.json",{
                    "policy":"native-partial-measurement-exclusion-v1",
                    "excluded_lineages":sorted(excluded),"reserved_slot_ids":reserved,
                    "protected_frozen_ids":[entry.frozen.identity for entry in partials],
                    "prior_unmeasured_consumed_claims":list(consumed_claims),
                    "selected":selected,"native_case_rows_created":0,"old_trials_imported":0})
            keys=[pipeline.modules["stage_leads"]._key(item["card"]) for item in selected]
            old_keys={pipeline.modules["stage_leads"]._key(item["lead"]) for item in
                      (native_history.items if native_history is not None else ()) if item.get("lead")}
            if (len(keys)>1 or any(key in old_keys for key in keys)
                    or any(json_digest(key)==entry.selected_lineage_sha256 for key in keys for entry in partials)):
                raise ValueError("native selector repeated an already tried lead lineage")
            if any(json_digest(key)==entry["lineage"] for key in keys for entry in consumed_claims):
                raise ValueError("native selector repeated an authenticated prior unmeasured consumed claim")
            result["selected_native_lineage_sha256"]=[json_digest(key) for key in keys]
            if dispatch_claim is not None:
                for slot,key in zip(selected,keys):
                    dispatch_claim("lead",{"lineage":json_digest(key),"slot_id":slot["id"]},ledger)
            await pipeline.stage("explore",SimpleNamespace(**common,round=round_number,profile="generated",gates=None,budget=config.author_actions))
        await pipeline.stage("finalize",SimpleNamespace(**common))
        run=pipeline.settings.paths.runs/config.run_name
        items=[item for item in pipeline.files.read_jsonl(run/f"case_{source.case.number}.jsonl")
               if item["id"] not in inherited]
        result["native_items"]=items
        result["generated_questions"]=len(items)
        result["candidate_status"]="no_native_lead" if not items else items[0]["status"]
        for item in items:
            if item.get("secrl_frozen_revision"):
                evaluation=load_native_evaluation(source,config.protocol,item["secrl_frozen_revision"],
                                                  verdict_id=item.get("secrl_native_verdict"),
                                                  scoring_policy=config.checkpoint_scoring_policy)
                exported=evaluation.export()
                exported["native_selection_status"]=item["status"]
                result["evaluations"].append(exported)
        result["source_preparation"]={"mode":"verified_shared_duckdb" if prepared_lease is not None else "readonly_public_views",
                                      "payloads":source.materialized_payloads,
                                      "counts":source.operation_counts,
                                      "unavailable_display_attributes":source.graph_attribute_unavailability}
        if prepared_lease is not None:
            result["source_preparation"]["prepared_manifests"]=prepared_lease.reference.model_dump(mode="json")
    except asyncio.CancelledError as error:
        primary=error
    except Exception as error:
        primary=error
        from .transport import ProviderContentFiltered,ProviderPolicyRefusal,ProviderUnclassified422
        if isinstance(error,(ProviderContentFiltered,ProviderPolicyRefusal,ProviderUnclassified422)):
            result["candidate_status"]="provider_error_422" if isinstance(error,ProviderUnclassified422) else "refused"
            result["provider_failure_scope"]="question" if stage is not None and stage.revisions else "attempt-only"
        if isinstance(error,LocalModelFailure) and error.local_response_origin is not None and source is not None:
            try:
                if source.operational_error is not None:
                    raise source.operational_error
                verification=None
                if (config.resources.model_accounting_policy=="pipeline-testing" and verified_source is not None
                        and ledger.snapshot()["recorded_state"]=="blocked"):
                    if verified_source.spec!=config.source or source.lease is not session.source:
                        raise ValueError("failure verification epoch differs from the original source ownership")
                    with ledger._lock:
                        last_seen=ledger.con.execute("SELECT last_seen FROM run WHERE id=1").fetchone()[0]
                    if ledger.clock()<last_seen or ledger.remaining_seconds<=0:
                        raise ResourceExhausted("original model ledger clock/deadline prevents failure verification")
                    verification=verified_source.ledger
                if verification is None:
                    source.check_integrity()
                else:
                    source.check_integrity(verification_ledger=verification)
                if verification is not None:
                    result["failure_integrity_verification"]={"epoch_ledger":str(verification.path),
                        "owner":"verified-source-lease","checks":"same owned catalogs, refs, files and prepared bindings",
                        "model_ledger_state":ledger.snapshot()["recorded_state"]}
            except Exception as secondary:
                result["original_model_failure"]=_error_details(error)
                result["failure_integrity_error"]=_error_details(secondary)
                primary=secondary
        if isinstance(error,OwnershipAcquisitionError):
            result["acquisition_primary"]=_error_details(error.primary)
    finally:
        for name,owner,close in (
            ("native_pipeline",pipeline,lambda:pipeline.aclose(primary=primary)),
            ("native_trials",stage,lambda:stage.close(primary=primary)),
            ("teacher_router",router,lambda:router.aclose()),
            ("native_source",source,lambda:source.close()),
            ("prepared_source",owned_prepared,lambda:owned_prepared.close()),
            ("verified_source",session,lambda:session.close()),
        ):
            if owner is None:
                continue
            try:
                value=close()
                if hasattr(value,"__await__"):
                    await value
            except Exception as error:
                cleanup.append({"owner":name,"type":type(error).__name__,"detail":str(error)})
        if pipeline is not None:
            cleanup.extend(pipeline.cleanup_errors)
        result["error"]=None if primary is None else _error_details(primary)
        result["cleanup_errors"]=cleanup
        result["teacher_logical_calls"]=pipeline.context._llm.calls if pipeline is not None else 0
        try:
            publish(ledger,output/"outcome.json",{**result,"status":"pending_finalization",
                                                "resources_before_finalization":ledger.snapshot()})
        except (ValueError,OSError,RuntimeError,sqlite3.Error) as error:
            result["finalization_error"]={"type":type(error).__name__,"detail":str(error)}
        finally:
            ledger.close()
    resources=LifetimeLedger.readonly_snapshot(output/"resources"/"ledger.sqlite")
    usage_settled=not any(entry["reserved"] for entry in resources["usage"].values())
    operational_settled=not config.resources.blocking_reservations(resources["usage"])
    clean=resources["state"]=="active" and resources["within_total_time_bound"] and (
        operational_settled or resources["provider_holds_only"]) and all(
        state=="closed" for _,_,state,_ in resources["sessions"])
    if isinstance(primary,asyncio.CancelledError):
        raise primary
    return {**result,"status":"complete" if primary is None and not cleanup and not result.get("finalization_error") and clean else "error",
            "resources":resources,"current_attempt_usage_settled":usage_settled,
            "current_attempt_operational_settled":operational_settled,"scope_exhaustion_inferred":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args(argv)
    config=NativeRunConfig.model_validate_json(args.config.read_text())
    outcome=asyncio.run(run_native(config,args.output))
    print(json.dumps(outcome,default=str))
    return 0 if outcome["status"]=="complete" else 1


if __name__=="__main__":
    raise SystemExit(main())
