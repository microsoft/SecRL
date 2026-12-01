# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Run the finite strict-evidence native workflow and finalize its outcome."""

import argparse
import asyncio
import json
import shutil
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from ...snapshot.contracts import fingerprint
from ..evaluation.checkpoints import canonical_native_question
from ..evaluation.replay import import_retained_panel, load_native_evaluation
from ..evaluation.trials import NativeSolverStage
from ..gateway.client import MeteredJSONClient
from ..gateway.failures import (
    LocalModelFailure,
    ProviderAPITimeout,
    ProviderRequestTimeout,
    ProviderTransientError,
    ResponseHistoryMismatch,
)
from ..gateway.router import MeteredRoleRouter
from ..gateway.tokens import native_input_counter
from ..protocol import json_digest
from ..runtime.budget import LifetimeLedger, ResourceExhausted
from ..runtime.io import VerifiedSourceSession, publish
from ..source.bridge import OwnedSourceBridge
from ..source.lifecycle import OwnershipAcquisitionError
from ..source.prepared import PreparedSourceLease
from ..source.sql import NativePublicQueryEngine
from .config import NativeRunConfig
from .history import NativeRunHistory
from .pipeline import NativePipeline
from .upstream import load_upstream
from .validation import ValidationOperationalError


def _error_details(error: BaseException):
    details: dict[str, object] = {"type": type(error).__name__, "detail": str(error)}
    if isinstance(error, ValidationOperationalError):
        details["operational"] = error.details
    if isinstance(error, (ProviderRequestTimeout, ProviderAPITimeout)):
        details["timeout"] = error.diagnostics
    if isinstance(error, ProviderTransientError):
        details["request_context"] = error.request_context
    if isinstance(error, ResponseHistoryMismatch):
        details["history_mismatch"] = error.diagnostics
        if error.retention_errors:
            details["retention_errors"] = error.retention_errors
    if isinstance(error, (ProviderRequestTimeout, ProviderAPITimeout, ProviderTransientError)):
        if error.retention_errors:
            details["retention_errors"] = error.retention_errors
    if isinstance(error, LocalModelFailure) and error.local_response_origin is not None:
        details["local_response_origin"] = error.local_response_origin
    return details


async def run_native(
    config: NativeRunConfig,
    output: Path,
    *,
    teacher_backend_factory=None,
    student_backend_factory=None,
    prepared_lease=None,
    verified_source=None,
    native_history: NativeRunHistory | None = None,
    panel_admission=None,
    revalidate_id=None,
    retained_panel=None,
    work_deadline=None,
    dispatch_claim=None,
    consumed_claims=(),
):
    config = NativeRunConfig.model_validate_json(config.model_dump_json())
    if config.execution != "owned-native-test" and (
        teacher_backend_factory is not None or student_backend_factory is not None
    ):
        raise ValueError("real qualification cannot substitute injected owned model backends")
    if prepared_lease is not None and (
        config.prepared_source is None or prepared_lease.reference != config.prepared_source
    ):
        raise ValueError("active prepared lease differs from the caller-bound expected manifest")
    if native_history is not None:
        native_history.check(
            config,
            revalidate_id=revalidate_id,
            retained_frozen_id=retained_panel.frozen_fingerprint if retained_panel is not None else None,
        )
    if retained_panel is not None and (
        native_history is None
        or revalidate_id is None
        or not any(
            item["id"] == revalidate_id
            and item.get("secrl_frozen_revision") == retained_panel.frozen_fingerprint
            for item in native_history.items
        )
    ):
        raise ValueError("complete-panel recovery requires its explicit exact retained native target")
    if revalidate_id is not None and (
        native_history is None or sum(item["id"] == revalidate_id for item in native_history.items) != 1
    ):
        raise ValueError("native revalidation requires its exact retained candidate")
    modules = load_upstream(config.upstream_checkout)
    type(modules["settings"].get_settings().roles).model_validate(config.roles)
    if output.exists():
        raise ValueError("native qualification requires one fresh output directory")
    if config.minimum_free_bytes and shutil.disk_usage(output.parent).free < config.minimum_free_bytes:
        raise ValueError("filesystem free-space metadata is below the declared native preparation guard")
    output.mkdir(parents=True, mode=0o700)
    ledger = LifetimeLedger(
        output / "resources" / "ledger.sqlite",
        config.resources,
        **({"work_deadline": work_deadline} if work_deadline is not None else {}),
    )
    session = source = router = stage = pipeline = owned_prepared = None
    primary = None
    cleanup = []
    result = {
        "version": config.version,
        "config_fingerprint": fingerprint(config),
        "candidate_status": "not_started",
        "native_items": [],
        "evaluations": [],
        "generated_questions": 0,
    }
    try:
        publish(ledger, output / "config.json", config)
        session = VerifiedSourceSession(
            ledger, config.source, engine_type=NativePublicQueryEngine, verified_source=verified_source
        )
        if config.prepared_source is not None and prepared_lease is None:
            owned_prepared = PreparedSourceLease(
                ledger, config.prepared_source.base, config.prepared_source.window
            )
            prepared_lease = owned_prepared
        specs = tuple(
            sorted(
                {
                    (spec["etype"], spec["tbl"])
                    for spec in modules["graph"].SPECS
                    if spec["tbl"] in session.verifier.tables and session.verifier.tables[spec["tbl"]]["rows"]
                }
            )
        )
        source = OwnedSourceBridge(
            config.upstream_checkout,
            session.verifier,
            output / "source",
            config.scope,
            config.window,
            spec_keys=specs,
            row_limit=config.row_limit,
            edge_limit=config.edge_limit,
            alert_id=config.alert_id,
            supplied_ioc=config.supplied_ioc,
            hypothesis=config.hypothesis,
            native_complete=True,
            resource_ledger=ledger,
            source_lease=session.source,
            bulk_limits=config.bulk_limits,
            prepared=prepared_lease,
        )
        if retained_panel is not None:
            result["retained_panel_import"] = import_retained_panel(
                source, config.protocol, retained_panel, scoring_policy=config.checkpoint_scoring_policy
            )
        kwargs = {"backend_factory": teacher_backend_factory} if teacher_backend_factory is not None else {}
        router = MeteredRoleRouter(
            ledger, config.teacher_specs, config.catalog, retry_policy=config.teacher_retry_policy, **kwargs
        )
        students = {spec.generation.deployment: spec for spec in config.student_specs}

        def client_for(plan):
            advertised = next(
                entry for entry in config.catalog["models"] if entry["id"] == plan.model.model_id
            )
            spec = students[plan.model.model_id]
            counter = native_input_counter(ledger, spec, advertised)
            options = (
                {"backend_factory": student_backend_factory} if student_backend_factory is not None else {}
            )
            return MeteredJSONClient(
                ledger, spec, session_id="native-student:" + plan.trial_id, input_counter=counter, **options
            )

        stage = NativeSolverStage(
            source,
            config.protocol,
            client_for,
            lambda plan: session.student_port(plan.trial_id),
            checkpoint_model=config.roles["programs"][0],
            checkpoint_actions=config.checkpoint_actions,
            max_checkpoints=config.max_checkpoints,
            panel_admission=panel_admission,
            checkpoint_scoring_policy=config.checkpoint_scoring_policy,
            retained_frozen_only=retained_panel.frozen_fingerprint if retained_panel is not None else None,
            protected_questions=(
                tuple(
                    canonical_native_question(source, item)
                    for item in native_history.items
                    if item.get("secrl_frozen_revision")
                )
                + tuple(entry.frozen.question for entry in native_history.partial_measurements)
            )
            if native_history is not None
            else (),
            question_admission=(lambda question: dispatch_claim("question", question, ledger))
            if dispatch_claim is not None
            else None,
        )
        tiers = {
            "strong": [
                model.model_id for model in config.protocol.models if model.family in ("Astra", "Sol")
            ],
            "easy": [model.model_id for model in config.protocol.models if model.family == "Luna"],
        }
        pipeline = NativePipeline(
            source,
            router,
            config.roles,
            call_cap=config.teacher_logical_call_limit or config.resources.caps["nonstudent_requests"],
            solver_insertion=stage,
            tiers=tiers,
            scout_output_tokens=config.scout_output_tokens,
            author_output_tokens=config.author_output_tokens,
            author_length_rewrite_policy=config.author_length_rewrite_policy,
            scout_length_rewrite_policy=config.scout_length_rewrite_policy,
            tenant_start_context_policy=config.tenant_start_context_policy,
            g1_program_derivations=config.g1_program_derivations,
        )
        pipeline.settings.explore.scout.revise_budget = config.scout_revision_actions
        pipeline.settings.explore.pipeline.repairs = config.author_repairs
        pipeline.settings.explore.pipeline.repair_budget = config.author_actions
        common = {"run": config.run_name, "incidents": [source.case.number]}
        await pipeline.stage("map", SimpleNamespace(**common, clusters=1))
        inherited = set()
        round_number = 1
        if native_history is None:
            await pipeline.stage(
                "scout",
                SimpleNamespace(
                    **common, clusters=1, scout_budget=config.scout_actions, time_scout=True, rescout=""
                ),
            )
        else:
            # Native round 2 only refills failed slots; an accepted-only bank needs ordinary new-lead ranking.
            round_number = 2 if any(item["status"] != "accepted" for item in native_history.items) else 1
            inherited = {item["id"] for item in native_history.items}
            run = pipeline.settings.paths.runs / config.run_name
            async with pipeline.activated():
                pipeline.files.write_jsonl(run / f"scouts_{source.case.number}.jsonl", native_history.scouts)
                pipeline.files.write_jsonl(run / f"case_{source.case.number}.jsonl", native_history.items)
                (run / "run.json").write_text(
                    json.dumps(
                        {"resumed_from": "caller-bound native history", "resumed_ids": sorted(inherited)}
                    )
                )
        run = pipeline.settings.paths.runs / config.run_name
        if revalidate_id is not None:
            targets = [item for item in native_history.items if item["id"] == revalidate_id]
            pipeline.files.write_jsonl(run / "revalidation-input.jsonl", targets)
            validated = await pipeline.revalidate(targets, run / "revalidation")
            if len(validated) != 1 or validated[0]["id"] != revalidate_id:
                raise ValueError("native revalidation must return its one exact retained target")
            retained = [
                validated[0] if item["id"] == revalidate_id else item for item in native_history.items
            ]
            pipeline.files.write_jsonl(run / f"case_{source.case.number}.jsonl", retained)
            result["selected_native_lineage_sha256"] = [
                json_digest(pipeline.modules["stage_leads"]._key(targets[0]["lead"]))
            ]
            result["revalidated_retained_id"] = revalidate_id
            inherited.discard(revalidate_id)
        else:
            await pipeline.stage("check-leads", SimpleNamespace(**common))
            partials = native_history.partial_measurements if native_history is not None else ()
            if partials or consumed_claims:
                # Filter only compiled selection input; retain the full original scout and case banks.
                checked = pipeline.modules["stage_leads"].leads_file(run, source.case.number)
                excluded = {entry.selected_lineage_sha256 for entry in partials} | {
                    entry["lineage"] for entry in consumed_claims
                }
                cards = pipeline.files.read_jsonl(checked)
                pipeline.files.write_jsonl(
                    checked,
                    [
                        card
                        for card in cards
                        if json_digest(pipeline.modules["stage_leads"]._key(card)) not in excluded
                    ],
                )
            await pipeline.stage(
                "select", SimpleNamespace(**common, round=round_number, leads=1, ext=0, join=0)
            )
            selected_path = run / f"selected_{source.case.number}_r{round_number}.jsonl"
            selected = pipeline.files.read_jsonl(selected_path)
            if partials or consumed_claims:
                reserved = (
                    [entry.slot_id for entry in partials]
                    + [entry["slot_id"] for entry in consumed_claims]
                    + [item["id"].rsplit("-", 1)[-1] for item in native_history.items]
                    if native_history is not None
                    else [entry["slot_id"] for entry in consumed_claims]
                )
                next_slot = 1 + max(int(slot[1:]) for slot in reserved)
                for slot in selected:
                    slot["id"] = f"L{max(next_slot, int(slot['id'][1:])):02d}"
                    next_slot = int(slot["id"][1:]) + 1
                pipeline.files.write_jsonl(selected_path, selected)
                publish(
                    ledger,
                    output / "partial-measurement-selection-controls.json",
                    {
                        "policy": "native-partial-measurement-exclusion-v1",
                        "excluded_lineages": sorted(excluded),
                        "reserved_slot_ids": reserved,
                        "protected_frozen_ids": [entry.frozen.identity for entry in partials],
                        "prior_unmeasured_consumed_claims": list(consumed_claims),
                        "selected": selected,
                        "native_case_rows_created": 0,
                        "old_trials_imported": 0,
                    },
                )
            keys = [pipeline.modules["stage_leads"]._key(item["card"]) for item in selected]
            old_keys = {
                pipeline.modules["stage_leads"]._key(item["lead"])
                for item in (native_history.items if native_history is not None else ())
                if item.get("lead")
            }
            if (
                len(keys) > 1
                or any(key in old_keys for key in keys)
                or any(
                    json_digest(key) == entry.selected_lineage_sha256 for key in keys for entry in partials
                )
            ):
                raise ValueError("native selector repeated an already tried lead lineage")
            if any(json_digest(key) == entry["lineage"] for key in keys for entry in consumed_claims):
                raise ValueError("native selector repeated an authenticated prior unmeasured consumed claim")
            result["selected_native_lineage_sha256"] = [json_digest(key) for key in keys]
            if dispatch_claim is not None:
                for slot, key in zip(selected, keys):
                    dispatch_claim("lead", {"lineage": json_digest(key), "slot_id": slot["id"]}, ledger)
            await pipeline.stage(
                "explore",
                SimpleNamespace(
                    **common,
                    round=round_number,
                    profile="generated",
                    gates=None,
                    budget=config.author_actions,
                ),
            )
        await pipeline.stage("finalize", SimpleNamespace(**common))
        run = pipeline.settings.paths.runs / config.run_name
        items = [
            item
            for item in pipeline.files.read_jsonl(run / f"case_{source.case.number}.jsonl")
            if item["id"] not in inherited
        ]
        result["native_items"] = items
        result["generated_questions"] = len(items)
        result["candidate_status"] = "no_native_lead" if not items else items[0]["status"]
        for item in items:
            if item.get("secrl_frozen_revision"):
                evaluation = load_native_evaluation(
                    source,
                    config.protocol,
                    item["secrl_frozen_revision"],
                    verdict_id=item.get("secrl_native_verdict"),
                    scoring_policy=config.checkpoint_scoring_policy,
                )
                exported = evaluation.export()
                exported["native_selection_status"] = item["status"]
                result["evaluations"].append(exported)
        result["source_preparation"] = {
            "mode": "verified_shared_duckdb" if prepared_lease is not None else "readonly_public_views",
            "payloads": source.materialized_payloads,
            "counts": source.operation_counts,
            "unavailable_display_attributes": source.graph_attribute_unavailability,
        }
        if prepared_lease is not None:
            result["source_preparation"]["prepared_manifests"] = prepared_lease.reference.model_dump(
                mode="json"
            )
    except asyncio.CancelledError as error:
        primary = error
    except Exception as error:
        primary = error
        from ..gateway.failures import ProviderContentFiltered, ProviderPolicyRefusal, ProviderUnclassified422

        if isinstance(error, (ProviderContentFiltered, ProviderPolicyRefusal, ProviderUnclassified422)):
            result["candidate_status"] = (
                "provider_error_422" if isinstance(error, ProviderUnclassified422) else "refused"
            )
            result["provider_failure_scope"] = (
                "question" if stage is not None and stage.revisions else "attempt-only"
            )
        if (
            isinstance(error, LocalModelFailure)
            and error.local_response_origin is not None
            and source is not None
        ):
            try:
                if source.operational_error is not None:
                    raise source.operational_error
                verification = None
                if (
                    config.resources.model_accounting_policy == "pipeline-testing"
                    and verified_source is not None
                    and ledger.snapshot()["recorded_state"] == "blocked"
                ):
                    if verified_source.spec != config.source or source.lease is not session.source:
                        raise ValueError(
                            "failure verification epoch differs from the original source ownership"
                        )
                    with ledger._lock:
                        last_seen = ledger.con.execute("SELECT last_seen FROM run WHERE id=1").fetchone()[0]
                    if ledger.clock() < last_seen or ledger.remaining_seconds <= 0:
                        raise ResourceExhausted(
                            "original model ledger clock/deadline prevents failure verification"
                        )
                    verification = verified_source.ledger
                if verification is None:
                    source.check_integrity()
                else:
                    source.check_integrity(verification_ledger=verification)
                if verification is not None:
                    result["failure_integrity_verification"] = {
                        "epoch_ledger": str(verification.path),
                        "owner": "verified-source-lease",
                        "checks": "same owned catalogs, refs, files and prepared bindings",
                        "model_ledger_state": ledger.snapshot()["recorded_state"],
                    }
            except Exception as secondary:
                result["original_model_failure"] = _error_details(error)
                result["failure_integrity_error"] = _error_details(secondary)
                primary = secondary
        if isinstance(error, OwnershipAcquisitionError):
            result["acquisition_primary"] = _error_details(error.primary)
    finally:
        for name, owner, close in (
            ("native_pipeline", pipeline, lambda: pipeline.aclose(primary=primary)),
            ("native_trials", stage, lambda: stage.close(primary=primary)),
            ("teacher_router", router, lambda: router.aclose()),
            ("native_source", source, lambda: source.close()),
            ("prepared_source", owned_prepared, lambda: owned_prepared.close()),
            ("verified_source", session, lambda: session.close()),
        ):
            if owner is None:
                continue
            try:
                value = close()
                if hasattr(value, "__await__"):
                    await value
            except Exception as error:
                cleanup.append({"owner": name, "type": type(error).__name__, "detail": str(error)})
        if pipeline is not None:
            cleanup.extend(pipeline.cleanup_errors)
        result["error"] = None if primary is None else _error_details(primary)
        result["cleanup_errors"] = cleanup
        result["teacher_logical_calls"] = pipeline.context._llm.calls if pipeline is not None else 0
        try:
            publish(
                ledger,
                output / "outcome.json",
                {
                    **result,
                    "status": "pending_finalization",
                    "resources_before_finalization": ledger.snapshot(),
                },
            )
        except (ValueError, OSError, RuntimeError, sqlite3.Error) as error:
            result["finalization_error"] = {"type": type(error).__name__, "detail": str(error)}
        finally:
            ledger.close()
    resources = LifetimeLedger.readonly_snapshot(output / "resources" / "ledger.sqlite")
    usage_settled = not any(entry["reserved"] for entry in resources["usage"].values())
    operational_settled = not config.resources.blocking_reservations(resources["usage"])
    clean = (
        resources["state"] == "active"
        and resources["within_total_time_bound"]
        and (operational_settled or resources["provider_holds_only"])
        and all(state == "closed" for _, _, state, _ in resources["sessions"])
    )
    if isinstance(primary, asyncio.CancelledError):
        raise primary
    return {
        **result,
        "status": "complete"
        if primary is None and not cleanup and not result.get("finalization_error") and clean
        else "error",
        "resources": resources,
        "current_attempt_usage_settled": usage_settled,
        "current_attempt_operational_settled": operational_settled,
        "scope_exhaustion_inferred": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    config = NativeRunConfig.model_validate_json(args.config.read_text())
    outcome = asyncio.run(run_native(config, args.output))
    print(json.dumps(outcome, default=str))
    return 0 if outcome["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
