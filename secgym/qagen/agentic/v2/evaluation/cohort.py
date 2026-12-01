# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Bounded dry selection, never an admission/export operation or a yield-retirement policy."""

from collections import Counter
from typing import Literal

from pydantic import model_validator

from ...snapshot.contracts import Contract, Digest, Text
from ..protocol import SCOPES, EmpiricalProfile


class SelectionCandidate(Contract):
    task_fingerprint: Digest
    scope: Text
    reviewed_semantic_identity: Digest
    exposure_group: Text
    origin: Literal["generated", "reference_guided", "reference_import", "legacy"]
    candidate_id: Text | None = None
    origin_fingerprint: Digest | None = None
    profile: EmpiricalProfile
    required_release_checks_complete: bool


class CalibrationPanel(Contract):
    task_fingerprint: Digest
    scope: Text
    exposure_group: Text
    origin: Literal["generated", "reference_guided", "reference_import", "legacy"]
    native_grading_revision: Digest
    checkpoint_scoring_policy: Text
    profile: EmpiricalProfile

    @model_validator(mode="after")
    def complete_bound_panel(self):
        if self.task_fingerprint!=self.profile.task_fingerprint or any(
                trial.status!="complete" for trial in self.profile.trials):
            raise ValueError("calibration panel requires its exact genuinely complete nine-trial profile")
        return self


def plan_cohort(candidates: tuple[SelectionCandidate, ...], states: dict[str, str]) -> dict:
    if any(not isinstance(candidate,SelectionCandidate) for candidate in candidates):
        raise ValueError("calibration-only panels are not reviewed release-selection candidates")
    if set(states) != set(SCOPES) or any(state not in ("active", "paused", "retired") for state in states.values()):
        raise ValueError("declare every original scope; retirement and operational pause are distinct")
    if len({candidate.task_fingerprint for candidate in candidates}) != len(candidates):
        raise ValueError("duplicate candidate fingerprint")
    targets = {scope: (0 if state == "retired" else 50 if scope == "tenant" else 10) for scope, state in states.items()}
    selected, identities, bands = [], set(), Counter()
    counts = Counter()
    for candidate in candidates:
        if candidate.scope not in states or candidate.profile.task_fingerprint != candidate.task_fingerprint:
            raise ValueError("candidate scope/profile binding mismatch")
    remaining = list(candidates)
    while remaining:
        eligible = [
            item for item in remaining
            if states[item.scope] == "active" and counts[item.scope] < targets[item.scope]
            and item.origin in ("generated", "reference_guided") and item.required_release_checks_complete
            and item.profile.release_band_eligible and item.profile.validity == "valid"
            and item.reviewed_semantic_identity not in identities
        ]
        if not eligible:
            break
        # A soft aggregate preference within existing scope allocations, not per-scope tier quotas.
        item = min(eligible, key=lambda value: (bands[value.profile.band], value.task_fingerprint))
        selected.append(item.task_fingerprint)
        identities.add(item.reviewed_semantic_identity)
        counts[item.scope] += 1
        bands[item.profile.band] += 1
        remaining.remove(item)
    return {
        "version": "secrl-v2-cohort-dry-selection-v1", "admitted": False,
        "target": sum(targets.values()), "selected_for_dry_plan": selected,
        "by_band": dict(bands),
        "scopes": {scope: {"state": states[scope], "target": target, "selected": counts[scope],
                           "shortfall": target-counts[scope]} for scope, target in targets.items()},
    }


def calibration_observations(candidates: tuple[SelectionCandidate | CalibrationPanel, ...]) -> tuple[dict, ...]:
    """Keep valid completed episodes, including VeryEasy/unselected/mixed panels, with exposure groups."""
    seen=set()
    for item in candidates:
        identity=(item.task_fingerprint,item.profile.protocol_fingerprint,
                  item.native_grading_revision if isinstance(item,CalibrationPanel) else None)
        if item.profile.task_fingerprint!=item.task_fingerprint or identity in seen:
            raise ValueError("calibration profile binding differs or the same task/protocol/grade is duplicated")
        seen.add(identity)
    return tuple(
        {"task_fingerprint": item.task_fingerprint, "exposure_group": item.exposure_group,
         "origin": item.origin, "panel_band": item.profile.band, "trial": trial.model_dump(mode="json"),
         **({"scope":item.scope,"protocol_fingerprint":item.profile.protocol_fingerprint,
             "native_grading_revision":item.native_grading_revision,
             "checkpoint_scoring_policy":item.checkpoint_scoring_policy}
            if isinstance(item,CalibrationPanel) else {})}
        for item in candidates if item.profile.validity == "valid"
        for trial in item.profile.trials if trial.status == "complete"
    )
