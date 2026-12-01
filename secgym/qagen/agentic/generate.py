# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Generate SOC investigation questions with ExCyTIn 2.0 or the modified SecRL pipeline."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pipeline", choices=("default", "strict-evidence"), default="default",
                        help="default: unchanged ExCyTIn 2.0 run; strict-evidence: modified SecRL generation")
    parser.add_argument("--upstream-checkout", type=Path, help="default: pinned checkout (or set EXCYTIN_CHECKOUT)")
    parser.add_argument("--config", type=Path, help="strict-evidence: native run configuration (JSON)")
    parser.add_argument("--output", type=Path, help="strict-evidence: fresh private output directory")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check-config", action="store_true", help="validate a strict-evidence config without running it")
    checks.add_argument("--print-config-schema", action="store_true", help="print the strict-evidence config JSON Schema")
    parser.add_argument("native_args", metavar="NATIVE_ARG", nargs=argparse.REMAINDER,
                        help="default: pass options to upstream run after -- (use -- --help to see them)")
    args = parser.parse_args(argv)
    if sys.version_info < (3, 11):
        parser.error("Both generation pipelines require Python 3.11 or later.")
    try:
        return _generate(args)
    except ModuleNotFoundError as error:
        parser.exit(1, f"Missing Python module {error.name!r}. Install the documented v2 dependencies "
                       "and check the upstream checkout.\n")
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"Could not verify the pinned checkout: {error}\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Generation failed: {error}\n")


def _generate(args: argparse.Namespace) -> int:
    if args.pipeline == "default":
        if args.config or args.output or args.check_config or args.print_config_schema:
            raise ValueError("Default generation takes upstream run options after --; "
                             "--config/--output before -- and the config checks are for strict-evidence.")
        checkout = args.upstream_checkout or os.environ.get("EXCYTIN_CHECKOUT")
        if not checkout:
            raise ValueError("Default generation requires --upstream-checkout PATH or EXCYTIN_CHECKOUT.")
        if args.native_args[:1] != ["--"]:
            raise ValueError("Pass native run arguments after --, for example: -- --run my-run 5")

        from .v2.generation.upstream import load_upstream

        cli = load_upstream(Path(checkout))["pipeline"]
        cli.main(["run", *args.native_args[1:]])
        return 0

    if args.upstream_checkout or args.native_args:
        raise ValueError("Strict-evidence uses upstream_checkout and scope from --config, not native run arguments.")

    from .v2.generation.config import NativeRunConfig
    from .v2.generation.controller import run_native

    if args.print_config_schema:
        if args.config or args.output:
            raise ValueError("--print-config-schema takes no config or output directory.")
        print(json.dumps(NativeRunConfig.model_json_schema(), indent=2))
        return 0
    if not args.config or (args.check_config and args.output) or (not args.check_config and not args.output):
        raise ValueError("Strict-evidence requires --config FILE and either --output NEW_DIRECTORY or --check-config.")
    config = NativeRunConfig.model_validate_json(args.config.read_bytes())
    if config.execution != "bounded-native-qualification":
        raise ValueError("The generation CLI requires execution='bounded-native-qualification', not an owned-test config.")
    if args.check_config:
        from .v2.gateway.spec import validate_catalog_binding
        from .v2.generation.upstream import load_upstream

        modules = load_upstream(config.upstream_checkout)
        type(modules["settings"].get_settings().roles).model_validate(config.roles)
        for spec in config.teacher_specs:
            validate_catalog_binding(spec, config.catalog)
        print(json.dumps({"pipeline": args.pipeline, "config": "valid", "run_started": False,
                          "checkpoint_scoring_policy": config.checkpoint_scoring_policy}))
        return 0

    outcome = asyncio.run(run_native(config, args.output))
    print(json.dumps({"pipeline": args.pipeline, "status": outcome["status"],
                      "candidate_status": outcome["candidate_status"], "checkpoint_qualified": _qualified(outcome),
                      "output": str(args.output),
                      "error": outcome["error"], "cleanup_errors": outcome["cleanup_errors"],
                      "finalization_error": outcome.get("finalization_error")}, allow_nan=False))
    return 0 if outcome["status"] == "complete" else 1


def _qualified(outcome: dict) -> bool:
    return outcome["status"] == "complete" and any(
        e.get("native_selection_status") == "accepted" and e.get("native_status") == "accepted"
        and e.get("native_validity") == "valid" and e.get("checkpoint_status") == "validated"
        and e.get("scorable_rubric") is True and len(e.get("trials", [])) == 9
        and all(t["result"]["status"] == "complete" for t in e["trials"])
        for e in outcome.get("evaluations", [])
    )


if __name__ == "__main__":
    raise SystemExit(main())
