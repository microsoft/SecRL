# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""End-to-end tests of the two public generation modes on synthetic data."""

import io
import json
import os
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from functools import partial
from pathlib import Path
from unittest.mock import patch

import duckdb
import generation_fixture as fixtures

from secgym.qagen.agentic import generate
from secgym.qagen.agentic.snapshot.contracts import fingerprint
from secgym.qagen.agentic.v2.gateway.spec import NATIVE_JSON_POLICY, TransportSpec
from secgym.qagen.agentic.v2.gateway.tokens import ResponsesInputBound
from secgym.qagen.agentic.v2.generation import controller
from secgym.qagen.agentic.v2.generation.upstream import load_upstream
from secgym.qagen.agentic.v2.protocol import json_digest
from secgym.qagen.agentic.v2.runtime.budget import LifetimeLedger
from secgym.qagen.agentic.v2.runtime.io import VerifiedSourceSession
from secgym.qagen.agentic.v2.source import prepared
from secgym.qagen.agentic.v2.source.bridge import OwnedSourceBridge
from secgym.qagen.agentic.v2.source.sql import NativePublicQueryEngine


class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.checkout = Path(os.environ.get("EXCYTIN_CHECKOUT", fixtures.UPSTREAM)).resolve()
        self.modules = load_upstream(self.checkout)
        patcher = patch.object(fixtures, "UPSTREAM", self.checkout)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fixture = fixtures.ControllerFixture()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.addCleanup(self.modules["settings"].init_settings)

    def test_prepared_source_reopens_and_rejects_changed_adapter(self):
        config, root = self.fixture.config, self.fixture.root
        store = root / "shared"

        def unlock_fixture_dirs():
            for directory, _, _ in os.walk(store):
                Path(directory).chmod(0o700)

        self.addCleanup(unlock_fixture_dirs)
        ledger = LifetimeLedger(root / "prepare" / "ledger.sqlite", config.resources)
        self.addCleanup(ledger.close)
        session = VerifiedSourceSession(ledger, config.source, engine_type=NativePublicQueryEngine)
        self.addCleanup(session.close)
        specs = tuple({(s["etype"], s["tbl"]) for s in self.modules["graph"].SPECS
                       if s["tbl"] in session.verifier.tables and session.verifier.tables[s["tbl"]]["rows"]})
        options = dict(spec_keys=specs, row_limit=config.row_limit, edge_limit=config.edge_limit,
                       bulk_limits=config.bulk_limits, alert_id=config.alert_id)
        ref = prepared.prepare_source(session, self.checkout, store, config.scope, config.window, **options)
        lease = prepared.PreparedSourceLease(ledger, ref.base, ref.window)
        self.addCleanup(lease.close)
        with patch.object(self.modules["graph"], "build_edges", side_effect=AssertionError("unexpected rebuild")):
            reader = OwnedSourceBridge(self.checkout, session.verifier, root / "reader", config.scope, config.window,
                                       native_complete=True, resource_ledger=ledger, source_lease=session.source,
                                       prepared=lease, **options)
        self.addCleanup(reader.close)
        lease.require(reader)

        hash_file = prepared.file_sha256
        def changed_io(path):
            return "0" * 64 if path.name == "io.py" else hash_file(path)

        with patch.object(prepared, "file_sha256", side_effect=changed_io):
            with self.assertRaisesRegex(ValueError, "source/builder/spec identity"):
                lease.require(reader)

    def test_default_native_run_generates_and_finalizes_without_secrl_checkpoints(self):
        root = self.fixture.root
        # Upstream expects the original incident columns and a populated diagnostics table;
        # the SecRL fixture's public projection intentionally does not contain these.
        tenant = root / "tenant.duckdb"
        shutil.copyfile(root / "prototype/source.duckdb", tenant)
        with duckdb.connect(str(tenant)) as con:
            cols = {r[0] for r in con.execute("DESCRIBE SecurityIncident").fetchall()}
            for name in ("Classification", "ClassificationReason", "ClassificationComment", "Comments", "Tasks",
                         "BookmarkIds", "Labels", "AdditionalData"):
                if name not in cols:
                    con.execute(f'ALTER TABLE SecurityIncident ADD COLUMN "{name}" VARCHAR')
            con.execute("CREATE TABLE AzureDiagnostics AS SELECT 1 AS _rid, 'fixture' AS Category")
        # Independent native Ctx owners open the graph files in their own catalog.
        for name in ("graph.duckdb", "graph_extra.duckdb"):
            shutil.copyfile(root / "prototype" / name, root / name)
        final = self.fixture.final
        card = {k: final[k] for k in ("start_node", "answer_nodes", "start_artifact", "task_type")}
        card.update(title="Recorded follow-up", path=final["chain"], answer_kind="ip", intent="other",
                    hidden_link="Created-image execution links to a later connection.")
        calls = []

        async def answer(model, messages, *, tag, **kwargs):
            calls.append(tag)
            if tag.startswith(("scout:", "explore:")):
                turn = int(tag.rsplit(":", 1)[1])
                if turn <= len(final["chain"]):
                    hop = final["chain"][turn - 1]
                    return {"action": "edges", "args": {"src": hop["from"], "dst": hop["to"], "etype": hop["etype"]}}
                return {"final": deepcopy({"leads": [card]} if tag.startswith("scout:") else final)}
            if tag.startswith("qsql") or tag == "xsolve" and "RESULT (" not in messages[-1]["content"]:
                return {"sql": fixtures.answer_sql(fixtures.PARENT_HASH, "set")}
            if tag == "qback":
                return {"type": "entity", "kind": "ip", "ambiguities": []}
            if tag == "qprobe":
                return {"sql": "SELECT RemoteIP FROM DeviceNetworkEvents WHERE InitiatingProcessId="
                               "(SELECT MAX(ProcessId) FROM DeviceProcessEvents)"}
            if tag == "xsolve":
                return {"answer": final["answer"]["value"]}
            if tag == "xreal":
                return {"realism": 4, "finding": "Recorded follow-up", "reconstructs": True, "briefing_ok": True,
                        "clear": True, "trivia": False, "issues": []}
            if tag.startswith("refute:"):
                if int(tag.rsplit(":", 1)[1]) <= 20:
                    return {"action": "sql", "args": {"query": "SELECT FileName FROM DeviceProcessEvents"}}
                return {"final": {"verdict": "sound", "briefing_issues": []}}
            self.fail(f"unexpected native model role: {tag}")

        options = [f"paths.runs={root}", f"paths.tenant_db={tenant}", f"paths.graph_db={root}/graph.duckdb",
                   f"paths.extra_db={root}/graph_extra.duckdb", f"paths.llm_cache={root}/cache.db", "llm.offline=true"]
        argv = ["--", "--run", "native-test", "5", "--no-time-scout", "--scout-budget", "6",
                "--leads", "1", "--leads2", "0", "--ext", "0", "--join", "0"]
        for option in options:
            argv.extend(["--set", option])
        with patch.dict(os.environ, EXCYTIN_CHECKOUT=str(self.checkout)), patch.object(
            self.modules["context"].LLM, "achat_json", side_effect=answer
        ), self.assertRaises(SystemExit) as exited:
            generate.main(argv)
        self.assertEqual(exited.exception.code, 0)
        native = root / "native-test"
        records = list(map(json.loads, (native / "questions_accepted.jsonl").read_text().splitlines()))
        self.assertEqual([r["answer"] for r in records], [final["answer"]],
                         (native / "review_report.md").read_text()[-5000:])
        self.assertEqual(len(records[0]["solvers"]), 4)
        self.assertTrue(all(not t.startswith("secrl-checkpoints") for t in calls))

    def production_config(self):
        data = self.fixture.config.model_dump(mode="json")
        data.update(execution="bounded-native-qualification", minimum_free_bytes=1)
        data["source"]["query_limits"]["timeout_ms"] = 30000
        data["protocol"]["output_token_limit"] = 16384
        names = ["gpt-5.6-luna", "gpt-6.2-astra", "gpt-5.6-sol"]
        roles = {value: name for value, name in zip(("owned-author", "owned-a", "owned-b"), names)}
        data["roles"] = {k: [roles.get(m, m) for m in v] if isinstance(v, list) else roles.get(v, v)
                         for k, v in data["roles"].items()}
        data["roles"]["solvers"] = [name for name in names for _ in range(3)]
        catalog = []
        for i, name in enumerate(names):
            tariff = fixtures.owned_tariff().model_copy(update={"model_id": name})
            rates = {"batch_size": tariff.token_batch_size}
            for t in tariff.tiers:
                rates[t.name] = {"max_prompt_tokens": t.input_threshold,
                                 **{key: getattr(t, field) // tariff.microusd_per_ai_credit for key, field in (
                                     ("input_price", "input_microusd_per_million"), ("output_price", "output_microusd_per_million"),
                                     ("cache_read_price", "cached_input_microusd_per_million"),
                                     ("cache_write_price", "cache_write_microusd_per_million"))}}
            entry = {**data["catalog"]["models"][i], "id": name, "billing": {"token_prices": rates}}
            catalog.append(entry)
            for key in ("teacher_specs", "student_specs"):
                spec = data[key][i]
                spec["generation"].update(deployment=name, max_completion_tokens=16384)
                spec.update(price=tariff.model_dump(mode="json"), capability_evidence=json_digest(entry),
                            token_counter_identity=ResponsesInputBound(entry, output_limit=16384).identity)
                if key == "teacher_specs":
                    spec["nonstudent_output_policy"] = NATIVE_JSON_POLICY
                else:
                    model = data["protocol"]["models"][i]
                    model["model_id"] = name
                    model["settings"]["transport_fingerprint"] = fingerprint(TransportSpec.model_validate_json(json.dumps(spec)))
        data["catalog"]["models"] = catalog
        path = self.fixture.root / "strict.json"
        path.write_text(json.dumps(data))
        return path

    def test_strict_cli_runs_the_real_controller_and_preserves_its_evidence(self):
        path = self.production_config()
        output = self.fixture.output
        args = ["--pipeline", "strict-evidence", "--config", str(path)]
        with patch.object(
            controller, "MeteredRoleRouter", partial(controller.MeteredRoleRouter,
                         backend_factory=self.fixture.teacher)), patch.object(controller, "MeteredJSONClient",
                         partial(controller.MeteredJSONClient, backend_factory=self.fixture.student)):
            self.assertEqual(generate.main([*args, "--check-config"]), 0)
            self.assertFalse(output.exists())
            with redirect_stdout(io.StringIO()) as stdout:
                status = generate.main([*args, "--output", str(output)])
            summary = json.loads(stdout.getvalue().splitlines()[-1])
            self.assertEqual(status, 0, summary)
        result = json.loads((output / "outcome.json").read_bytes())
        self.assertEqual(result["candidate_status"], "accepted", result.get("error"))
        evaluation, = result["evaluations"]
        self.assertEqual(evaluation["native_selection_status"], "accepted")
        self.assertEqual(len(evaluation["trials"]), 9)
        self.assertTrue(evaluation["scorable_rubric"], evaluation["checkpoint_validation"].get("reason"))
        self.assertTrue(summary["checkpoint_qualified"])
        export = evaluation["question_export"]
        self.assertEqual(set(export["public"]), {"briefing", "question"})
        self.assertTrue(export["private"]["checkpoints"])
        self.assertEqual(export["private"]["answer"]["value"], self.fixture.final["answer"]["value"])
        with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            generate.main([*args, "--output", str(output)])
        self.assertIn("fresh output directory", err.getvalue())


class ArgumentTests(unittest.TestCase):
    def test_upstream_subdirectory_is_not_a_pinned_checkout(self):
        root = Path(os.environ.get("EXCYTIN_CHECKOUT", fixtures.UPSTREAM))
        with self.assertRaisesRegex(ValueError, "root of the pinned"):
            load_upstream(root / "configs")

    def test_rejects_mixed_mode_options_and_propagates_native_errors(self):
        for argv, message in ((["--config", "config.json"], "strict-evidence"),
                              (["--pipeline", "strict-evidence", "--", "--run", "x", "5"], "not native run arguments")):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as ex:
                generate.main(argv)
            self.assertNotEqual(ex.exception.code, 0)
            self.assertIn(message, err.getvalue())
        checkout = os.environ.get("EXCYTIN_CHECKOUT", str(fixtures.UPSTREAM))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as ex:
            generate.main(["--upstream-checkout", checkout, "--", "--run", "missing-incident"])
        self.assertEqual(ex.exception.code, 2)
        self.assertIn("incidents", err.getvalue())
