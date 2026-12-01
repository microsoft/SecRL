# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Check the tracked answer-only release without a database or model gateway."""

import hashlib
import json
import unittest
from collections import Counter
from pathlib import Path


DATASET = Path(__file__).resolve().parents[3] / "questions" / "agentic" / "v1"


class BenchmarkReleaseTests(unittest.TestCase):
    def test_paired_release_files_and_prompt_boundary(self):
        manifest = json.loads((DATASET / "manifest.json").read_bytes())

        def records(name):
            data = (DATASET / name).read_bytes()
            rows = [json.loads(line) for line in data.splitlines()]
            self.assertEqual(manifest["files"][name], {
                "rows": len(rows), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            })
            self.assertEqual(len(rows), manifest["questions"])
            return rows

        tasks = records("student-tasks.jsonl")
        answers = records("answer-key.jsonl")
        self.assertEqual(len({t["id"] for t in tasks}), len(tasks))
        self.assertEqual(len({(t["context"], t["question"]) for t in tasks}), len(tasks))
        self.assertEqual(Counter(t["scope"] for t in tasks), manifest["by_scope"])
        populations = manifest["populations_in_file_order"]
        self.assertEqual(sum(p["count"] for p in populations), len(tasks))
        offset = 0
        for group in populations:
            ids = {t["id"] for t in tasks[offset:offset + group["count"]]}
            if "calibration_only_ids" in group:
                calibration = set(group["calibration_only_ids"])
                self.assertTrue(calibration <= ids)
                self.assertEqual(len(ids - calibration), group["challenge"])
            offset += group["count"]

        for task, key in zip(tasks, answers, strict=True):
            with self.subTest(id=task["id"]):
                self.assertEqual(key["id"], task["id"])
                public_fields = {"id", "scope", "context", "question"}
                key_fields = {"id", "answer"}
                answer = key["answer"]
                if "revision_id" in task:
                    public_fields.update(("revision_id", "serving_view_id", "answer_format"))
                    key_fields.add("revision_id")
                    self.assertEqual(key["revision_id"], task["revision_id"])
                    self.assertEqual(set(answer), {"format", "value"})
                    self.assertEqual(answer["format"], task["answer_format"])
                    self.assertEqual(set(answer["format"]), {"kind", "semantic_kind", "normalization", "tolerance", "units"})
                else:
                    self.assertEqual(set(answer) - {"accepted", "tolerance_unit"}, {"type", "kind", "tolerance", "value"})
                self.assertEqual(set(task), public_fields)
                self.assertEqual(set(key), key_fields)
