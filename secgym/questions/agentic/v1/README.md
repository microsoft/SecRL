# SecRL v2 benchmark — agentic dataset v1

This is the first repository version of the consolidated **745-question SecRL
v2 benchmark**. `v1` is the version of the files in this directory, not the
benchmark generation protocol. The release preserves the original questions,
contexts and typed answers. No revised questions are included.

| Population | Questions | Difficulty evidence |
|---|---:|---|
| Legacy references | 641 | No new v2 grade |
| Selected SecRL-generated questions | 54 | Native nine-trial panel: 33 Easy, 17 Medium, 1 Hard; 3 Very Easy retained for calibration only |
| Unchanged originals from Dataset-888 | 50 | External four-model panel: 41 Easy, 1 Medium, 8 Hard |

There are **678 incident-scoped** and **67 tenant-scoped** questions. All 111
additional originals in `999 minus 888` were excluded by release decision,
not labeled as 111 individual failures. Do not combine grades from the two
different panels into a single empirical difficulty scale.
See the [scope and difficulty report](SCOPE_AND_DIFFICULTY.md) for the
per-incident and tenant breakdown, calibration records, and tier methodology.

## Files and usage

- [questions.jsonl](questions.jsonl) contains the **questions and context**, without answers. Each
  JSON line has `id`, `scope`, `context` and `question`. The 50 external
  originals also retain `revision_id`, `serving_view_id` and `answer_format`.
- [answer-key.jsonl](answer-key.jsonl) is **for evaluators, not model input**.
  Join each row to a student task by `id`; `revision_id` must also match when
  present. The key contains only identifiers and the original typed `answer`.
  For legacy and generated records it uses `type`, `kind`, `value` and
  `tolerance`, with `accepted` or `tolerance_unit` where present. External
  originals use `format` and `value`. Preserve numeric values, string case,
  list order, normalization and tolerance as specified; do not coerce all
  answers to strings.
- [manifest.json](manifest.json) records the row counts and SHA-256 digests,
  scope counts, population order and the three calibration-only IDs. The two
  JSONL files have the same ordering. The manifest is release metadata, not
  part of the task prompt.

This is an **answer-only** repository release. Private grading SQL, witness
rows, checkpoint rubrics, solver trajectories, internal provenance and source
databases are not included. The answer key alone cannot reproduce checkpoint
scores. For the independent question generator, see the
[agentic qagen guide](../../../qagen/agentic/README.md).

To check the tracked files, hashes and question/key pairing from the repository
root (Python 3.11+, no model or database):

```bash
python -m unittest discover -s secgym/qagen/agentic/tests -p test_benchmark_release.py
```
