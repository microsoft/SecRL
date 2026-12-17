# Agentic question generation

Generate SOC investigation questions independently of the original SecRL
Gym/MySQL experiment runner. There is one generation entry point and two modes:

| `--pipeline` | What runs | Results |
|---|---|---|
| `default` (also used when omitted) | The pinned **ExCyTIn 2.0** `run` command, with the arguments you supply. No SecRL prompts, checkpoints, model substitutions, or extra gates. | Native accepted questions, bands, coverage, and review report. |
| `strict-evidence` | The **modified SecRL pipeline**: bounded native generation against a verified public source, frozen checkpoints, captured observations, and three trials each for Luna, Astra, and Sol. | Native decisions plus SecRL checkpoint validation, scoring and empirical profiles. |

`strict-evidence` names the existing pipeline, not a new grading policy. It
honors `checkpoint_scoring_policy` in the run configuration; the controller's
default is `native-checkpoint-grounded-v1`. Historical semantic-policy runs are
not regraded. A finished run is not necessarily an accepted question.

## Agentic v2 benchmark and generation

To use the benchmark without generating new questions, see the
[745-question SecRL v2 release](../../questions/agentic/v1/README.md).
It provides shareable questions with investigation context and a separate typed
answer key. See its [scope and difficulty report](../../questions/agentic/v1/SCOPE_AND_DIFFICULTY.md)
for incident/tenant coverage and calibration-only questions. Telemetry is
provisioned separately; keep the answer key out of agent inputs.

The unchanged upstream ExCyTIn `default` pipeline and the opt-in SecRL
`strict-evidence` pipeline are documented below. Neither replaces the original
datasets or the historical experiment runner.

## Install

The tested environment is **Linux (including WSL2), Python 3.11+, and Git**.
The strict pipeline uses POSIX file locks. Use an authorized checkout of ExCyTIn 2.0 at
commit `6321239e94eb23b357eb50890108162bda339b01`. Both modes verify the
pin and use upstream source in place; this package does not redistribute it.
From the SecRL repository root, in a fresh virtual environment, install just
the [generation dependencies](requirements.txt) and run from the checkout:

```bash
python -m pip install -r secgym/qagen/agentic/requirements.txt
export EXCYTIN_CHECKOUT=/path/to/Excytin_2_0
python -m secgym.qagen.agentic.generate --help
```

Help, printing the schema, and checking a config do not send model requests.
The shared query library imports the MySQL Python connector; neither mode needs a MySQL
server for generation. A **live** run needs provisioned data and model access. Use a
private output directory. Neither generator starts MySQL, selects an existing
benchmark split, or publishes questions automatically.

## Default: native ExCyTIn

```bash
python -m secgym.qagen.agentic.generate -- --help
python -m secgym.qagen.agentic.generate -- --run incident5 5
```

Everything after `--` goes to upstream `run`. For example, to supply upstream
YAML, use `-- --run incident5 -c /path/to/native.yaml 5`. You can also pass
`--pipeline default --upstream-checkout /path/to/Excytin_2_0` before `--`.
Configure the native tenant and graph DuckDBs, writable cache/output paths,
and gateway/model roles using the checkout's `configs/default.yaml` and
`docs/how_to_run.md`. Use a gateway you control and data approved for the
configured models; the harness does not silently reroute them.

The upstream run writes `questions_accepted.jsonl`, `by_band/`, `coverage.json`
and `review_report.md` under its configured run directory. The native accepted
records **contain answers**; do not hand the full file to students.

## Strict evidence: SecRL

```bash
python -m secgym.qagen.agentic.generate --pipeline strict-evidence --print-config-schema
python -m secgym.qagen.agentic.generate --pipeline strict-evidence \
  --config /path/to/native-run.json --check-config
python -m secgym.qagen.agentic.generate --pipeline strict-evidence \
  --config /path/to/native-run.json --output /private/runs/incident5-new
```

Use a [NativeRunConfig](v2/generation/config.py), **not** an upstream YAML
file, a cohort supervisor config, or a revision/evaluation manifest.
`--check-config` checks the typed run configuration, checkout, roles and
catalog bindings. It does not open the telemetry databases, contact the
gateway, prove entitlement, or guarantee that the questions will pass.

Bind these inputs explicitly:

- `execution: "bounded-native-qualification"`, `upstream_checkout`, the sealed
  serving bundle with its two reports and three databases, and query limits.
  Supply a real incident alert **or** a tenant IOC and hypothesis, and the
  source window. A verified prepared bundle can be reused; no fake incident
  or global writable source is needed.
- Teacher and student transports, the matching gateway catalog, and the
  [nine-trial protocol](v2/protocol.py). Provide **paths** to protected
  credential files, not inline tokens. Transport and source fingerprints
  must describe the actual resources; do not copy fixture hashes into a live
  config.
- Model, SQL, time, disk and ledger bounds for that run. Use a new output
  path. Generation does not start or resume an evaluation campaign.

For an existing site config, `--check-config` checks its bindings before
spending anything. The full schema can be redirected to
a file for tooling. [Public-view production](snapshot/serving.py), the [source bundle
contract](v2/runtime/io.py), and the [SecRL controller](v2/generation/controller.py)
define the source, model and scoring inputs.

The command prints the execution status, `checkpoint_qualified` (final native
selection with a valid scorable rubric and nine complete trials), and output
path. It does not interpret exit code zero as a question admission. The run keeps
its private artifacts, resource ledger and native results. For checkpoints,
use the frozen `question_export.public` for the student and
`question_export.private` for the grader. An unscorable rubric, duplicate
selection, pre-panel rejection, or interrupted run is not a retained strict
question. A student miss is a measurement, not an instruction to rewrite.

## Where to read the code

Start at [generate.py](generate.py). `default` goes directly to the pinned
[upstream loader](v2/generation/upstream.py). For `strict-evidence`, follow
[configuration](v2/generation/config.py) → [controller](v2/generation/controller.py)
→ [native pipeline stages](v2/generation/pipeline.py). The remaining packages
have distinct responsibilities:

| Package | Owns |
|---|---|
| [snapshot/](snapshot/) | Input contracts, raw observation normalization, graph construction, query limits and public projections. |
| [evidence/](evidence/) | Evidence verification, alternative witness proofs and typed answer comparisons. |
| [v2/source/](v2/source/) | Verified source leases, prepared graph bundles, scoped native views and read-only SQL. |
| [v2/gateway/](v2/gateway/) | The Copilot gateway adapter used by the strict workflow. [endpoint](v2/gateway/endpoint.py) and [SDK](v2/gateway/sdk.py) bind the local service; the [role router](v2/gateway/router.py) selects an exact deployment; the [client](v2/gateway/client.py) meters each dispatch. Framing, retries, token bounds and pricing live alongside them. |
| [v2/evaluation/](v2/evaluation/) | Frozen checkpoints, source support, solver trials, reviewer policy and authenticated replay. The shared [measurement protocol](v2/protocol.py) defines difficulty bands. |
| [v2/runtime/](v2/runtime/) | Run ownership, resource accounting, metered DuckDB/file access and immutable artifact writes. |

The CLI and serialized configuration/data formats are unchanged by this
layout; the previous flat Python imports are not compatibility entry points.
Prepared graphs, token-counter bindings and grade revisions include
implementation digests. Rebuild or rebind these with the current producers
when their hashes change; do not relabel an old receipt or edit its hashes.
Existing benchmark questions, answer keys and historical grades do not change.

## Verification and compatibility

The [generation smoke tests](tests/test_generate.py) exercise dispatch,
native outputs and failures without a paid gateway. From a SecRL checkout:

```bash
python -m unittest discover -s secgym/qagen/agentic/tests -p 'test_generate.py' -v
```

Both tests invoke the generation entry point, run the map-to-finalize
workflow on synthetic DuckDB data, and check its actual accepted output.
The strict test also verifies its scorable rubric and nine completed trials.
Set `EXCYTIN_CHECKOUT` as above; no model credentials are needed for testing.
The historical alert-pair generator and evaluation scripts are unchanged.
