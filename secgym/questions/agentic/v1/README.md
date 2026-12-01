# SecRL v2 benchmark

SecRL v2 contains **745 security investigation questions**. Each record gives
an investigator a briefing, a question, and the scope to investigate.
**678 questions** focus on a particular security incident; **67** ask about
activity across the tenant. See the [scope and difficulty report](SCOPE_AND_DIFFICULTY.md)
for the breakdown by incident and the available difficulty labels.

## Using the benchmark

1. Read [questions.jsonl](questions.jsonl), one JSON object per line. Give the
   investigator the `scope`, `context`, `question`, and `answer_format` when
   present. Keep the `id` to match their response to the answer key.
2. Use [answer-key.jsonl](answer-key.jsonl) **only for evaluation**. Match
   records by `id` and also verify `revision_id` when present. The `answer`
   object contains the expected `value`. Its matching rules are either in
   `format` or alongside the value in fields such as `type`, `kind`, and
   `tolerance`. Respect any specified units, normalization, ordering, or
   accepted alternatives rather than comparing all answers as strings.
3. Use [manifest.json](manifest.json) to verify the file counts and SHA-256
   checksums. It also lists the three calibration-only question IDs; leave
   those out when reporting challenge scores.

The question and answer files are paired in the same order. They do not
include a telemetry database.
