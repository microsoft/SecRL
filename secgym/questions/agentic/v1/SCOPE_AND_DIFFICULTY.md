# SecRL v2 benchmark: scope and difficulty

The [v1 dataset](README.md) contains **745 questions**. Of these, **678
(91.0%)** concern one of ten incidents and **67 (9.0%)** cover the tenant.
The benchmark has **641 legacy references** and **104 questions with a
difficulty tier** from one of two different panels.

## Release composition

| Population | Incident | Tenant | Total | Very Easy | Easy | Medium | Hard |
|---|---:|---:|---:|---:|---:|---:|---:|
| Legacy references (no tier assigned in this release) | 620 | 21 | 641 | — | — | — | — |
| SecRL-generated (native nine-trial panel) | 40 | 14 | 54 | 3 | 33 | 17 | 1 |
| Unchanged Dataset-888 originals (external four-model panel) | 18 | 32 | 50 | 0 | 41 | 1 | 8 |
| **All records** | **678** | **67** | **745** | — | — | — | — |

A dash means *not assigned* or *not pooled*, not zero. Difficulty labels
describe performance under the named panel, not intrinsic difficulty.

## Difficulty within each scope

Each cell is a count of **included questions**, not solver trials. “Native”
refers to the 54 generated questions; “888” refers to the 50 external
originals. **VE** = Very Easy, **E** = Easy, **M** = Medium, **H** = Hard.

| Scope | Legacy, no tier | Native VE | Native E | Native M | Native H | 888 E | 888 M | 888 H | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Incident 5 | 97 | 0 | 3 | 2 | 0 | 2 | 0 | 0 | 104 |
| Incident 34 | 59 | 1 | 3 | 0 | 0 | 1 | 0 | 0 | 64 |
| Incident 36 | 0 | 1 | 3 | 0 | 0 | 3 | 0 | 0 | 7 |
| Incident 38 | 32 | 0 | 4 | 0 | 0 | 1 | 0 | 1 | 38 |
| Incident 39 | 83 | 0 | 3 | 3 | 0 | 0 | 0 | 0 | 89 |
| Incident 55 | 123 | 0 | 2 | 1 | 0 | 4 | 0 | 1 | 131 |
| Incident 133 | 64 | 0 | 0 | 3 | 0 | 1 | 0 | 0 | 68 |
| Incident 134 | 47 | 0 | 4 | 1 | 0 | 0 | 0 | 0 | 52 |
| Incident 166 | 53 | 1 | 2 | 0 | 0 | 2 | 0 | 0 | 58 |
| Incident 322 | 62 | 0 | 0 | 3 | 0 | 2 | 0 | 0 | 67 |
| Tenant | 21 | 0 | 9 | 4 | 1 | 25 | 1 | 6 | 67 |
| **Total** | **641** | **3** | **33** | **17** | **1** | **41** | **1** | **8** | **745** |

## Interpreting the tiers

- **Generated:** The [native protocol](../../../qagen/agentic/v2/protocol.py)
  measures three trials each for Luna, Astra, and Sol. The three Very Easy
  records (one each in incidents 34, 36, and 166) are **calibration only**;
  the other 51 generated records are challenge questions. The
  [manifest](manifest.json) identifies the calibration records by ID.
- **External:** The Dataset-888 panel used Astra and Opus as the strong pair
  and Codex and Luna as the additional pair. Only its Easy, Medium, and Hard
  originals were selected. Of those 50 tiers, 46 follow directly from the
  recorded verdicts. Four Easy tiers (one each in incidents 5, 36, 55, and
  166) were uniquely determined from the published totals: each could only
  be Easy or Very Easy, and fully observed questions filled all 814 Very Easy
  places. Missing model verdicts were not counted as incorrect.
- **Legacy and excluded records:** No tier was transferred to any of the 641
  legacy references. The 111 additional originals in `999 minus 888` are
  outside the benchmark and all counts above; their exclusion was a release
  decision, not 111 individual validation failures.
