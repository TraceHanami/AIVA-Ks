# Detection evaluation

## Method

`python scripts/evaluate_replay.py` reads the JSONL manifest under `datasets/`,
validates every event against the event schema, and replays prefixes through the
same YAML rule mapper used by the API. Coverage is the fraction of labeled attack
scenarios that produce a match at or above the configured minimum confidence.
False-positive rate is the fraction of benign scenarios producing a match for
the technique. Detection latency is event-time distance from the first event in
the scenario to the first qualifying match. It is not wall-clock pipeline delay.

CI enforces minimum 0.80 coverage and maximum 0.05 false-positive rate using
`evaluation/thresholds.json`. Those gates currently check deterministic fixtures
and should not be read as production quality guarantees.

## Data and measured results

All checked-in event sets are synthetic and are described in
[`datasets/README.md`](../datasets/README.md). They cover package updates,
builds, backups, normal SSH administration, ptrace, credential-file access,
outbound curl, an autostart write, a Python connection on a blended port, tool
transfer, and interpreter execution. They are not Atomic Red Team captures or
real host observations. Current results are checked in as
[`evaluation/results.md`](../evaluation/results.md) and
[`evaluation/results.json`](../evaluation/results.json).

Intent-model accuracy is not reported. The repository has no non-synthetic,
labeled intent dataset suitable for that measurement. The existing model's
synthetic training provenance remains a limitation.

## Rules and confidence

MITRE selectors are stored in `chronos/research/rules/mitre_rules.yaml` and
validated by `rule.schema.json`. Port-only network matches were removed; the
network heuristic also requires a recognized network-capable process. Scores
and minimum thresholds are heuristic release gates (roughly 0.6–0.8 based on
signal specificity), not probability calibration. The included synthetic sets
are too small and too constructed to fit a statistically meaningful calibration
curve. Thresholds should be reconsidered after collecting labeled benign and
attack traces across representative hosts.

## Coverage limits

The collector records process events, `openat`, `unlinkat`, write byte counts,
and IPv4 connect attempts. It does not capture file contents, resolve a write
file descriptor to a path, prove that open/connect operations succeeded, capture
IPv6, or observe packet payloads. Rules are heuristics and need analyst review.
No two-kernel runtime matrix, Atomic Red Team run, production replay, false
positive study, or non-synthetic intent evaluation has been completed here.
