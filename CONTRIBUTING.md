# Contributing

MNCS Fabric is experimental and changes to execution, identity, evidence, or status semantics require careful review.

## Development

Use the registered `fabric-tests` command from the [project entry](README.md#project-entry).
It runs nine fixed native suites, including the worker bytecode and controller
integration checks. Replace the final `all` with `list` to inspect the inventory
without launching a child. The launcher rejects file paths and unknown selectors.
Add new suites to `programs/verify.mncs` with their tests. CI compares the
native inventory against tracked sources and rejects empty test results.

Use sibling checkouts of mncs-environment, mncs-platform, mncs-forge, mncs-vm,
mncs-stdlib and mncs-test. The managed route needs Git, mncs-gen10, a supported
process provider and a PATH that fits the application context (1024 bytes).
Environment selects the registered clean Platform main. Fabric checks its path
and Git branch observation again after the suite. A failure leaves the source
name on stderr. To inspect a single failed test, run its source with the
fixed libraries and step budget shown in the native CI job.

The Python compatibility jobs use the final pre-conversion harness at
`feecfaa84e1291566ccb6689975fe94933569c0b` with the current policy corpus.
Their scope is legacy consumer compatibility. The registered native checks
exercise current Fabric source. Python discovery at the repository root
no longer enumerates that source.

## Required invariants

Contributions must preserve these rules:

- no shell-based job execution;
- no arbitrary controller command strings;
- no silent fallback when a required capability is absent;
- no rewriting `UNKNOWN` as `PASS`;
- `FAIL` dominates `UNKNOWN`, which dominates `PASS`;
- raw observations remain distinguishable from evaluator verdicts;
- operator-controlled machines never become independent merely by increasing their count;
- mutation and unfavorable results remain retained; and
- identity-affecting changes require fixtures and tests.

## Pull requests

Explain the authority boundary, threat-model effect, compatibility effect, and tests. Protocol or schema changes must be versioned; do not silently change the interpretation of an existing schema version.
