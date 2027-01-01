# Contributing to zero-proto

Thanks for your interest. This is a small, fast-moving project (one
maintainer today, growing), so a few simple rules keep everything sane.

## Getting started

Requires Rust **1.89 or newer** (the CI toolchain).

```bash
cargo build --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All of the above must pass. CI runs the same checks on every pull
request, plus cross-checks for Windows and Android targets.

## How changes land

- `main` is protected: **direct pushes are rejected by design**.
  Work on a topic branch and open a pull request.
- The required status check (`check`) must be green before merge.
- Small, focused PRs merge fastest. One concern per PR, please.
- Mention how you tested the change (commands, two-node scenario,
  screenshots for UI/CLI output changes).

## Specification changes

`SPEC.md` is the standard — changes to it are the slowest and most
careful kind. Before editing the spec:

1. Open an issue describing the problem and the proposed change.
2. Discuss wire compatibility: what breaks, how old nodes behave.
3. Update the test vectors in the spec and the unit tests together.
4. Keep versioning rules in `GOVERNANCE.md` in mind.

Library-code changes that don't touch the wire format still need tests
for the new behavior. Bug fixes of the form "found by fuzzing/adversarial
testing" are especially welcome — see `GOOD_FIRST_ISSUES.md`.

## Honest limitations

Please don't add claims the code doesn't support yet:

- no anonymity/onion routing features,
- no entire-network search until it exists,
- v2.0 layers (ZeroUI GPU, streams, AI) are prototypes — label them
  as such in docs and PR descriptions.

A README example that says what the tool **does not** do yet is a
contribution, not a nitpick.

## Security issues

Do **not** open public issues for vulnerabilities. Follow `SECURITY.md`
(private reporting) instead.

## Good first issues

See `GOOD_FIRST_ISSUES.md` — scoped tasks with rough effort estimates,
from a `--version` flag to adversarial-peer tests. Grab one, comment on
the issue, and open a PR.
