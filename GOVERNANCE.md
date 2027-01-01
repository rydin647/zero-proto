# Governance

## Current model

zero-proto is maintained by **rydin647** (project founder and
specification editor), with contributions accepted via pull requests.
This is a *benevolent maintainer* model for now. The explicit goal is
bus factor ≥ 2: documented processes below exist so that a second
maintainer can step in without archaeology.

## Specification changes

- The specification (`SPEC.md`) is edited by the editor(s).
- Substantive changes start as a GitHub issue describing the problem.
- Accepted changes land via pull request together with:
  - updated test vectors when formats change,
  - implementation or a tracked implementation issue,
  - a changelog entry.
- Editorial (non-wire) fixes do not require wire version bumps.

## Versioning

- **Wire protocol:** `PROTOCOL_VERSION` major `0x01`; the ALPN is
  `zero/1`. Major changes require a new major wire version and an
  explicit interop note in the spec (support window for the old major).
- **Spec text:** semantic document versions (`v1.0.14` style). Patch
  increments for editorial changes, minor for additive wire changes,
  major for breaking wire changes.
- **Implementation releases:** `0.x.y` while the protocol is pre-1.0.
  Breaking wire or on-disk format changes in `0.x` are allowed but must
  be called out in `CHANGELOG.md` with migration notes.
- Once a release's assets are verified (checksums match), **release
  tags and assets are treated as immutable** — fixes go into the next
  release, not into history rewrites.

## Licenses

- Implementation code: AGPL-3.0-only (`LICENSE`), SPDX headers apply.
- Specification text: CC BY 4.0 with royalty-free patent grant
  (`LICENSE-SPEC.md`).
- Trademark/name rules for `zero://` live in `LICENSE-SPEC.md` §4.

## Decisions and records

- Significant decisions are recorded as GitHub issues/pull requests
  (searchable history beats chat memory).
- The audit backlog lives in `zero-proto-audit.md`; completed items are
  checked off there, not deleted, so the reasoning stays visible.

## Becoming a maintainer

Regular, high-quality contributions (especially reviews and CI/fuzzing
work) lead to commit access by invitation of the current maintainer.
There is no contribution quota — reliability matters more than volume.
