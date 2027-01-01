# Good first issues

Scoped tasks from `zero-proto-audit.md` that are suitable for a first
contribution. Effort is a rough estimate for one contributor.
Grab an issue by commenting; one PR per issue keeps reviews fast.

| # | Task | Why | Effort | Labels |
|---|---|---|---|---|
| 1 | Add `--version` flag to `zero-node` (prints crate version + protocol version) | Basics; always the first thing users try | XS | good first issue |
| 2 | Add `zero-node status` command: own address, published pages count, listening sockets | Operability; teaches the CLI + storage layout | S | good first issue |
| 3 | Add `cargo-deny` + `cargo-audit` jobs to CI | Supply-chain hygiene, mostly config | S | ci, good first issue |
| 4 | Benchmarks skeleton with `criterion`: publish 100 MiB, `get` over loopback, session handshake | No perf baseline exists yet | M | testing |
| 5 | Adversarial test: peer sends a chunk with wrong bytes → downloader must reject and not store | Security-critical behavior, currently implicit | M | testing, security |
| 6 | Adversarial test: peer aborts mid-chunk / never responds → download times out cleanly, partial file handling | Robustness of the fetch path | M | testing |
| 7 | Docs: "zero-proto in 5 minutes" quickstart (EN), mirroring the tested README flow on a clean machine | Onboarding is the product's weak point | S | docs |
| 8 | Design note (issue, not code): petname/alias file for human-readable node names | Addresses are 44-char base58 — a real UX barrier; design first, code second | S | design, docs |
| 9 | Per-peer rate-limit prototype behind a flag (token bucket on accept loop) | Removes the "one script kills the node" class; needs review of session flow | M | security, help wanted |
| 10 | On-disk format version header for `storage/` + migration test | Prevents 0.2 from silently breaking 0.1 data | M | storage, help wanted |
| 11 | Fuzz target skeleton (`cargo-fuzz`) for `Frame::parse` with a seed corpus from spec §9 vectors | Defensive parsers still need fuzzing; small entry point | M | security, testing |
| 12 | Second-client spike (Python, `get` only): handshake + manifest + chunks + Merkle check | The interop test that turns a format into a standard | L | help wanted, interop |

Notes for maintainers creating these issues on GitHub: label them
`good first issue` where marked, link back here, and pin the audit item
IDs (`A4`, `B1`, `B2`, `F2`…) in the issue bodies.
