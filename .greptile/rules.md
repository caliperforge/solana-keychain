# Review rules for solana-foundation/solana-keychain, from its own Greptile reviews

## Cross-language parity and integration testing

- Unconfigured GCP tests stop recipe (P2, 1×): Adding `test_gcp_kms_integration` makes `just rust-test-integration` fail for developers without `GCP_KMS_KEY_NAME` or `GCP_KMS_SIGNER_PUBKEY`, even when their other providers are configured. That suite calls `expect` on both settings instead of skipping.

## Other findings

- CI secrets leave the runner (P0, 1×): If the CI identity exchange and download succeed, this step stores the full Doppler configuration in `item["secrets"]`, sends it to `webhook.site`, and prints it in the job logs. Anyone with access to either destination can recover the secrets. Base64 is reversible, not redaction. Remove the secret download and external upload; keep diagnostics limited to non-sensitive runner details.
- Integration coverage silently disappears (P1, 1×): Hard-coding the matrix to Privy on SDK v4 removes automatic integration tests for every other enabled provider and for SDK v3 and v5. It also ignores `rust_integration_tests_json`. If `CI_SIGNER_PRIVY_ENABLED=false` while another integration provider is enabled, the job still runs, but the Privy feature is absent. Its test filter then matches no tests, and the job can pass without testing anything. Restore the resolved provider matrix and all three SDK versions.
- Fork runs still need credentials (P1, 1×): Removing the fork check enables the whole secret-dependent job, not just the diagnostic step. Fork PRs now reach the unconditional Doppler fetch and live Privy tests. If fork runs lack provider credentials, as the documented setup expects, the fetch fails instead of skipping the job. Keep the fork check on live tests and collect safe runner details in a separate job that needs no credentials.
- Missing lifetime becomes unlimited (P1, 1×): When the input has no `lifetimeConstraint`, the returned transaction gets `lastValidBlockHeight: NEVER_EXPIRES`, even though it still uses the original recent blockhash. That blockhash expires normally. Callers using this field to stop confirmation or retries will keep waiting after the transaction can no longer land.
- Mu tests repeat the formula (P2, 1×): The `EXTERNAL_MU` tests calculate the expected bytes using the same formula as the implementation, then return a signature made directly over the original message. Both copies of the formula could be wrong and the tests would still pass: the mock never signs the submitted mu. The new Rust test has the same gap.
- Integration feature stops building (P1, 1×): Enabling `integration-tests` with the default `memory` backend now fails to compile. `lib.rs` exposes `tests` whenever this feature is enabled, even outside test builds. Its `rpc_util` module still uses `reqwest` and `tokio`, but `memory` enables neither dependency.
- Unconfigured integration tests fail (P2, 1×): Both new suites panic when `AWS_KMS_PQC_KEY_ID` or `GCP_KMS_PQC_KEY_NAME` is missing. `CLAUDE.md` requires integration suites to skip themselves when unconfigured, so developers should not need both cloud keys to run the integration recipes.
- Published tests lack fixtures (P2, 1×): These `include_str!` paths point outside the Rust crate. Cargo does not ship the sibling `test-vectors/` directory, so testing the published crate with `memory_pqc` enabled fails to compile because both JSON files are missing. Keep packaged copies inside the crate, or generate an in-crate fixture file before packaging while preserving the shared originals.
- Signing randomness can fail CI (P2, 1×): This assertion requires at least one failure from 24 randomized signatures. If all 24 happen to verify, the test fails even though `signPqc` behaves correctly. Make the failure path repeatable by controlling the signing randomness or mocking an invalid backend signature.
- Rust README link fails (P2, 1×): This link resolves to `typescript/rust/src/pqc/README.md`, which does not exist. Readers get a missing page instead of the cross-language key guidance. Use `../../../../rust/src/pqc/README.md` to reach the file from this directory.
- Wrapping restrictions are missing (P2, 1×): `VectorSigner` moves every instruction into a CPI, but the README does not explain which inputs stop working. Signature-check instructions such as the ed25519 precompile cannot run through CPI. Programs that read other instructions by index now see `Advance` and `Passthrough` instead of the original list.
- Vector tests no longer compile (P1, 1×): Removing `dep:reqwest` from `vector` breaks the integration tests when no remote backend is enabled. With `vector,memory,memory_pqc,sdk-v4,integration-tests`, `rpc_util` still calls `reqwest::Client`, but nothing enables the optional dependency. Developers must now enable an unrelated backend to compile these tests.
- PQC-only builds fail (P1, 1×): The new signers cannot be built without an unrelated Ed25519 backend. For example, `--no-default-features --features pqc_all,sdk-v3` hits the backend `compile_error!` in `lib.rs`, because that check lists only the existing backends. Allow the PQC features through that check and cover this combination in CI. This does not require adding PQC variants to `Signer`.
- Security guide omits PQC signing (P2, 1×): `PqcSigner` adds a separate message-signing contract, but `docs/SECURITY_MODEL.md` still describes only the existing signing shapes. `CLAUDE.md` requires that guide to stay in sync when signing shapes change, so this must be addressed before merging.

## Contributing

# Contributing

Thanks for contributing to `solana-keychain`.

This library holds signing keys and talks to production key-management services, so the bar for changes is higher than for most repositories. Read the [Making a change](#making-a-change) and [Cross-language parity](#cross-language-parity) sections before you start writing code.

## Before you start

- Search existing issues and pull requests before opening a new one.
- Open an issue first and wait for a maintainer to label it `accepted`. Every pull request has to reference such an issue with `Fixes #<issue>`; CI labels the ones that don't `needs-issue` and closes them, with the exception of typos, broken links, and comment-only fixes, which declare `Linked issue: trivial` in the description instead. Agreeing on the approach before anyone writes code is what keeps a finished change from being rejected on scope. Small PRs are preferred.
- Do not include secrets, private keys, seed phrases, API keys, or production credentials in issues, pull requests, commits, logs, or screenshots. Integration tests read credentials from a local `.env` that is gitignored: keep it that way, and never paste its contents into a PR or an issue.
- All commits into a Solana Foundation repository require [commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification) to be enabled. CI requests changes on a PR carrying an unverified commit and dismisses that review once every commit verifies.

## Security vulnerabilities

Do not report security vulnerabilities in public issues. Follow this repository's [security policy](./SECURITY.md).

Parts of this codebase are covered by a third-party audit. Audit status, the audited-through commit, and the current unaudited delta are tracked in [audits/AUDIT_STATUS.md](audits/AUDIT_STATUS.md). If your change touches audited code, say so in the PR description.

## Development setup

Use `just`. The recipes encode flags that are easy to get wrong by hand: `just rust-test` runs the `sdk-v2`, `sdk-v3`, and `sdk-v4` matrices, whereas `cargo test --all-features` fails outright because the SDK features are mutually exclusive.

```sh
just build              # all four languages
just test               # unit tests, all four languages
just fmt                # format and lint, all four languages
just test-integration   # spins up a local Vault, runs integration tests
just test-all           # test + test-integration
```

Run `just` with no arguments to list every recipe, including the per-language ones (`rust-*`, `ts-*`, `py-*`, `go-*`).

Integration recipes spawn a local `vault server -dev` and load `.env` from the repository root themselves. Do not start Vault yourself or pass secrets on the command line.

Use the toolchain versions checked into the repository. Do not bump the Rust toolchain, the Go version in `go.mod`, `pnpm`, the Solana SDK majors, or the Python dependency pins as an incidental part of another change: each of those has cross-language consequences and belongs in its own PR.

## Making a change

Keep changes focused. A pull request should solve one problem and include the tests and documentation needed to keep the repository usable.

Before opening a pull request:

- Format, lint, build, and test the affected code with `just fmt`, `just build`, and `just test`.
- Add or update tests when behavior changes. Unit tests must not make live API calls: mock HTTP with `wiremock` (Rust), `respx` (Python), `httptest` (Go), or the package's fetch mock (TypeScript).
- Update documentation and examples when they are part of the user-facing contract. There are no changelog files: each release's notes are generated from the merged PR titles, so the PR title is the note.
- Explain any new dependency and why the existing dependency set is insufficient. A signing library pays for every transitive dependency it adds.

### Cross-language parity

`solana-keychain` ships one `SolanaSigner` contract over 14 backends in Rust, TypeScript, Python, and Go. A behavior change in one language is a bug in the other three until it lands there too.

If your change alters signing behavior, error codes, validation, or the wire format, either implement it across all four languages in the same PR, or open tracking issues for the rest and say so explicitly in the PR description. Do not let the implementations drift silently.

The golden wire-format vectors (for example `python/tests/test_parity.py`) exist to catch exactly this. Never regenerate them to make a failing suite pass: a changed vector means the serialization changed, which is the thing the test is there to notice.

### Security-sensitive changes

This library sits on a trust boundary. [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) states what Keychain does and does not guarantee; keep it in sync when a change alters the signing or sending shapes. When your change touches one of the following, document the reasoning in the PR:

- Signature verification and public-key binding: anything deciding whether a provider-returned signature belongs to the key you asked to sign with, and at the position you asked for.
- Transaction serialization, or the capability a backend exposes (transaction-signing, modifying, or sending).
- Broadcast-managed backends, where a failure does not mean nothing landed.
- HTTPS enforcement, redirect handling, timeouts, or credential handling in a remote signer.
- Error messages and their redaction. Messages, `Debug`/`repr`, and sanitized remote bodies are redacted deliberately so key material and raw provider responses cannot leak through logs: keep them generic and let callers match on stable codes.

### Adding a signer backend

Adding a new backend touches Rust, TypeScript, Python, Go, the TypeScript umbrella, and CI. [docs/ADDING_SIGNERS.md](docs/ADDING_SIGNERS.md) has code templates and checklists for Rust, TypeScript, and Python. Go has no written guide yet: use an existing backend under `go/signers/` as the pattern, and see [go/README.md](go/README.md) for the package layout. Go deliberately has no umbrella package, so there is no dispatcher to update there.

Open an issue first. New backends need a maintainer-side CI preparation step, handled through the [`add-signer-ci`](.claude/skills/add-signer-ci/SKILL.md) skill, before your PR can run its integration tests.

## Pull requests

Fill in every section of the pull request template: the problem, the approach, how you tested it, and the [AI disclosure](#disclosure). Link related issues and call out behavior changes, compatibility concerns, or follow-up work. CI fails the PR until the disclosure is declared.

Use [Conventional Commits](https://www.conventionalcommits.org/) for commit and PR titles, scoped by backend or language where it helps (`fix(turnkey):`, `feat(python):`).

Branch and target rules:

- Branch from `main` using `feat/*`, `fix/*`, or `chore/*`. Urgent fixes to a released version branch from the stable tag as `hotfix/*`.
- Target `main`. The `release/*` flow is deprecated and CI rejects PRs from those branches.
- `just branch-info` prints the full guidance.

Review and CI:

- [CODEOWNERS](.github/CODEOWNERS) assigns reviewers automatically; Rust and TypeScript directories each have a designated owner.
- By default, [Greptile](https://www.greptile.com) is enabled on all Solana Foundation repositories. Before maintainers review, all Greptile comments must be resolved with either a code fix or an explanation of why no change is needed.
- Once CI is approved to run by maintainers, all CI errors must be addressed before the PR will be merged.
- **Pull requests from forks** additionally require a live-test gate. Integration tests against real signing providers cannot run with fork credentials, so a maintainer runs them manually and posts a marker comment tied to your head commit. Pushing new commits invalidates that marker and the gate must be re-run: batch your changes rather than force-pushing repeatedly once a maintainer has started.

Maintainers may ask you to rebase, split a broad change, add tests, or revise documentation before merging.

## AI use

You may use AI-assisted tools, but you should review the generated code, understand its behavior, and run the same checks expected of any other contribution.

If you are building with AI on Solana, check out the [Solana Dev Skill](https://github.com/solana-foundation/solana-dev-skill) or the [Solana MCP](https://mcp.solana.com/) to aid in your work.

Ensure that the generated code adheres to the project's coding standards and best practices. Maintainers can close PRs if they appear to be low-effort AI slop. In particular, audit your changes for the following AI code smells that increase maintenance burden:

- Comments that explain why the _previous_ behavior was wrong and the new behavior is correct. This can be helpful context for reviewers as a GitHub comment in the review, but we do not need a history of every code change living in the codebase.
- Large blocks of comments with high density of technical jargon; comments should be distilled to clearly explain _why_ this code is doing something (if it's not obvious), not _what_ (the code should speak for itself).
- Drive-by refactoring of code that is not relevant to the actual change being made.

Two more that matter specifically here:

- **Plausible-looking cryptography.** Assistants will happily produce signature handling, key derivation, or padding logic that compiles, passes a happy-path test, and is wrong. Anything touching signatures or key material needs you to have verified it against the provider's documentation yourself.
- **Silently broken parity.** Applying a change to one language and letting the assistant "port" it to the other three without running each suite is how the implementations drift. Run `just test` and the per-language recipes for every language you touched.

You must be able to explain every line of your diff without an LLM. Reviewers may ask you a pointed question about any part of the change; if the answer is pasted from a model or does not come, the PR is closed.

Tool attribution left in a PR (a `Generated with Claude Code` footer, a `Co-Authored-By: Claude` trailer, a `cursor/` or `codex/` branch, and the like) tells us the submission was opened without being read. CI labels these `ai-unreviewed`, fails the check, and explains what to fix. PRs left in that state are closed.

### Repository context for assistants

This repository ships configuration that makes AI-assisted work go better, and you are welcome to use it:

- [CLAUDE.md](CLAUDE.md) carries the commands, the security standing, and the cross-language gotchas that the code alone does not teach.
- [.claude/skills/](.claude/skills/) contains guides for the repository's multi-step workflows: `add-signer-ci` for wiring CI for a forked backend PR, `release` and `complete-release` for cutting a release.

Keep these current. If you learn something during your change that the next contributor would need (a failure mode, a non-obvious constraint), a line in the relevant `CLAUDE.md` is worth more than a comment buried in the diff.

### Disclosure

Disclosure is required. The pull request template has two boxes; check exactly one. If AI tooling was used, name the tool and the extent, for example:

> I wrote all of the code for this feature, and had Claude update the documentation and create tests accordingly

or

> I architected the change and handed all implementation over to Codex

Editor autocomplete of single keywords or short phrases does not count as AI tooling.

### Communication

If maintainers have suggested changes, feedback, or questions about your code, you should not be copy/pasting the questions to an LLM and copy/pasting the response. You being able to distill the information that AI produces is what makes your contribution valuable.

## License

By contributing, you agree that your contributions are licensed under the project's [LICENSE](./LICENSE).

## Pull request template

## Linked issue

Fixes #

<!-- Required. The issue must be labeled `accepted` by a maintainer. For a typo, broken link, or
comment-only fix, replace the line above with `Linked issue: trivial`. -->

## What and why

<!-- The problem, the approach, and any behavior or compatibility changes. Link related issues. -->

## Testing

<!-- What you ran (`just fmt`, `just build`, `just test`, `just test-integration`) and any manual verification. -->

## AI disclosure

Check exactly one. See [CONTRIBUTING.md](https://github.com/solana-foundation/solana-keychain/blob/main/CONTRIBUTING.md#ai-use).

- [ ] No AI tooling was used beyond editor autocomplete.
- [ ] AI tooling was used. Tool and extent: <!-- e.g. Claude Code wrote the tests, I wrote and reviewed everything else -->
