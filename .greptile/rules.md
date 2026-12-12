# Review rules for solana-foundation/solana-keychain, from its own Greptile reviews

## Cross-language parity and integration testing

- Unconfigured GCP tests stop recipe (P2, 1×): Adding `test_gcp_kms_integration` makes `just rust-test-integration` fail for developers without `GCP_KMS_KEY_NAME` or `GCP_KMS_SIGNER_PUBKEY`, even when their other providers are configured. That suite calls `expect` on both settings instead of skipping.

## Other findings

- Integration feature stops building (P1, 1×): Enabling `integration-tests` with the default `memory` backend now fails to compile. `lib.rs` exposes `tests` whenever this feature is enabled, even outside test builds. Its `rpc_util` module still uses `reqwest` and `tokio`, but `memory` enables neither dependency.
- Unconfigured integration tests fail (P2, 1×): Both new suites panic when `AWS_KMS_PQC_KEY_ID` or `GCP_KMS_PQC_KEY_NAME` is missing. `CLAUDE.md` requires integration suites to skip themselves when unconfigured, so developers should not need both cloud keys to run the integration recipes.
- Published tests lack fixtures (P2, 1×): These `include_str!` paths point outside the Rust crate. Cargo does not ship the sibling `test-vectors/` directory, so testing the published crate with `memory_pqc` enabled fails to compile because both JSON files are missing. Keep packaged copies inside the crate, or generate an in-crate fixture file before packaging while preserving the shared originals.
- Signing randomness can fail CI (P2, 1×): This assertion requires at least one failure from 24 randomized signatures. If all 24 happen to verify, the test fails even though `signPqc` behaves correctly. Make the failure path repeatable by controlling the signing randomness or mocking an invalid backend signature.
- Wrapping restrictions are missing (P2, 1×): `VectorSigner` moves every instruction into a CPI, but the README does not explain which inputs stop working. Signature-check instructions such as the ed25519 precompile cannot run through CPI. Programs that read other instructions by index now see `Advance` and `Passthrough` instead of the original list.
- Vector tests no longer compile (P1, 1×): Removing `dep:reqwest` from `vector` breaks the integration tests when no remote backend is enabled. With `vector,memory,memory_pqc,sdk-v4,integration-tests`, `rpc_util` still calls `reqwest::Client`, but nothing enables the optional dependency. Developers must now enable an unrelated backend to compile these tests.
- PQC-only builds fail (P1, 1×): The new signers cannot be built without an unrelated Ed25519 backend. For example, `--no-default-features --features pqc_all,sdk-v3` hits the backend `compile_error!` in `lib.rs`, because that check lists only the existing backends. Allow the PQC features through that check and cover this combination in CI. This does not require adding PQC variants to `Signer`.
- Security guide omits PQC signing (P2, 1×): `PqcSigner` adds a separate message-signing contract, but `docs/SECURITY_MODEL.md` still describes only the existing signing shapes. `CLAUDE.md` requires that guide to stay in sync when signing shapes change, so this must be addressed before merging.
- AWS request IDs disappear (P2, 1×): `KmsHttpClient` returns an SDK response with no headers. This drops AWS's `x-amzn-RequestId`, so callers lose the request ID from response metadata and exceptions when investigating KMS failures. Preserve response headers through `RemoteResponse` and copy them into `SdkHttpResponse`.
- Service-account signing fails (P1, 1×): `defaultClient` passes ADC straight into `FixedCredentialsProvider` without adding KMS scopes. If ADC comes from a service-account JSON file, those credentials need scopes before they can fetch an access token. `FixedCredentialsProvider` does not add them, so signing fails before reaching KMS. Call `createScoped` with the KMS scopes when `createScopedRequired()` is true.
- Attached credentials cannot load (P1, 1×): `defaultClient` gives `KmsHttpTransport` to ADC. If the application uses an attached service account on Google Cloud, ADC contacts the metadata server over HTTP. This transport sends that request through `RemoteHttp`, which rejects every HTTP URL. Credential discovery or token refresh therefore fails, even though KMS itself uses HTTPS. Support the metadata credential path without weakening HTTPS checks for signing requests.
- Security audit still fails (P1, 1×): The new overrides leave the audit fix incomplete. `pnpm-lock.yaml` still resolves Jest's `glob` to `14.0.3` and ESLint's `minimatch` to `11.0.3`, below the fixes requested here. The `Security` workflow runs `pnpm audit` without ignoring these advisories, so the check stays red.
- `glob` stays on older version (P2, 1×): The new override requests `14.0.6` or later, but `pnpm-lock.yaml` still resolves all three Jest callers to `glob@14.0.3`. The publish workflow uses `--frozen-lockfile`, so it keeps that older version. This leaves the intended dependency update incomplete. Adjust the overlapping overrides and regenerate the lockfile so the installed dependencies receive the fix.
- Partial fixes claim clean audits (P2, 1×): With `continue-on-error: true`, the bot can now open a PR after an audit fails, but the PR body still says “the audits re-run clean.” When updates fix some advisories but leave others, reviewers receive a false clean-audit claim. Change the body to say audits may still fail, or report their actual results.
- Development tags still rank higher (P2, 1×): The workflow supports Python `.devN` releases, but the new suffix list omits `.dev`. If `python-v2.1.0.dev1` and `python-v2.1.0` exist when publishing `2.2.0`, this command picks the development tag instead of the stable tag. The notes then repeat already-released changes. Add `.dev` before `a` in the suffix order.
- Binding release is not checked (P2, 1×): The new test checks that the claim is free, but never checks that the worker has dropped its `Arc<Binding>`. Moving `drop(binding)` after the reply would still pass, leaving half of this ordering fix unprotected. After each reply, also assert that only the signer's binding reference remains.
- Contributor example no longer compiles (P2, 1×): Removing `simulateTransaction` leaves the integration-test template in `docs/ADDING_SIGNERS.md:766–768` calling a scenario that `TestScenario` no longer accepts. Contributors copying that template now get a TypeScript error. Remove the obsolete test from the guide alongside this change.
- Unused device handles accumulate (P2, 1×): The map keeps every named device's session until that same path fails or a caller uses `None`. Dropping a signer does not release its cached handle. A long-running app that connects to different paths therefore retains unused handles for its entire lifetime, rather than keeping at most one as before. Consider a bounded cache or idle-session cleanup that runs on the device thread.
- Confirmation skips device-count check (P1, 1×): With Ledger A already cached through an unnamed signer, attach Ledger B and call `connect(None, true, None)`. `Sessions::key` returns A's cached path before `connect` closes its session for address confirmation. The call therefore confirms and registers A instead of returning the documented multiple-device error.
- Older signers switch Ledgers (P1, 1×): Connect to Ledger A with `None`, unplug A, then connect to Ledger B with `None`. The second connection overwrites `sole`. After A is plugged back in, A's signer still uses B's open session because the unnamed branch of `targets` ignores `last_run_on(binding)`. Transaction signing prompts on B and rejects its signature, even though A is available.
- Older Node releases still qualify (P2, 1×): `node-version: '24'` accepts any Node 24 release, not just 24.22.1 or later. If the runner has an older cached 24.x release, that version still satisfies this selector, so the intended security update is not guaranteed. Use a range such as `^24.22.1` in all six changed steps to require the stated patched minimum.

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
