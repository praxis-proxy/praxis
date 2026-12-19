# Agent Guidance

Read the [architecture overview], [contributing guide] and [development
conventions] before making changes. Follow the [shared conventions] too.
Where Praxis sets its own limits or build targets, use the ones in this
repository. For example, Praxis caps PRs at 500 added lines of production
code and requires 97% line coverage.

[architecture overview]: docs/architecture/overview.md
[contributing guide]: CONTRIBUTING.md
[development conventions]: docs/developing/conventions.md
[shared conventions]:
https://github.com/praxis-proxy/conventions/blob/main/docs/conventions.md

## Build and test

See [Getting Started](docs/developing/getting-started.md) for prerequisites
and `make help` for targets. Use the stable toolchain in `rust-toolchain.toml`
and `make fmt` for the project's pinned nightly rustfmt.

Run focused tests while editing. These commands check reserved headers in
the core crate and through the proxy.

```console
cargo test -p praxis-proxy-core --lib reserved_headers
cargo test -p praxis-tests-integration --test suite -- security::reserved_ security::filter_
```

Enable the feature under test and check that the intended tests ran.
For documentation-only changes, skip Rust tests and check the affected
links and commands. `cargo xtask lint-doc-links` scans `docs/` and `examples/`.

Before submitting, run the relevant checks locally. `make all` only builds
the workspace. Use the Makefile's feature sets. Workspace `--all-features`
fails because Pingora and Hyper are mutually exclusive, as are the Policy
crypto backends.

- `make lint` checks Clippy, formatting, dependencies, generated docs,
  examples and container versions. `make lint-extra` checks spelling, TOML,
  shell scripts and workflows. `make doc` checks rustdoc, including private
  items.
- `make test` runs unit tests on Pingora and repeats the filter and core
  suites without default features.
- `make test-integration` includes schema, security and resilience tests.
  Run those suites individually with `make test-schema`, `make test-security`
  or `make test-resilience`. Run `make test-conformance` for RFC behavior.
- For shared backend changes, check experimental Hyper too. Use
  `make lint-hyper`, `make test-hyper`, `make test-integration-hyper` and
  `make test-conformance-hyper` as applicable.
- Benchmark significant changes. Compare the same workload before and after
  a hot-path change. See [Benchmarks](docs/benchmarks.md).

## Rust and tests

Follow `[workspace.lints]` in `Cargo.toml` and the thresholds in `clippy.toml`.
Use the [coding conventions] for file layout, separator comments and ordering
of fields, methods, derives and serde attributes.

- Keep functions small (30-line Clippy threshold). Use descriptive names,
  exhaustive enum matches and `foo.rs` for new modules. Prefer combinators
  for linear `Option` and `Result` transformations.
- Use `get` for fallible indexing and `From` or `TryFrom` for conversions.
  Choose checked, saturating or wrapping arithmetic explicitly. Drop lock
  guards before `.await`. Don't use `as` casts, unchecked indexing or `panic!`.
- Fix warnings. If a lint genuinely doesn't apply, use a narrow
  `#[expect(lint, reason = "...")]`. Don't add `#[allow]`.
- Document public and private items. Use reference-style rustdoc links and
  doctests. Explain non-obvious constraints in comments. Use `tracing` for
  runtime events and `thiserror` for errors.
- Name tests for the behavior they prove, without a `test_` prefix. Put
  explanations in assertion messages. Omit comments on and inside tests.
  For RFC behavior, add conformance tests with a doc comment and separator
  citing the RFC number and section.
- Return `Result` and propagate errors with `?` in fallible tests. Match
  expected error variants. Don't use `unwrap` or `expect`, even in tests.
  Use `proptest` for invariants and commit regression cases.

[coding conventions]:
docs/developing/conventions.md#additional-coding-conventions

## New capabilities

1. Gate new capabilities behind an off-by-default Cargo feature. Experimental
   features in `crates/server/Cargo.toml` also enable `experimental` so the
   startup warning fires. Add an isolation check under `make check-features`
   and update [Build Features](docs/operating/build-features.md).
2. Add unit and integration tests. Add a YAML example in `examples/configs/`.
   Follow the category README and the title, description and usage header of
   a nearby example.
3. Load the real example using `tests/utils/` and exercise every configured
   variant end to end in `tests/integration/tests/suite/examples/`. A parse
   check alone is insufficient. Run `cargo xtask sync-example-readme --fix`.

For a [built-in filter](docs/developing/adding-filters.md), implement
`HttpFilter`, `TcpFilter` or the experimental `UdpFilter`. Register its
factory and security class in `crates/filter/src/registry.rs`. Add doctests.
Edit filter docs in the Rust sources and run
`cargo xtask generate-filter-docs` to update the pages and reference table.

For a new crate, add it to the workspace, inherit package fields and lints,
and put `#![forbid(unsafe_code)]` at the crate root. Test-only crates use
`publish = false`.

## Configuration and reload

- Follow [Type Design](docs/developing/type-design.md). Use enums for fixed
  choices, `#[serde(deny_unknown_fields)]` for known keys, `#[serde(default)]`
  for defaults and `#[serde(try_from)]` for constrained numbers.
- Put cross-field checks for core configuration in
  `crates/core/src/config/validate/`. Validate relationships among a filter’s
  settings when constructing it. Name the invalid key and explain what would
  be valid. Test core defaults and rejections in `tests/schema/`.
- Document new fields and their [reload behavior]. Check whether a change
  applies live, needs a restart warning or rejects the reload. See
  `crates/server/src/reload_diagnostics.rs`. Preserve live state on failure.
  Pipelines swap per listener. Each request keeps one snapshot throughout.
- Select external storage or a local alternative through explicit runtime
  configuration. Report failures of the configured service. Never fall back
  to local state automatically.

[reload behavior]: docs/operating/configuration.md#dynamic-configuration-reload

## Request handling

- **Pipelining** composes filter chains per listener at config time.
  **Routing** selects an upstream cluster at request time. Reuse router
  matches, filter conditions and [branch chains](docs/filters/branch-chains.md).
  Filters write to `FilterResultSet` and the pipeline evaluates branches.
  Branch filters run `on_request` and `on_response`. Body hooks only run on
  the main path.
- Use `path_rewrite` or `url_rewrite` for translation. Use `json_body_field`
  to promote body fields to reserved headers for routing. For inference,
  `policy` reads the top-level `model` from the body for `cmf.llm_input`.
  Classifier metadata takes precedence when present. Validate only fields
  the proxy needs.
- Check what the pinned backend already handles. Keep shared validation,
  retry decisions and hop-by-hop header handling independent of the backend.
  See [HTTP Correctness](docs/architecture/http-correctness.md) and the
  [Hyper backend](docs/architecture/hyper-backend.md). Separate guides cover
  [protocols](docs/developing/adding-protocols.md) and
  [network backends](docs/developing/adding-backends.md).
- Preserve the [security defaults](docs/operating/security-hardening.md).
  Reject client requests carrying `x-praxis-*`, `x-ext-protocol-*` or
  `x-ext-agent-*` headers with 400. Strip these headers before forwarding to
  backends and from backend responses. Other `x-ext-*` names are unreserved.
  See `RESERVED_HEADER_PREFIXES` in `crates/core/src/reserved_headers.rs`.
  Test both rejection and stripping when changing these rules.
- Compile matchers when building the pipeline. Avoid per-request copies and
  shared locks. Bound queues and enforce body limits as chunks arrive. Use
  `BodyMode::Stream` for streaming responses and SSE. Test split chunks and
  over-limit inputs. See [Review Criteria](docs/developing/review-criteria.md).

## Dependencies and FIPS

Follow the [dependency policy](docs/developing/dependencies.md). Reuse
existing crates where possible. Record new dependencies in that guide and
declare full versions including the patch in `[workspace.dependencies]`.
Check default features and run `make audit` and `make fips-deps`.

Keep FIPS cryptography on system OpenSSL, including the rustls provider.
The default FIPS build excludes Policy. For opt-in Policy builds, select
`FIPS_POLICY_PROFILE` as described in [FIPS Tooling](docs/developing/fips.md).
Use `make lint-fips` and `make test-fips` for the default FIPS build.
`make test-fips-provider` runs the profile tests with the provider enabled.

## Documentation and pull requests

- Write for one reader and one task. Explain each behavior once, with a
  usable example. Link to it elsewhere. Wrap Markdown prose at 80 columns
  and code at 120. Label fenced blocks with their language.
- Include user-visible changes and migration notes under `[Unreleased]` in
  `CHANGELOG.md` in the same PR.
- Use conventional commit subjects of at most 72 characters including the
  optional kebab-case scope. Each commit needs a human author, a GPG or SSH
  signature and DCO sign-off (`git commit -s`). Never credit a tool as author,
  co-author, collaborator or signatory. Human review applies to drafts too.
- Follow the [PR template](.github/PULL_REQUEST_TEMPLATE.md). Fill in What,
  Why and How. Link the issue or, for a CI fix, the failing Actions job.
  Explain what each new filter parameter controls and why existing
  configuration is insufficient. Describe validation and breaking changes.
- Workflows posting PR comments must use the `praxis-bot-app` token from
  `actions/create-github-app-token`.
