# X.509-SVID conformance corpus

## Leaves

One certificate per rule of the SPIFFE [X509-SVID] and [SPIFFE-ID] standards
that a leaf validator decides. `crates/tls/src/spiffe/conformance.rs` holds the
table and runs every file through the validator.

- `manifest.tsv` lists each file with its section, status, verdict, and the
  SPIFFE ID an accepted leaf carries.
- `conforming.der` is the baseline. Every other file departs from it in one
  respect, so a rejection has one cause.
- Status `must` means a normative statement decides the verdict. Status `open`
  means the standard leaves room and the verdict records current behavior.
- `root.der` signs every leaf. All certificates are valid from 2025-01-01 to
  2035-01-01, so verify chains at a fixed time inside that window. No private
  key is kept.

## Chains

`chain/` holds the cases a leaf validator cannot decide alone: path validation,
what a signing certificate is, and URI name constraints.
`crates/tls/src/spiffe/chain_conformance.rs` runs each one through both
verifiers at 2030-01-01T00:00:00Z against `chain/roots.pem`.

- `chain/manifest.tsv` lists each leaf with the intermediates the peer presents,
  nearest the leaf first.

Rewrite them with `--ignored regenerate_svid_chain_fixtures`.

## Ledger

`ledger.tsv` lists every sentence of the two standards that carries an RFC 2119
keyword, read at spiffe/spiffe commit `88f6cddc4a`. Each row names the cases
that exercise the statement, or carries a note starting `out of scope:`.
`crates/tls/src/spiffe/ledger.rs` fails when a statement has neither, when a
row cites a case that does not exist, or when a case is cited by no row of its
own section.

When the standards change, add or edit rows first, then the cases.

## Differential check

The `svid_differential` integration test runs every fixture through
[go-spiffe], built from `tests/integration/svid-differential` into a container.
It reads both manifests and compares verdicts one way:

- go-spiffe must not reject a case the corpus accepts.
- Where the corpus rejects and go-spiffe accepts, the case must be listed in
  `go-spiffe-divergences.tsv` with a reason.
- A listed case must still diverge.

go-spiffe gets the same authorities for every trust domain, as a listener with
one client CA bundle does. The test needs `docker` or `podman`, and network
access for the first build.

## Regenerating

After changing the table, rewrite the files:

```console
cargo test -p praxis-proxy-tls --features spiffe --lib -- --ignored regenerate_svid_fixtures
```

Signatures are not deterministic, so every file changes on each run.

[X509-SVID]: https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md
[SPIFFE-ID]: https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md
[go-spiffe]: https://github.com/spiffe/go-spiffe
