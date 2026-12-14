// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Statement ledger for the conformance corpus.
//!
//! `tests/fixtures/svid/ledger.tsv` lists every normative statement of the
//! SPIFFE X509-SVID and SPIFFE-ID standards. Each row names the cases that
//! exercise the statement, or says why no case can.

use std::collections::{BTreeMap, BTreeSet};

use super::{chain_conformance, conformance};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Header row of the ledger.
const HEADER: &str = "section\titem\tkeyword\tstatement\tcases\tnote";

/// Prefix of a note that excuses a statement from having a case.
const OUT_OF_SCOPE: &str = "out of scope: ";

// -----------------------------------------------------------------------------
// Ledger Types
// -----------------------------------------------------------------------------

/// One normative statement.
#[derive(Debug)]
struct Statement {
    /// Cases that exercise it, as `leaf/<name>` or `chain/<name>`.
    cases: Vec<String>,

    /// The statement's key: its section and item.
    key: String,

    /// Why the cases need reading with care, or why there are none.
    note: String,

    /// Document and section, as the case tables spell it.
    section: String,
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn every_statement_has_a_case_or_a_reason() {
    let bare: Vec<_> = ledger()
        .into_iter()
        .filter(|row| row.cases.is_empty() != row.note.starts_with(OUT_OF_SCOPE))
        .map(|row| row.key)
        .collect();
    assert!(
        bare.is_empty(),
        "a case, or an out of scope note, and not both: {bare:?}"
    );
}

#[test]
fn every_cited_case_exists() {
    let known: BTreeSet<_> = corpus().into_keys().collect();
    let unknown: Vec<_> = ledger()
        .into_iter()
        .flat_map(|row| row.cases)
        .filter(|case| !known.contains(case))
        .collect();
    assert!(unknown.is_empty(), "{unknown:?}");
}

#[test]
fn every_case_is_cited_under_its_section() {
    let cited: BTreeSet<_> = ledger()
        .into_iter()
        .flat_map(|row| row.cases.into_iter().map(move |case| (case, row.section.clone())))
        .collect();
    let orphans: Vec<_> = corpus()
        .into_iter()
        .filter(|(case, section)| !cited.contains(&(case.clone(), (*section).to_owned())))
        .collect();
    assert!(orphans.is_empty(), "{orphans:#?}");
}

#[test]
fn statement_keys_are_unique() {
    let rows = ledger();
    let keys: BTreeSet<_> = rows.iter().map(|row| row.key.as_str()).collect();
    assert_eq!(keys.len(), rows.len());
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Every case of both corpora with its section.
fn corpus() -> BTreeMap<String, &'static str> {
    conformance::index().chain(chain_conformance::index()).collect()
}

/// The parsed ledger.
fn ledger() -> Vec<Statement> {
    let text = std::fs::read_to_string(conformance::fixture_dir().join("ledger.tsv")).expect("ledger.tsv");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(HEADER));
    lines.map(statement).collect()
}

/// One ledger line.
fn statement(line: &str) -> Statement {
    let fields: Vec<_> = line.split('\t').collect();
    let [section, item, _keyword, _statement, cases, note] = fields.as_slice() else {
        panic!("six tab-separated fields: {line:?}");
    };
    Statement {
        cases: cases.split_whitespace().map(str::to_owned).collect(),
        key: format!("{section} {item}"),
        note: (*note).to_owned(),
        section: (*section).to_owned(),
    }
}
