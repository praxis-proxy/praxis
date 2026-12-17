// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Source inventory and static estimates for `cargo xtask repomap`.

mod svg;

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use syn::visit::{self, Visit};
use tempfile::NamedTempFile;

use crate::{filter_docs::extract_doc_comment, paths::workspace_root};

/// Generate the workspace map or report a failing exit status.
pub(crate) fn run(output: Option<PathBuf>) {
    let root = workspace_root();
    let output = output.unwrap_or_else(|| root.join("target/repomap.svg"));
    if let Err(error) = write_map(&root, &output) {
        eprintln!("repomap: {error}");
        std::process::exit(1);
    }
    println!("Wrote {}", output.display());
}

/// Replace the map only after a complete scan and successful render.
fn write_map(root: &Path, output: &Path) -> io::Result<()> {
    let parent = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let map = scan(root)?;

    fs::create_dir_all(parent)?;
    let mut file = NamedTempFile::new_in(parent)?;
    svg::render(&mut io::BufWriter::new(file.as_file_mut()), &map)?;
    file.persist(output)?;
    Ok(())
}

/// One directory or source file, including all feature-gated declarations.
#[derive(Default)]
struct Area {
    /// Immediate descendants in stable display order.
    children: BTreeMap<String, Area>,
    /// First paragraph of the module documentation.
    description: String,
    /// Submodules and representative test names for browser tooltips.
    details: Vec<String>,
    /// Totals across this subtree.
    stats: Stats,
}

/// Additive counters. Each file contributes at most one vote per indicator.
#[derive(Default)]
struct Stats {
    /// Conditional expressions, loops and match arms.
    branches: usize,
    /// Files with local test declarations.
    covered: usize,
    /// Number of source files.
    files: usize,
    /// Function and method declarations.
    functions: usize,
    /// Files on likely hot paths.
    performance: usize,
    /// Documented files without size exceptions.
    quality: usize,
    /// Files dealing with trust boundaries.
    security: usize,
    /// Files requiring domain expertise.
    specialist: usize,
    /// Test declarations, including ignored tests.
    tests: usize,
}

impl Area {
    /// Classify the file by its location and stated responsibility.
    fn classify(&mut self, path: &str, source: &str) {
        let words = format!("{path} {}", self.description).to_ascii_lowercase();
        let has = |tags: &str| {
            words
                .split(|ch: char| !ch.is_alphanumeric())
                .any(|word| tags.split_whitespace().any(|tag| tag == word))
        };
        let security = has("security auth policy secret credentials tls spiffe acl sni fips csrf certificate");
        let performance = has("pipeline buffer body stream pool cache benches resilience throughput simd balancing")
            || has("routing router streaming bandwidth latency allocator handshake");
        let specialist =
            security || has("protocol grpc http2 udp websocket simd fuzz conformance allocator kubernetes");

        self.stats.files = 1;
        self.stats.covered = usize::from(self.stats.tests > 0);
        self.stats.performance = usize::from(performance);
        self.stats.quality = usize::from(!self.description.is_empty() && !source.contains("clippy::too_many_lines"));
        self.stats.security = usize::from(security);
        self.stats.specialist = usize::from(specialist);
    }

    /// Count and describe an individual script or Go fixture.
    fn script(&mut self, source: &str) {
        for line in source.lines().map(str::trim) {
            if self.description.is_empty()
                && let Some(doc) = ["\"\"\"", "// ", "# "]
                    .iter()
                    .find_map(|prefix| line.strip_prefix(prefix))
                && !doc.starts_with("SPDX")
                && !doc.starts_with("Copyright")
            {
                doc.trim_end_matches('"').clone_into(&mut self.description);
            }
            self.stats.tests += usize::from(line.starts_with("def test_"));
            self.stats.functions += usize::from(line.starts_with("def ") || line.starts_with("func "));
            self.stats.branches +=
                usize::from(line.starts_with("if ") || line.starts_with("for ") || line.starts_with("while "));
        }
    }

    /// Compute directory totals and prefer the crate or module root's description.
    fn summarize(&mut self) {
        for (name, child) in &mut self.children {
            child.description.push_str(match name.as_str() {
                "tests/benches" => "Criterion benchmarks and workload comparisons",
                "tests/fuzz" => "Fuzz targets for differential testing",
                "tests/scripts" => "Mutation summaries and scheduled test drivers",
                _ => "",
            });
            child.summarize();
            let (total, part) = (&mut self.stats, &child.stats);
            total.files += part.files;
            total.functions += part.functions;
            total.tests += part.tests;
            total.branches += part.branches;
            total.covered += part.covered;
            total.performance += part.performance;
            total.quality += part.quality;
            total.security += part.security;
            total.specialist += part.specialist;
        }
        if self.description.is_empty() {
            let roots = ["lib.rs", "main.rs", "mod.rs", "src", "suite", "tests"];
            self.description = roots.iter().find_map(|key| self.children.get(*key)).map_or_else(
                || self.children.keys().take(3).cloned().collect::<Vec<_>>().join(" / "),
                |root| root.description.clone(),
            );
        }
    }
}

#[expect(clippy::renamed_function_params, reason = "syn names every syntax node i")]
impl Visit<'_> for Area {
    fn visit_expr(&mut self, expr: &syn::Expr) {
        self.stats.branches += match expr {
            syn::Expr::ForLoop(_) | syn::Expr::If(_) | syn::Expr::Loop(_) | syn::Expr::While(_) => 1,
            syn::Expr::Match(branch) => branch.arms.len(),
            _ => 0,
        };
        visit::visit_expr(self, expr);
    }

    fn visit_item_fn(&mut self, item: &syn::ItemFn) {
        let is_test = |attr: &syn::Attribute| attr.path().segments.last().is_some_and(|part| part.ident == "test");
        if item.attrs.iter().any(is_test) {
            self.stats.tests += 1;
            if self.stats.tests <= 3 {
                self.details.push(format!("{}()", item.sig.ident));
            }
        }
        visit::visit_item_fn(self, item);
    }

    fn visit_item_mod(&mut self, item: &syn::ItemMod) {
        if item.content.is_none() {
            self.details.push(format!("mod {}", item.ident));
            return;
        }
        let before = self.stats.tests;
        visit::visit_item_mod(self, item);
        let count = self.stats.tests - before;
        let summary = description(&item.attrs);
        self.details
            .push(format!("mod {}  {summary}  ({count} local tests)", item.ident));
    }

    fn visit_macro(&mut self, mac: &syn::Macro) {
        if mac.path.segments.last().is_some_and(|part| part.ident == "proptest") {
            self.stats.tests += mac.tokens.to_string().matches("# [test]").count();
        }
    }

    fn visit_signature(&mut self, _: &syn::Signature) {
        self.stats.functions += 1;
    }
}

// -----------------------------------------------------------------------------
// Source discovery
// -----------------------------------------------------------------------------

/// Use the checkout's ignore rules, including new work and excluding build output.
fn scan(root: &Path) -> io::Result<Area> {
    let listing = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        .args(["--", "*.rs", "*.py", "*.go", "*.sh"])
        .output()?;
    if !listing.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&listing.stderr).into_owned()));
    }
    let paths = String::from_utf8(listing.stdout).map_err(io::Error::other)?;
    let mut map = Area::default();
    for path in paths.split_terminator('\0') {
        let file = root.join(path);
        if file.try_exists()? && file.symlink_metadata()?.is_file() {
            let source = fs::read_to_string(file).map_err(|err| io::Error::other(format!("{path}: {err}")))?;
            insert(&mut map, path, &source)?;
        }
    }
    if map.children.is_empty() {
        return Err(io::Error::other("no source files found"));
    }
    map.summarize();
    Ok(map)
}

/// Keep crates and test suites side by side on the first page.
fn insert(map: &mut Area, path: &str, source: &str) -> io::Result<()> {
    let parts = path.split('/').collect::<Vec<_>>();
    let (group, rest) = match parts.as_slice() {
        ["tests", file] => ("tests/scripts".to_owned(), std::slice::from_ref(file)),
        [root @ ("crates" | "tests"), name, rest @ ..] => (format!("{root}/{name}"), rest),
        [first, rest @ ..] => ((*first).to_owned(), rest),
        [] => return Err(io::Error::other("empty path")),
    };
    let mut area = map.children.entry(group).or_default();
    for name in rest {
        area = area.children.entry((*name).to_owned()).or_default();
    }
    if path.ends_with(".rs") {
        let file = syn::parse_file(source).map_err(|err| io::Error::other(format!("{path}: {err}")))?;
        area.description = description(&file.attrs);
        area.visit_file(&file);
    } else {
        area.script(source);
    }
    area.classify(path, source);
    Ok(())
}

/// Collapse wrapped module documentation into a single caption.
fn description(attrs: &[syn::Attribute]) -> String {
    let docs = extract_doc_comment(attrs);
    docs.split("\n\n").next().unwrap_or_default().replace('\n', " ")
}

#[cfg(test)]
mod tests;
