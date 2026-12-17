// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Self-contained SVG with a printable overview and fragment-linked directories.

use std::io::{self, Write};

use super::{Area, Stats};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Minimum number of rows per view.
const ROWS: usize = 16;

/// Static headings and navigation styles.
const FRAME: &str = r##"<title>Praxis repository map</title>
<style>
text { font: 14px 'DejaVu Sans',sans-serif; fill:#243653 }
.h { font-size:13px; font-weight:bold; fill:#52667c }
.n { font-size:16px; font-weight:bold }
.dim { font-size:12px; fill:#52667c }
.light { fill:#b9ccdf; font-size:13px; font-weight:bold; letter-spacing:1px }
.big { fill:white; font-weight:bold; font-size:30px }
.page { display:none } .page:target { display:inline }
.page:target ~ #homep0 { display:none }
a[href]:hover .row,a:focus .row { fill:#def4fa }
a[href]:hover text.n,a:focus text.n { fill:#04697d }
</style>
<rect width="100%" height="100%" fill="#f0f5fa"/>
<rect x="24" y="20" width="1392" height="115" rx="18" fill="#152942"/>
<path d="M58 75l32 17 32-17M58 88l32 17 32-17" fill="none" stroke="#56d4c8" stroke-width="5"/>
<path d="M58 62l32-17 32 17-32 17z" fill="#69e0d1"/>
<text x="147" y="62" class="light">PRAXIS  /  REPOSITORY MAP</text>
<g text-anchor="end"><text class="h" x="456" y="177">Files</text><text class="h" x="739" y="177">Tests</text></g>
<g text-anchor="middle">
<text class="h" y="177"><tspan x="817">Expertise</tspan><tspan x="923">Complexity</tspan>
<tspan x="1029">Quality</tspan><tspan x="1135">Local tests</tspan>
<tspan x="1241">Security</tspan><tspan x="1347">Performance</tspan></text>
<text class="light" x="928" y="62">FILES</text><text class="light" x="1110" y="62">FUNCTIONS</text><text class="light" x="1290" y="62">TESTS</text></g>"##;

/// Draw the overview and browser navigation without scripts or external assets.
pub(super) fn render<Writer: Write>(out: &mut Writer, map: &Area) -> io::Result<()> {
    let height = 290 + 50 * map.children.len().max(ROWS);
    writeln!(
        out,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="1440" height="{height}" viewBox="0 0 1440 {height}">
{FRAME}
<g transform="translate(0 {})">
<text x="42" y="0" class="h">One square per file, up to 300. Tests exclude benchmark and fuzz runs. Select an area to explore it. Hover over a row for details.</text>
<text x="42" y="24" class="dim">Estimates by file • Expertise, security and performance use topic cues. Complexity counts decisions per function. Quality uses docs and size. Local tests show test presence. Line coverage requires a test run.</text>
</g>"#,
        height - 46
    )?;
    pages(out, map, "home", "", "homep0")?;
    writeln!(out, "</svg>")?;
    out.flush()
}

/// Write children before their parent so a targeted page can hide the overview.
fn pages<Writer: Write>(out: &mut Writer, area: &Area, id: &str, path: &str, parent: &str) -> io::Result<()> {
    let size = if id == "home" { area.children.len().max(1) } else { ROWS };
    let entries: Vec<_> = area.children.iter().collect();
    let total = entries.len().div_ceil(size);
    for (number, chunk) in entries.chunks(size).enumerate() {
        let page = format!("{id}p{number}");
        for (index, (name, child)) in chunk.iter().enumerate() {
            if !child.children.is_empty() {
                let label = format!("{path}/{name}");
                pages(out, child, &format!("{page}-{index}"), &label, &page)?;
            }
        }
        let class = if path.is_empty() { "root" } else { "page" };
        writeln!(out, r#"<g id="{page}" class="{class}">"#)?;
        header(out, path, &area.stats, parent)?;
        if total > 1 {
            navigation(out, id, number, total)?;
        }
        for (index, (name, child)) in chunk.iter().enumerate() {
            row(out, index, name, child, &format!("{page}-{index}p0"))?;
        }
        writeln!(out, "</g>")?;
    }
    Ok(())
}

/// Present the active path and totals, plus a route back to its parent.
fn header<Writer: Write>(out: &mut Writer, path: &str, stats: &Stats, parent: &str) -> io::Result<()> {
    let size = if path.chars().count() > 32 { 17 } else { 27 };
    let label = caption(if path.is_empty() { "Overview" } else { path }, 60);
    writeln!(
        out,
        r##"<a href="#{parent}"><title>{}</title>
<text x="147" y="103" class="big" style="font-size:{size}px">{label}</text></a>
<g text-anchor="middle">
<text class="big" x="928" y="104">{}</text><text class="big" x="1110" y="104">{}</text><text class="big" x="1290" y="104">{}</text>
</g>"##,
        escape(path),
        stats.files,
        stats.functions,
        stats.tests
    )?;
    if path.is_empty() {
        writeln!(out, r#"<text class="h" x="45" y="177">Source areas</text>"#)?;
    } else {
        writeln!(
            out,
            r##"<a href="#homep0"><text class="h" x="45" y="177">Overview</text></a>
<a href="#{parent}"><text class="h" x="132" y="177">↑ Parent</text></a>"##
        )?;
    }
    Ok(())
}

/// Link adjacent chunks of a large directory.
fn navigation<Writer: Write>(out: &mut Writer, id: &str, number: usize, total: usize) -> io::Result<()> {
    let next = number + 1;
    let prev = (number + total - 1) % total;
    let more = next % total;
    writeln!(
        out,
        r##"<a href="#{id}p{prev}"><text class="n" x="230" y="177">←</text></a>
<text x="285" y="177" text-anchor="middle">{next} / {total}</text>
<a href="#{id}p{more}"><text class="n" x="322" y="177">→</text></a>"##
    )
}

/// One linked area with a file mosaic and a six-axis profile.
fn row<Writer: Write>(out: &mut Writer, index: usize, name: &str, area: &Area, target: &str) -> io::Result<()> {
    let stats = &area.stats;
    let (files, tests) = (stats.files, stats.tests);
    let suite = name.starts_with("tests/");
    let color = if suite { "#7362c9" } else { "#098888" };
    let (icon, link) = if area.children.is_empty() {
        ("·", String::new())
    } else {
        ("›", format!(r##" href="#{target}""##))
    };
    let summary = &area.description;
    let (functions, branches) = (stats.functions, stats.branches);
    let counts = format!("{functions} functions • {branches} decisions • {tests} tests");
    let title = escape(&format!("{name}\n{summary}\n{counts}\n{}", area.details.join("\n")));
    writeln!(
        out,
        r#"<a{link} transform="translate(0 {})"><title>{title}</title>
<rect class="row" x="24" width="1392" height="47" rx="8" fill="white"/>
<rect x="24" y="9" width="4" height="29" rx="2" fill="{color}"/>
<text x="43" y="28" class="n">{icon}</text>
<text x="65" y="20" class="n">{}</text><text x="65" y="37" class="dim">{}</text>
<text x="456" y="29" class="n" text-anchor="end">{files}</text>
<text x="739" y="29" class="n" text-anchor="end">{tests}</text>"#,
        190 + 50 * index,
        caption(name, 32),
        caption(summary, 48)
    )?;
    mosaic(out, files.min(300), color)?;
    profile(out, stats)?;
    writeln!(out, "</a>")
}

/// Fit up to 300 file markers in six rows.
fn mosaic<Writer: Write>(out: &mut Writer, count: usize, color: &str) -> io::Result<()> {
    let columns = count.div_ceil(6);
    for file in 0..count {
        writeln!(
            out,
            r#"<rect x="{}" y="{}" width="3" height="3" rx="1" fill="{color}"/>"#,
            472 + file % columns * 4,
            12 + file / columns * 4
        )?;
    }
    Ok(())
}

/// Each scale is bounded to its cell. Only complexity uses decisions per function.
fn profile<Writer: Write>(out: &mut Writer, stats: &Stats) -> io::Result<()> {
    let scores = [
        (stats.specialist, "#4967ac"),
        (stats.branches, "#7960bd"),
        (stats.quality, "#088477"),
        (stats.covered, "#088477"),
        (stats.security, "#c36a30"),
        (stats.performance, "#c36a30"),
    ];
    for (index, (count, color)) in scores.into_iter().enumerate() {
        let (label, width) = if index == 1 {
            let tenths = count * 10 / stats.functions.max(1);
            (format!("{}.{}", tenths / 10, tenths % 10), (tenths * 2).min(80))
        } else {
            (format!("{}%", count * 100 / stats.files), count * 80 / stats.files)
        };
        writeln!(
            out,
            r##"<g transform="translate({} 0)">
<text x="40" y="22" text-anchor="middle">{label}</text>
<rect y="30" width="80" height="5" rx="2.5" fill="#e6edf4"/>
<rect y="30" width="{width}" height="5" rx="2.5" fill="{color}"/></g>"##,
            777 + index * 106
        )?;
    }
    Ok(())
}

/// Bound visible labels, preserving complete text in tooltips.
fn caption(value: &str, limit: usize) -> String {
    let mut chars = value.chars();
    let mut label: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        label.push('…');
    }
    escape(&label)
}

/// Escape source-derived text nodes and omit characters forbidden by XML 1.0.
fn escape(text: &str) -> String {
    text.replace(
        |ch| matches!(ch, '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}'),
        "",
    )
    .replace('&', "&amp;")
    .replace('<', "&lt;")
    .replace('>', "&gt;")
}
