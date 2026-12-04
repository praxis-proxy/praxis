// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! WHATWG event-stream conformance corpus for the SSE codec.
//!
//! Cases are derived independently from the [WHATWG HTML Standard] event-stream
//! parsing and interpretation algorithms and from the public [Web Platform
//! Tests] `EventSource` suite. No WPT files or test vectors are copied; the
//! expected fields below come from the algorithms.
//!
//! Out of scope: MIME and status handling, redirects, CORS, `Last-Event-ID`
//! request headers, reconnection timing, and DOM event dispatch. The codec
//! preserves bytes and leaves those concerns to the consumer.
//!
//! [WHATWG HTML Standard]: https://html.spec.whatwg.org/multipage/server-sent-events.html
//! [Web Platform Tests]: https://github.com/web-platform-tests/wpt/tree/master/eventsource

use bytes::Bytes;

use super::{SseDecoder, SseField, SseRecord};

// -----------------------------------------------------------------------------
// WHATWG Section 9.2.5 - Parsing an event stream
// -----------------------------------------------------------------------------

/// [WHATWG Section 9.2.5]: LF, CRLF, and bare CR all terminate a line.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn line_endings_terminate_fields_and_blocks() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::LineEndings) {
        assert_framing(case);
    }
}

/// [WHATWG Section 9.2.5]: only the first leading UTF-8 BOM is stripped.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn only_one_leading_bom_is_stripped() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::Bom) {
        assert_framing(case);
    }
}

/// [WHATWG Section 9.2.5]: the field name ends at the first colon and exactly
/// one leading ASCII space is removed from the value.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn field_name_and_value_split_at_the_first_colon() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::FieldSplit) {
        assert_framing(case);
    }
}

/// [WHATWG Section 9.2.5]: field names are case-sensitive and a line without a
/// colon has an empty value.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn field_names_are_case_sensitive_and_colon_less_lines_are_allowed() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::FieldNames) {
        assert_framing(case);
    }
}

/// [WHATWG Section 9.2.5]: a colon at the start of a line is a comment, and
/// unknown field names are retained by this codec.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn comments_and_unknown_fields_are_retained() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::Comments) {
        assert_framing(case);
    }
}

/// [WHATWG Section 9.2.5]: empty and repeated fields are framed as written.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn empty_and_repeated_fields_are_framed_as_written() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::Fields) {
        assert_framing(case);
    }
}

// -----------------------------------------------------------------------------
// WHATWG Section 9.2.6 - Interpreting an event stream
// -----------------------------------------------------------------------------

/// [WHATWG Section 9.2.6]: `data` values join with a newline, an empty `data`
/// value still dispatches an empty event, and blocks without `data` do not.
///
/// [WHATWG Section 9.2.6]: https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
#[test]
fn data_and_dispatch_follow_event_source_rules() {
    let cases = interpretation_cases();
    for case in cases.iter().filter(|case| case.group == Group::Data) {
        assert_interpretation(case);
    }
}

/// [WHATWG Section 9.2.6]: the last `event` value wins, including an empty one.
///
/// [WHATWG Section 9.2.6]: https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
#[test]
fn event_type_uses_the_last_value() {
    let cases = interpretation_cases();
    for case in cases.iter().filter(|case| case.group == Group::Event) {
        assert_interpretation(case);
    }
}

/// [WHATWG Section 9.2.6]: an `id` value containing NUL is ignored, and the
/// last valid value wins.
///
/// [WHATWG Section 9.2.6]: https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
#[test]
fn id_ignores_nul_and_uses_the_last_valid_value() {
    let cases = interpretation_cases();
    for case in cases.iter().filter(|case| case.group == Group::Id) {
        assert_interpretation(case);
    }
}

/// [WHATWG Section 9.2.6]: `retry` accepts only all-digit ASCII values that fit
/// in `u64`; an invalid later value does not clear an earlier valid one.
///
/// [WHATWG Section 9.2.6]: https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
#[test]
fn retry_requires_ascii_digits() {
    let cases = interpretation_cases();
    for case in cases.iter().filter(|case| case.group == Group::Retry) {
        assert_interpretation(case);
    }
}

// -----------------------------------------------------------------------------
// EOF and split invariance
// -----------------------------------------------------------------------------

/// [WHATWG Section 9.2.5]: an incomplete block at end of stream is discarded,
/// so it surfaces only in `trailing`, never in `records`.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn incomplete_blocks_at_eof_are_not_dispatched() {
    let cases = framing_cases();
    for case in cases.iter().filter(|case| case.group == Group::EndOfStream) {
        assert_framing(case);
    }
}

/// [WHATWG Section 9.2.5]: decoding is split-invariant for every corpus entry.
///
/// [WHATWG Section 9.2.5]: https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream
#[test]
fn corpus_is_split_invariant() {
    for case in framing_cases() {
        let expected = decode_whole(case.name, case.input);
        let len = case.input.len();
        for first in 0..=len {
            for second in first..=len {
                assert_eq!(
                    decode_split(case.name, case.input, first, second),
                    expected,
                    "{}: split ({first},{second}) diverged",
                    case.name
                );
            }
        }
    }
    for case in interpretation_cases() {
        let expected = decode_whole(case.name, case.input);
        let len = case.input.len();
        for first in 0..=len {
            for second in first..=len {
                assert_eq!(
                    decode_split(case.name, case.input, first, second),
                    expected,
                    "{}: split ({first},{second}) diverged",
                    case.name
                );
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Corpus category used to keep each test focused on one rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Group {
    /// LF, CRLF, and bare CR line terminators.
    LineEndings,
    /// Leading and mid-stream byte order marks.
    Bom,
    /// Field name and value splitting at the first colon.
    FieldSplit,
    /// Case-sensitive and colon-less field names.
    FieldNames,
    /// Comment lines and unknown field names.
    Comments,
    /// Empty and repeated typed fields.
    Fields,
    /// Data joining and dispatch eligibility.
    Data,
    /// Event type selection.
    Event,
    /// Last-event-id selection.
    Id,
    /// Reconnection time parsing.
    Retry,
    /// Incomplete blocks at end of stream.
    EndOfStream,
}

/// One framing case: the input and the exact expected field sequence.
struct Case {
    /// Human-readable case name used in assertion messages.
    name: &'static str,
    /// Rule this case exercises.
    group: Group,
    /// Raw bytes fed to the decoder.
    input: &'static [u8],
    /// Completed blocks, each as its expected fields in wire order.
    records: Vec<Vec<SseField>>,
    /// Expected unterminated block at end of stream, if any.
    trailing: Option<Vec<SseField>>,
}

/// One interpretation case: the input and the derived `EventSource` values.
struct Interpretation {
    /// Human-readable case name used in assertion messages.
    name: &'static str,
    /// Rule this case exercises.
    group: Group,
    /// Raw bytes fed to the decoder.
    input: &'static [u8],
    /// Expected joined `data` value.
    data: &'static [u8],
    /// Expected effective event type.
    event: Option<&'static [u8]>,
    /// Expected effective last-event-id.
    id: Option<&'static [u8]>,
    /// Expected parsed reconnection time.
    retry: Option<u64>,
    /// Whether an `EventSource` client would dispatch an event.
    is_event: bool,
}

/// Build a framing case with no trailing block.
fn case(name: &'static str, group: Group, input: &'static [u8], records: Vec<Vec<SseField>>) -> Case {
    Case {
        name,
        group,
        input,
        records,
        trailing: None,
    }
}

/// Build an interpretation case.
#[expect(clippy::too_many_arguments, reason = "table-driven test-case builder")]
fn interpretation(
    name: &'static str,
    group: Group,
    input: &'static [u8],
    data: &'static [u8],
    event: Option<&'static [u8]>,
    id: Option<&'static [u8]>,
    retry: Option<u64>,
    is_event: bool,
) -> Interpretation {
    Interpretation {
        name,
        group,
        input,
        data,
        event,
        id,
        retry,
        is_event,
    }
}

/// `SseField::Event` for a static value.
fn event(value: &'static [u8]) -> SseField {
    SseField::Event(Bytes::from_static(value))
}

/// `SseField::Data` for a static value.
fn data(value: &'static [u8]) -> SseField {
    SseField::Data(Bytes::from_static(value))
}

/// `SseField::Id` for a static value.
fn id(value: &'static [u8]) -> SseField {
    SseField::Id(Bytes::from_static(value))
}

/// `SseField::Retry` for a static value.
fn retry(value: &'static [u8]) -> SseField {
    SseField::Retry(Bytes::from_static(value))
}

/// `SseField::Comment` for a static value.
fn comment(value: &'static [u8]) -> SseField {
    SseField::Comment(Bytes::from_static(value))
}

/// `SseField::Unknown` for static name and value.
fn unknown(name: &'static [u8], value: &'static [u8]) -> SseField {
    SseField::Unknown {
        name: Bytes::from_static(name),
        value: Bytes::from_static(value),
    }
}

/// Decode one input in a single push and finish, asserting no decode error.
fn decode_whole(name: &str, input: &[u8]) -> (Vec<SseRecord>, Option<SseRecord>) {
    let mut decoder = SseDecoder::new();
    let batch = decoder.push(&Bytes::copy_from_slice(input));
    assert_eq!(batch.error, None, "{name}: unexpected decode error");
    let tail = decoder.finish();
    assert_eq!(tail.error, None, "{name}: unexpected finish error");
    assert!(tail.records.is_empty(), "{name}: finish dispatched a completed record");
    (batch.records, tail.trailing)
}

/// Decode one input split into three parts, asserting no decode error.
fn decode_split(name: &str, input: &[u8], first: usize, second: usize) -> (Vec<SseRecord>, Option<SseRecord>) {
    let mut decoder = SseDecoder::new();
    let mut records = Vec::new();
    for part in [
        input.get(..first).unwrap_or_default(),
        input.get(first..second).unwrap_or_default(),
        input.get(second..).unwrap_or_default(),
    ] {
        let batch = decoder.push(&Bytes::copy_from_slice(part));
        assert_eq!(
            batch.error, None,
            "{name}: unexpected decode error at split ({first},{second})"
        );
        records.extend(batch.records);
    }
    let tail = decoder.finish();
    assert_eq!(tail.error, None, "{name}: unexpected finish error");
    assert!(
        tail.records.is_empty(),
        "{name}: finish dispatched a completed record at split ({first},{second})"
    );
    (records, tail.trailing)
}

/// Assert a framing case decodes to the exact expected fields and trailing block.
fn assert_framing(case: &Case) {
    let mut decoder = SseDecoder::new();
    let batch = decoder.push(&Bytes::from_static(case.input));
    assert_eq!(batch.error, None, "{}: unexpected decode error", case.name);
    let expected: Vec<SseRecord> = case
        .records
        .iter()
        .map(|fields| SseRecord::from_fields(fields.clone()))
        .collect();
    assert_eq!(batch.records, expected, "{}: completed records differ", case.name);
    let tail = decoder.finish();
    assert_eq!(tail.error, None, "{}: unexpected finish error", case.name);
    assert!(
        tail.records.is_empty(),
        "{}: finish dispatched a completed record",
        case.name
    );
    let expected_trailing = case
        .trailing
        .as_ref()
        .map(|fields| SseRecord::from_fields(fields.clone()));
    assert_eq!(
        tail.trailing, expected_trailing,
        "{}: trailing record differs",
        case.name
    );
}

/// Assert an interpretation case derives the expected `EventSource` values.
#[expect(clippy::indexing_slicing, reason = "length is asserted before indexing")]
fn assert_interpretation(case: &Interpretation) {
    let mut decoder = SseDecoder::new();
    let batch = decoder.push(&Bytes::from_static(case.input));
    assert_eq!(batch.error, None, "{}: unexpected decode error", case.name);
    assert_eq!(batch.records.len(), 1, "{}: expected one framing block", case.name);
    let record = &batch.records[0];
    assert_eq!(
        record.data(),
        Bytes::from_static(case.data),
        "{}: data differs",
        case.name
    );
    assert_eq!(record.event(), case.event, "{}: event type differs", case.name);
    assert_eq!(record.id(), case.id, "{}: id differs", case.name);
    assert_eq!(record.retry(), case.retry, "{}: retry differs", case.name);
    assert_eq!(record.is_event(), case.is_event, "{}: dispatch flag differs", case.name);
}

/// Framing cases, grouped by the rule each one exercises.
#[expect(clippy::too_many_lines, reason = "table-driven conformance corpus")]
fn framing_cases() -> Vec<Case> {
    let second_bom = case(
        "second leading BOM retained",
        Group::Bom,
        b"\xEF\xBB\xBFdata: hi\n\n\xEF\xBB\xBFdata: bye\n\n",
        vec![vec![data(b"hi")], vec![unknown(b"\xEF\xBB\xBFdata", b"bye")]],
    );
    let mut incomplete_event = case(
        "incomplete event is not dispatched",
        Group::EndOfStream,
        b"data: tail\n",
        Vec::new(),
    );
    incomplete_event.trailing = Some(vec![data(b"tail")]);
    let mut incomplete_line = case(
        "incomplete line is not dispatched",
        Group::EndOfStream,
        b"data: tail",
        Vec::new(),
    );
    incomplete_line.trailing = Some(vec![data(b"tail")]);
    let mut complete_then_incomplete = case(
        "complete record then incomplete event",
        Group::EndOfStream,
        b"data: a\n\ndata: tail",
        vec![vec![data(b"a")]],
    );
    complete_then_incomplete.trailing = Some(vec![data(b"tail")]);
    let mut incomplete_comment = case(
        "incomplete comment is not dispatched",
        Group::EndOfStream,
        b": comment",
        Vec::new(),
    );
    incomplete_comment.trailing = Some(vec![comment(b"comment")]);
    let mut partial_bom = case("partial BOM is data", Group::Bom, b"\xEF", Vec::new());
    partial_bom.trailing = Some(vec![unknown(b"\xEF", b"")]);

    vec![
        case(
            "LF line endings",
            Group::LineEndings,
            b"data: a\n\n",
            vec![vec![data(b"a")]],
        ),
        case(
            "CRLF line endings",
            Group::LineEndings,
            b"data: a\r\n\r\n",
            vec![vec![data(b"a")]],
        ),
        case(
            "bare CR line endings",
            Group::LineEndings,
            b"data: a\r\r",
            vec![vec![data(b"a")]],
        ),
        case(
            "mixed line endings",
            Group::LineEndings,
            b"event: e\rdata: a\ndata: b\r\n\n",
            vec![vec![event(b"e"), data(b"a"), data(b"b")]],
        ),
        case(
            "leading BOM stripped",
            Group::Bom,
            b"\xEF\xBB\xBFdata: hi\n\n",
            vec![vec![data(b"hi")]],
        ),
        second_bom,
        case(
            "mid-stream BOM retained",
            Group::Bom,
            b"data: a\n\n\xEF\xBB\xBF\n\n",
            vec![vec![data(b"a")], vec![unknown(b"\xEF\xBB\xBF", b"")]],
        ),
        case("BOM only", Group::Bom, b"\xEF\xBB\xBF", Vec::new()),
        partial_bom,
        case(
            "first colon splits field and value",
            Group::FieldSplit,
            b"data: a:b:c\n\n",
            vec![vec![data(b"a:b:c")]],
        ),
        case(
            "exactly one leading space removed",
            Group::FieldSplit,
            b"data:  two\n\n",
            vec![vec![data(b" two")]],
        ),
        case(
            "no space after colon",
            Group::FieldSplit,
            b"data:nospace\n\n",
            vec![vec![data(b"nospace")]],
        ),
        case(
            "tab after colon preserved",
            Group::FieldSplit,
            b"data:\ttab\n\n",
            vec![vec![data(b"\ttab")]],
        ),
        case(
            "space then tab keeps the tab",
            Group::FieldSplit,
            b"data: \ttab\n\n",
            vec![vec![data(b"\ttab")]],
        ),
        case(
            "trailing spaces preserved",
            Group::FieldSplit,
            b"data: value  \n\n",
            vec![vec![data(b"value  ")]],
        ),
        case(
            "leading space in field name kept",
            Group::FieldSplit,
            b" data: x\n\n",
            vec![vec![unknown(b" data", b"x")]],
        ),
        case(
            "field names are case-sensitive",
            Group::FieldNames,
            b"Data: x\nDATA: y\ndata: z\n\n",
            vec![vec![unknown(b"Data", b"x"), unknown(b"DATA", b"y"), data(b"z")]],
        ),
        case(
            "colon-less data has an empty value",
            Group::FieldNames,
            b"data\n\n",
            vec![vec![data(b"")]],
        ),
        case(
            "colon-less event has an empty value",
            Group::FieldNames,
            b"event\n\n",
            vec![vec![event(b"")]],
        ),
        case(
            "colon-less id and retry",
            Group::FieldNames,
            b"id\nretry\n\n",
            vec![vec![id(b""), retry(b"")]],
        ),
        case(
            "colon-less unknown field",
            Group::FieldNames,
            b"nope\n\n",
            vec![vec![unknown(b"nope", b"")]],
        ),
        case(
            "empty name is a comment",
            Group::Comments,
            b":\n\n",
            vec![vec![comment(b"")]],
        ),
        case(
            "comment with text",
            Group::Comments,
            b": ping\ndata: x\n\n",
            vec![vec![comment(b"ping"), data(b"x")]],
        ),
        case(
            "comment without space",
            Group::Comments,
            b":no-space\n\n",
            vec![vec![comment(b"no-space")]],
        ),
        case(
            "unknown field retained",
            Group::Comments,
            b"x-foo: bar\n\n",
            vec![vec![unknown(b"x-foo", b"bar")]],
        ),
        case("empty data value", Group::Fields, b"data: \n\n", vec![vec![data(b"")]]),
        case(
            "multiline data",
            Group::Fields,
            b"data: a\ndata: b\n\n",
            vec![vec![data(b"a"), data(b"b")]],
        ),
        case(
            "multiline data with an empty value",
            Group::Fields,
            b"data: a\ndata: \ndata: b\n\n",
            vec![vec![data(b"a"), data(b""), data(b"b")]],
        ),
        case(
            "NUL in data retained",
            Group::Fields,
            b"data: a\x00b\n\n",
            vec![vec![data(b"a\x00b")]],
        ),
        case(
            "empty event value",
            Group::Fields,
            b"event: \ndata: x\n\n",
            vec![vec![event(b""), data(b"x")]],
        ),
        case(
            "repeated event values",
            Group::Fields,
            b"event: a\nevent: b\ndata: x\n\n",
            vec![vec![event(b"a"), event(b"b"), data(b"x")]],
        ),
        case(
            "event-only block",
            Group::Fields,
            b"event: e\n\n",
            vec![vec![event(b"e")]],
        ),
        case(
            "NUL id retained but ignored",
            Group::Fields,
            b"id: good\nid: ba\x00d\ndata: x\n\n",
            vec![vec![id(b"good"), id(b"ba\x00d"), data(b"x")]],
        ),
        case(
            "NUL-only id block",
            Group::Fields,
            b"id: ba\x00d\n\n",
            vec![vec![id(b"ba\x00d")]],
        ),
        case(
            "retry value framed",
            Group::Fields,
            b"retry: 500\n\n",
            vec![vec![retry(b"500")]],
        ),
        case(
            "empty retry framed",
            Group::Fields,
            b"retry: \n\n",
            vec![vec![retry(b"")]],
        ),
        case(
            "non-digit retry framed",
            Group::Fields,
            b"retry: 1a\n\n",
            vec![vec![retry(b"1a")]],
        ),
        case("empty input", Group::EndOfStream, b"", Vec::new()),
        case("blank lines only", Group::EndOfStream, b"\n\r\n\r", Vec::new()),
        incomplete_event,
        incomplete_line,
        complete_then_incomplete,
        incomplete_comment,
    ]
}

/// Interpretation cases, grouped by the derived field each one exercises.
#[expect(clippy::too_many_lines, reason = "table-driven conformance corpus")]
fn interpretation_cases() -> Vec<Interpretation> {
    vec![
        interpretation(
            "single data value",
            Group::Data,
            b"data: hello\n\n",
            b"hello",
            None,
            None,
            None,
            true,
        ),
        interpretation(
            "multiline data joins with a newline",
            Group::Data,
            b"data: a\ndata: b\n\n",
            b"a\nb",
            None,
            None,
            None,
            true,
        ),
        interpretation(
            "empty data value dispatches",
            Group::Data,
            b"data: \n\n",
            b"",
            None,
            None,
            None,
            true,
        ),
        interpretation(
            "two empty data values join with a newline",
            Group::Data,
            b"data:\ndata:\n\n",
            b"\n",
            None,
            None,
            None,
            true,
        ),
        interpretation(
            "NUL in data is preserved",
            Group::Data,
            b"data: a\x00b\n\n",
            b"a\x00b",
            None,
            None,
            None,
            true,
        ),
        interpretation(
            "comment-only block is not dispatched",
            Group::Data,
            b": ping\n\n",
            b"",
            None,
            None,
            None,
            false,
        ),
        interpretation(
            "id-only block is not dispatched",
            Group::Data,
            b"id: 7\n\n",
            b"",
            None,
            Some(b"7"),
            None,
            false,
        ),
        interpretation(
            "retry-only block is not dispatched",
            Group::Data,
            b"retry: 500\n\n",
            b"",
            None,
            None,
            Some(500),
            false,
        ),
        interpretation(
            "event-only block is not dispatched",
            Group::Event,
            b"event: e\n\n",
            b"",
            Some(b"e"),
            None,
            None,
            false,
        ),
        interpretation(
            "last event value wins",
            Group::Event,
            b"event: a\nevent: b\ndata: x\n\n",
            b"x",
            Some(b"b"),
            None,
            None,
            true,
        ),
        interpretation(
            "empty event value is kept",
            Group::Event,
            b"event: \ndata: x\n\n",
            b"x",
            Some(b""),
            None,
            None,
            true,
        ),
        interpretation(
            "last id value wins",
            Group::Id,
            b"id: a\nid: b\n\n",
            b"",
            None,
            Some(b"b"),
            None,
            false,
        ),
        interpretation(
            "NUL id is ignored",
            Group::Id,
            b"id: good\nid: ba\x00d\n\n",
            b"",
            None,
            Some(b"good"),
            None,
            false,
        ),
        interpretation(
            "NUL-only id has no value",
            Group::Id,
            b"id: ba\x00d\n\n",
            b"",
            None,
            None,
            None,
            false,
        ),
        interpretation(
            "digit retry parses",
            Group::Retry,
            b"retry: 500\n\n",
            b"",
            None,
            None,
            Some(500),
            false,
        ),
        interpretation(
            "empty retry is invalid",
            Group::Retry,
            b"retry: \n\n",
            b"",
            None,
            None,
            None,
            false,
        ),
        interpretation(
            "non-digit retry is invalid",
            Group::Retry,
            b"retry: 1a\n\n",
            b"",
            None,
            None,
            None,
            false,
        ),
        interpretation(
            "signed retry is invalid",
            Group::Retry,
            b"retry: +5\n\n",
            b"",
            None,
            None,
            None,
            false,
        ),
        interpretation(
            "leading zeros parse",
            Group::Retry,
            b"retry: 007\n\n",
            b"",
            None,
            None,
            Some(7),
            false,
        ),
        interpretation(
            "overflowing retry is invalid",
            Group::Retry,
            b"retry: 99999999999999999999999999\n\n",
            b"",
            None,
            None,
            None,
            false,
        ),
        interpretation(
            "invalid later retry keeps the earlier value",
            Group::Retry,
            b"retry: 1000\nretry: oops\n\n",
            b"",
            None,
            None,
            Some(1000),
            false,
        ),
    ]
}
