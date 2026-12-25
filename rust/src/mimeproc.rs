//! MIME parsing and filename sanitization. What the DLP scanner reads a message
//! with. Structure comes from [`crate::mimetree`] (the same parser the
//! quarantine rewrite uses, so DLP inspects exactly what recipients receive).
//! RFC 2047 header decoding and charset decoding are done here in linear time
//! ([`decode_header`], [`decode_text`]).

use base64::Engine;

use crate::mimetree::{self, Opaque, Part};

/// Maximum depth of message/rfc822 messages embedded in each other that is
/// unpacked for inspection; deeper ones are reported as uninspectable.
const MAX_EMBEDDED: usize = 8;

/// Longest raw Subject value decoded (its head).
pub const MAX_RAW_SUBJECT: usize = 8 * 1024;

/// An attachment extracted from a message.
#[derive(Clone, Debug)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    /// Declared charset (lowercase), if any.
    pub charset: Option<String>,
    pub data: Vec<u8>,
    /// A message saved as a file (fwd.eml) that [`parse`] has already
    /// unpacked: its parts are in the same [`Parsed`] (recursively), so
    /// callers read `data` as raw text only and must not parse it again
    /// (each enclosing level re-parsing it would cost ~2^depth).
    pub expanded: bool,
    /// `data` is a verbatim part of a raw reading the caller scans anyway
    /// (the raw message given to [`parse_with`] with `raw_scanned`, or an
    /// enclosing attachment's `data`): with `expanded`, it need not be read
    /// again, so each byte of nested messages is raw-scanned once.
    pub in_raw: bool,
}

/// A decoded text body (or text-like part) to inspect.
#[derive(Clone, Debug)]
pub struct TextPart {
    /// Where it was found, e.g. "본문" or "첨부 메일 본문".
    pub location: String,
    pub text: String,
    /// HTML markup (tags/entities must be normalized before matching).
    pub html: bool,
}

/// The pieces of a parsed message the DLP scanner and quarantine need.
#[derive(Clone, Debug, Default)]
pub struct Parsed {
    pub subject: String,
    /// Decoded text bodies and text-like leaves (JSON, XML, CSV, ...),
    /// including those of embedded message/rfc822 parts.
    pub text_parts: Vec<TextPart>,
    /// Named parts and nameless binary leaves.
    pub attachments: Vec<Attachment>,
    /// Parts that could not be inspected (with a reason).
    pub uninspectable: Vec<String>,
    /// Opaque encrypted parts.
    pub encrypted: Vec<String>,
    /// Parts not fully inspected because a limit was hit: ambiguous parts
    /// not read under every reading (interpretation budget or value cap),
    /// and parser limits (MIME depth, entity or header-field count,
    /// embedded-message depth). The policy escalates these to its strictest
    /// configured action (see [`crate::outbound::decide`]); each is also
    /// listed in `uninspectable`.
    pub incomplete: Vec<String>,
}

/// The first `max` bytes of `s` (snapped to a char boundary).
pub fn head_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// Decoded Subject of an entity (only its first [`MAX_RAW_SUBJECT`] bytes).
pub fn subject_of(p: &Part) -> String {
    decode_header(head_str(
        &p.header("subject").unwrap_or_default(),
        MAX_RAW_SUBJECT,
    ))
}

/// [`subject_of`] for inspection: also the charset-independent reading of
/// its encoded words when it differs (see [`add_reading`]), so a declared
/// charset cannot hide what a recipient's client may show.
fn scan_subject(p: &Part) -> String {
    let raw = p.header("subject").unwrap_or_default();
    let raw = head_str(&raw, MAX_RAW_SUBJECT);
    let mut s = decode_header(raw);
    if raw.contains("=?") {
        add_reading(&mut s, decode_header_with(raw, |_, b| charset_free(b)));
        add_reading(&mut s, decode_header_plain(raw));
    }
    s
}

/// Parses a raw message, decoding headers/bodies and collecting the subject,
/// every text-like leaf and every other leaf as an attachment. Every leaf ends
/// up in exactly one of `text_parts`, `attachments`, `uninspectable` or
/// `encrypted`. Never fails (kept as a Result for API stability).
pub fn parse(raw: &[u8]) -> Result<Parsed, String> {
    parse_with(raw, false)
}

/// [`parse`] for a caller that also scans `raw` itself as text
/// (`raw_scanned`): attachments found verbatim in it are marked
/// [`Attachment::in_raw`].
pub fn parse_with(raw: &[u8], raw_scanned: bool) -> Result<Parsed, String> {
    let root = mimetree::parse(raw);
    let mut out = Parsed {
        subject: scan_subject(&root),
        ..Default::default()
    };
    // uuencoded files share the per-message entity budget (and the
    // attachment cap) with MIME entities, as in quarantine extraction.
    let mut b = Budget {
        uu: mimetree::MAX_ATTACHMENTS,
        variants: MAX_INTERPRETATIONS,
        bytes: raw
            .len()
            .saturating_mul(2)
            .clamp(MIN_INTERPRETATION_BYTES, MAX_INTERPRETATION_BYTES),
    };
    walk(&root, 0, raw_scanned, "", &mut out, &mut b);
    Ok(out)
}

fn opaque_reason(o: Opaque) -> String {
    match o {
        Opaque::Depth => format!(
            "MIME 중첩이 {}단계를 초과하여 검사할 수 없는 파트",
            mimetree::MAX_DEPTH
        ),
        Opaque::Parts => format!(
            "MIME 파트 수가 {}개를 초과하여 나머지를 검사할 수 없음",
            mimetree::MAX_PARTS
        ),
        Opaque::Ambiguous => "Content-* 헤더가 중복·충돌하여 해석이 모호한 파트".into(),
        Opaque::Headers => format!(
            "헤더 필드가 {}개를 초과하여 검사할 수 없는 파트",
            mimetree::MAX_FIELDS
        ),
    }
}

/// Per-message budgets of [`walk`].
struct Budget {
    /// uuencoded files (shared with MIME entities).
    uu: usize,
    /// Optional interpretations of ambiguous entities left to inspect.
    variants: usize,
    /// Body bytes re-read for interpretations of ambiguous entities (all of
    /// them, nested ones included) left.
    bytes: usize,
}

/// Optional interpretations (beyond each entity's first-value and
/// last-value readings) of ambiguous entities inspected per message.
const MAX_INTERPRETATIONS: usize = 64;
/// Distinct values of one Content-* field tried per ambiguous entity (the
/// first ones and always the last one).
const MAX_FIELD_VALUES: usize = 4;
/// Interpretation bytes per message: twice the message, within these bounds.
const MIN_INTERPRETATION_BYTES: usize = 1 << 20;
const MAX_INTERPRETATION_BYTES: usize = 64 << 20;

/// Inspects an entity with conflicting Content-* fields under combinations
/// of their values (as different clients would read it), so e.g.
/// "CTE: 7bit" followed by "CTE: base64" cannot hide base64 content. The
/// entity stays uninspectable; this only adds what each reading shows.
///
/// The first-value and last-value readings (what parsers taking the first
/// or the last field see) are always tried; other combinations only while
/// the per-message variant budget lasts. Every reading is charged to the
/// per-message byte budget. Whenever a reading is left out (value cap,
/// variant or byte budget), the entity is recorded in `out.incomplete`, so
/// the policy escalates instead of the content going unscanned.
fn walk_interpretations(
    part: &Part,
    msg_depth: usize,
    in_raw: bool,
    prefix: &str,
    out: &mut Parsed,
    b: &mut Budget,
) {
    let mut truncated = false;
    let mut values = |name: &str| -> Vec<Option<String>> {
        let all = part.headers(name);
        // Charged before the work: reading every instance costs its bytes;
        // without budget only the first and last instances are read.
        let cost: usize = all.iter().map(|v| v.len() + 1).sum();
        let mut v = if b.bytes >= cost {
            b.bytes -= cost;
            field_readings(name, &all)
        } else {
            truncated = true;
            let ends: Vec<String> = all.first().into_iter().chain(all.last()).cloned().collect();
            field_readings(name, &ends)
        };
        if v.len() > MAX_FIELD_VALUES {
            // The first ones and the last one.
            truncated = true;
            let last = v.pop();
            v.truncate(MAX_FIELD_VALUES - 1);
            v.extend(last);
        }
        if v.is_empty() {
            vec![None]
        } else {
            v.into_iter().map(Some).collect()
        }
    };
    let (cts, ctes, cds) = (
        values("content-type"),
        values("content-transfer-encoding"),
        values("content-disposition"),
    );
    // First-value and last-value readings first, then the rest.
    let last = (cts.len() - 1, ctes.len() - 1, cds.len() - 1);
    let mut combos = vec![(0, 0, 0)];
    if last != (0, 0, 0) {
        combos.push(last);
    }
    for i in 0..cts.len() {
        for j in 0..ctes.len() {
            for k in 0..cds.len() {
                if (i, j, k) != (0, 0, 0) && (i, j, k) != last {
                    combos.push((i, j, k));
                }
            }
        }
    }
    let cost = part.raw_body().len().max(1);
    for (n, &(i, j, k)) in combos.iter().enumerate() {
        let required = n < 2;
        if (!required && b.variants == 0) || b.bytes < cost {
            truncated = true;
            break;
        }
        if !required {
            b.variants -= 1;
        }
        b.bytes -= cost;
        let (ct, cte, cd) = (&cts[i], &ctes[j], &cds[k]);
        let mut raw = Vec::new();
        for (h, v) in [
            ("Content-Type", ct),
            ("Content-Transfer-Encoding", cte),
            ("Content-Disposition", cd),
        ] {
            if let Some(v) = v {
                raw.extend_from_slice(format!("{h}: {v}\r\n").as_bytes());
            }
        }
        let head = raw.len();
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(part.raw_body());
        let mut p = mimetree::parse(&raw);
        if p.opaque() == Some(Opaque::Ambiguous) {
            // Still ambiguous although every value is a de-duplicated
            // reading (e.g. too many parameters): read the body as one text
            // leaf under this transfer encoding, and record that this
            // reading is not a full inspection.
            truncated = true;
            let mut leaf = Vec::new();
            if let Some(v) = cte {
                leaf.extend_from_slice(format!("Content-Transfer-Encoding: {v}\r\n").as_bytes());
            }
            leaf.extend_from_slice(&raw[head..]);
            p = mimetree::parse(&leaf);
        }
        // The body is still the original bytes (only the Content-* fields
        // are rebuilt): as verbatim in the raw reading as before.
        walk(
            &p,
            msg_depth,
            in_raw,
            &format!("{prefix}(해석 {}) ", n + 1),
            out,
            b,
        );
    }
    if truncated {
        let why = format!("{prefix}모호한 파트의 해석 수 한도 초과 (일부 해석 미검사)");
        out.uninspectable.push(why.clone());
        out.incomplete.push(why);
    }
}

/// The distinct readings of the instances `vals` of Content-* field `name`,
/// in order: each value once per parameter reading ([`param_readings`]),
/// de-duplicated on what the reading means for inspection (media type and
/// the parameters that steer parsing / naming; the disposition type and
/// names; the transfer encoding), so instances differing only in an
/// ignored parameter cost one reading. Linear in the number of fields.
fn field_readings(name: &str, vals: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for v in vals {
        for r in param_readings(v) {
            if seen.insert(effective_key(name, &r)) {
                out.push(r);
            }
        }
    }
    out
}

/// What a Content-* field value means for inspection: the (lowercased)
/// media / disposition type, the raw segments of the parameters that steer
/// parsing or naming (any RFC 2231 form included) and every segment that is
/// not a `key=value` parameter. Conservative: values that could be read
/// differently never share a key. Computed without parsing.
fn effective_key(name: &str, v: &str) -> String {
    if name == "content-transfer-encoding" {
        return mimetree::cte_token(v);
    }
    const STEERING: [&str; 6] = [
        "boundary",
        "charset",
        "name",
        "filename",
        "protocol",
        "smime-type",
    ];
    let mut segs = v.split(';');
    let mut key = segs.next().unwrap_or("").trim().to_ascii_lowercase();
    let mut kept: Vec<&str> = segs
        .filter(|seg| match param_key(seg) {
            Some(k) => STEERING.contains(&k.split('*').next().unwrap_or("")),
            None => !seg.trim().is_empty(),
        })
        .map(str::trim)
        .collect();
    kept.sort_unstable();
    for k in kept {
        key.push(';');
        key.push_str(k);
    }
    key
}

/// A parameter segment's name as the ambiguity check compares it
/// (whitespace and quotes removed, lowercased); None without a '='.
fn param_key(seg: &str) -> Option<String> {
    let (k, _) = seg.split_once('=')?;
    Some(
        k.chars()
            .filter(|c| !c.is_whitespace() && *c != '"')
            .collect::<String>()
            .to_ascii_lowercase(),
    )
}

/// Readings of one Content-* field value with duplicated parameters: the
/// value itself when every parameter appears once; otherwise one reading
/// keeping the first instance of each duplicated parameter (and the plain
/// form of an RFC 2231 plain/starred pair) and one keeping the last
/// instance (and the starred form) — what parsers taking the first or the
/// last instance see. Parameters are split as the ambiguity check splits
/// them, so neither reading is ambiguous for that reason.
fn param_readings(v: &str) -> Vec<String> {
    let segs: Vec<&str> = v.split(';').collect();
    let keys: Vec<Option<String>> = segs.iter().skip(1).map(|s| param_key(s)).collect();
    let plain: std::collections::HashSet<&str> = keys
        .iter()
        .flatten()
        .filter(|k| !k.contains('*'))
        .map(|k| k.as_str())
        .collect();
    let base = |k: &str| k.split('*').next().unwrap_or("").to_string();
    let starred: std::collections::HashSet<String> = keys
        .iter()
        .flatten()
        .filter(|k| k.contains('*') && plain.contains(base(k).as_str()))
        .map(|k| base(k))
        .collect();
    let mut counts = std::collections::HashMap::new();
    for k in keys.iter().flatten() {
        *counts.entry(k.as_str()).or_insert(0usize) += 1;
    }
    if starred.is_empty() && counts.values().all(|&n| n == 1) {
        return vec![v.to_string()];
    }
    let reading = |last: bool| -> String {
        let mut used = std::collections::HashSet::new();
        let mut kept: Vec<&str> = Vec::new();
        let order: Vec<usize> = if last {
            (0..keys.len()).rev().collect()
        } else {
            (0..keys.len()).collect()
        };
        for i in order {
            if let Some(k) = &keys[i] {
                let is_star = k.contains('*');
                let b = base(k);
                // RFC 2231 pair: plain form in the first reading, starred
                // in the last.
                if starred.contains(&b) && is_star != last {
                    continue;
                }
                if !used.insert(k.clone()) {
                    continue;
                }
            }
            kept.push(segs[i + 1]);
        }
        if last {
            kept.reverse();
        }
        std::iter::once(segs[0])
            .chain(kept)
            .collect::<Vec<_>>()
            .join(";")
    };
    let (a, b) = (reading(false), reading(true));
    if a == b {
        vec![a]
    } else {
        vec![a, b]
    }
}

/// `in_raw`: `part`'s bytes are verbatim in a raw reading the caller scans
/// (see [`Attachment::in_raw`]).
fn walk(
    part: &Part,
    msg_depth: usize,
    in_raw: bool,
    prefix: &str,
    out: &mut Parsed,
    b: &mut Budget,
) {
    let (mt, params) = part.media_type();
    if let Some(o) = part.opaque() {
        let why = format!("{prefix}{}", opaque_reason(o));
        out.uninspectable.push(why.clone());
        if o == Opaque::Ambiguous {
            walk_interpretations(part, msg_depth, in_raw, prefix, out, b);
        } else {
            // A parser limit (depth, entity or field count) left the content
            // unread: not a full inspection.
            out.incomplete.push(why);
        }
        return;
    }
    if mimetree::is_opaque_encrypted(part) {
        out.encrypted.push(format!("{prefix}암호화된 파트 ({mt})"));
        return;
    }
    if part.is_multipart() {
        for (i, sub) in part.children().iter().enumerate() {
            // The PGP/MIME control part is protocol data, not content.
            if mimetree::is_pgp_control_part(part, i) {
                continue;
            }
            // A detached signature stays in the relayed message, so it is
            // still text-scanned (it can carry free-form data), but it is
            // never reported as uninspectable.
            if mimetree::is_detached_signature(part, i) {
                out.text_parts.push(TextPart {
                    location: format!("{prefix}서명 파트"),
                    text: mimetree::signature_text(sub),
                    html: false,
                });
                continue;
            }
            walk(sub, msg_depth, in_raw, prefix, out, b);
        }
        return;
    }
    if mt == "message/rfc822" || mt == "message/global" {
        let data = part.decode_body();
        let verbatim = in_raw && data == part.raw_body();
        embedded(&data, msg_depth, verbatim, prefix, out, b);
        return;
    }
    let charset = params
        .get("charset")
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty());
    // A part with a filename (or an "attachment" disposition) is an attachment.
    let (disp, _) = part.disposition();
    let mut raw_name = part.filename();
    if raw_name.trim().is_empty() {
        // uuencode as the transfer encoding: the begin line names the file
        // (and clients show it as one).
        raw_name = part.uu_names().into_iter().next().unwrap_or_default();
    }
    if disp == "attachment" || !raw_name.is_empty() || part.is_uuencoded_cte() {
        let mut name = sanitize_filename(&raw_name);
        if name.is_empty() {
            name = "attachment".into();
        }
        let data = part.decode_body();
        let expanded = looks_like_message(&name, &data);
        if expanded {
            // A message saved as a file (fwd.eml) under another declared
            // type: also read as the message a mail client would show, so
            // base64/quoted-printable inner parts are decoded. The raw
            // reading below stays (a viewer may show it as plain text);
            // the inner message's bytes are verbatim in it.
            embedded(&data, msg_depth, true, prefix, out, b);
        }
        if is_text_like(&mt) && !part.is_uuencoded_cte() {
            // Files embedded in a text file, as in a text body.
            let label = format!("{prefix}{name} > ");
            encoded_in_text(&mimetree::text_views(part), &label, &label, out, b);
        }
        let in_raw = in_raw && data == part.raw_body();
        out.attachments.push(Attachment {
            filename: format!("{prefix}{name}"),
            content_type: mt,
            charset,
            data,
            expanded,
            in_raw,
        });
        return;
    }
    if is_text_like(&mt) {
        let body = part.decode_body();
        if mt == "text/plain" {
            // In every reading of the body: decoded, raw (an untyped part's
            // lines as Thunderbird scans them) and in its charset.
            encoded_in_text(
                &mimetree::text_views(part),
                &format!("{prefix}본문 내장 첨부 "),
                prefix,
                out,
                b,
            );
        }
        let mut text = match decode_text(&body, charset.as_deref()) {
            Decoded::Text(t) => t,
            // A charset encoding_rs does not know (UTF-7): what the
            // label says, then the heuristic text.
            Decoded::UnknownCharset(t) | Decoded::Lossy(t) => part.text().unwrap_or(t),
        };
        text = all_readings(text, &body, charset.as_deref());
        if part.is_untyped() && part.raw_body() != body.as_slice() {
            // No Content-Type: Thunderbird shows the raw lines, whatever
            // the transfer encoding says.
            add_reading(
                &mut text,
                all_readings(String::new(), part.raw_body(), None),
            );
        }
        if mt == "text/plain" && is_flowed(&params) {
            // RFC 3676: clients join soft-broken lines (and with delsp=yes
            // drop the space), so a value split across lines is one there.
            let delsp = params
                .get("delsp")
                .is_some_and(|d| d.trim().eq_ignore_ascii_case("yes"));
            let joined = unflow(&text, delsp);
            add_reading(&mut text, joined);
        }
        out.text_parts.push(TextPart {
            location: format!("{prefix}본문"),
            text,
            html: mt == "text/html" || mt == "application/xhtml+xml",
        });
        return;
    }
    // Nameless non-text leaf (application/octet-stream, image/*, ...): goes
    // down the attachment path so it is scanned or reported, never skipped.
    let data = part.decode_body();
    let expanded = looks_like_message("", &data);
    if expanded {
        embedded(&data, msg_depth, true, prefix, out, b);
    }
    let in_raw = in_raw && data == part.raw_body();
    out.attachments.push(Attachment {
        filename: format!("{prefix}(이름 없는 {mt} 파트)"),
        content_type: mt,
        charset,
        data,
        expanded,
        in_raw,
    });
}

/// Size from which a decoded uuencode / yEnc block that is not text is
/// inspected as a file (and may be reported as uninspectable); anything
/// shorter, or text, is scanned as text.
const MIN_ENCODED_FILE_BYTES: usize = 16;

/// A decoded embedded block to scan as text: shorter than
/// [`MIN_ENCODED_FILE_BYTES`] (a prose "begin" line decodes to a few junk
/// bytes), or text (no NUL and mostly printable in the first 8 KiB).
fn decoded_is_text(d: &[u8]) -> bool {
    if d.len() < MIN_ENCODED_FILE_BYTES {
        return true;
    }
    let head = &d[..d.len().min(8192)];
    if head.contains(&0) {
        return false;
    }
    let printable = head
        .iter()
        .filter(|&&c| c >= 0x20 || matches!(c, b'\n' | b'\r' | b'\t'))
        .count();
    printable * 100 / head.len() > 95
}

/// The files embedded in a text/plain body, as recipients' clients show
/// them: every uuencode / yEnc block in any of the body's readings `views`
/// (each block once) decoded as leniently as Thunderbird decodes it,
/// within the per-message budget. Text (or a few bytes) is scanned as
/// text. Anything else is inspected as an attachment when the block is in
/// its format ([`mimetree::EncodedBlock::well_formed`]: e.g. uuencode whose
/// lines have their announced lengths, closed by "`" or "end"), and scanned
/// as text otherwise (prose after a "begin 1400 sharp" line is no file); a
/// well-formed BinHex block, not decoded, is uninspectable. The text
/// itself is scanned as it is by the caller.
/// Text copies are located at `text_label` + name, attachments named
/// `att_label` + name (`att_label` also prefixes the problems reported).
fn encoded_in_text(
    views: &[Vec<u8>],
    text_label: &str,
    att_label: &str,
    out: &mut Parsed,
    b: &mut Budget,
) {
    use std::hash::BuildHasher;
    let prefix = att_label;
    let hasher = std::collections::hash_map::RandomState::new();
    let mut seen = std::collections::HashSet::new();
    for body in views {
        // Blocks already found in an earlier reading come again here and do
        // not count against the budget: the bound covers them, and a new
        // block beyond the budget is an overflow too.
        let (all, more) = mimetree::encoded_blocks(body, b.uu.saturating_add(seen.len()));
        let mut found = Vec::new();
        let mut blocks = Vec::new();
        let mut more = more;
        for blk in all {
            let h = hasher.hash_one((blk.kind as u8, &blk.name, &blk.data));
            if seen.contains(&h) {
                // Already found in an earlier reading.
                continue;
            }
            if blocks.len() >= b.uu {
                // Where it starts is not known: the whole reading goes.
                more = Some(0);
                break;
            }
            found.push(h);
            blocks.push(blk);
        }
        if let Some(off) = more {
            out.uninspectable.push(format!(
                "{prefix}uuencode 파일이 {}개를 초과하여 나머지를 검사할 수 없음",
                mimetree::MAX_ATTACHMENTS
            ));
            out.attachments.push(Attachment {
                filename: format!("{prefix}{}", mimetree::OVERFLOW_NAME),
                content_type: "application/octet-stream".into(),
                charset: None,
                data: body[off..].to_vec(),
                expanded: false,
                in_raw: false,
            });
        }
        for blk in blocks {
            b.uu = b.uu.saturating_sub(1);
            if blk.kind == mimetree::EncodedKind::BinHex {
                if blk.well_formed {
                    out.uninspectable.push(format!(
                        "{prefix}BinHex로 인코딩된 파일이 포함되어 검사할 수 없음"
                    ));
                }
                continue;
            }
            let mut name = sanitize_filename(&blk.name);
            if name.is_empty() {
                name = "attachment".into();
            }
            if !blk.well_formed || decoded_is_text(&blk.data) {
                let (Decoded::Text(t) | Decoded::UnknownCharset(t) | Decoded::Lossy(t)) =
                    decode_text(&blk.data, None);
                out.text_parts.push(TextPart {
                    location: format!("{text_label}{name}"),
                    text: all_readings(t, &blk.data, None),
                    html: false,
                });
                continue;
            }
            out.attachments.push(Attachment {
                filename: format!("{prefix}{name}"),
                content_type: "application/octet-stream".into(),
                charset: None,
                data: blk.data,
                expanded: false,
                in_raw: false,
            });
        }
        seen.extend(found);
        if more.is_some() {
            break;
        }
    }
}

/// The parameters declare RFC 3676 `format=flowed`.
fn is_flowed(params: &std::collections::BTreeMap<String, String>) -> bool {
    params
        .get("format")
        .is_some_and(|f| f.trim().trim_matches('"').eq_ignore_ascii_case("flowed"))
}

/// The RFC 3676 reading of format=flowed text: space-stuffing removed and
/// each flowed line (ending in a space, other than the "-- " signature
/// separator) joined with the next one of the same quote depth, its
/// trailing space dropped when `delsp`. Quote markers are dropped. Linear.
pub fn unflow(text: &str, delsp: bool) -> String {
    let mut out = String::with_capacity(text.len());
    // Quote depth of the paragraph being joined (None: none open).
    let mut open: Option<usize> = None;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let depth = line.bytes().take_while(|&c| c == b'>').count();
        let mut l = &line[depth..];
        l = l.strip_prefix(' ').unwrap_or(l);
        if let Some(d) = open {
            if d != depth {
                out.push('\n'); // a quote-depth change ends the paragraph
            }
        }
        let flowed = l.ends_with(' ') && l != "-- ";
        if flowed {
            out.push_str(if delsp { &l[..l.len() - 1] } else { l });
            open = Some(depth);
        } else {
            out.push_str(l);
            out.push('\n');
            open = None;
        }
    }
    out
}

/// An embedded message (message/rfc822 body, or a file that is one): its
/// Subject and every part, at most [`MAX_EMBEDDED`] messages deep.
fn embedded(
    data: &[u8],
    msg_depth: usize,
    in_raw: bool,
    prefix: &str,
    out: &mut Parsed,
    b: &mut Budget,
) {
    if msg_depth >= MAX_EMBEDDED {
        let why = format!("{prefix}첨부 메일 중첩이 너무 깊어 검사할 수 없음");
        out.uninspectable.push(why.clone());
        out.incomplete.push(why);
        return;
    }
    let inner = mimetree::parse(data);
    let p = format!("{prefix}첨부 메일 ");
    let subject = scan_subject(&inner);
    if !subject.is_empty() {
        out.text_parts.push(TextPart {
            location: format!("{p}제목"),
            text: subject,
            html: false,
        });
    }
    walk(&inner, msg_depth + 1, in_raw, &p, out, b);
}

/// Header names that mark the start of an RFC 5322 message.
const MESSAGE_FIELDS: &[&str] = &[
    "mime-version",
    "content-type",
    "from",
    "received",
    "subject",
];

/// Reports whether a file is (most likely) an RFC 5322 message, whatever
/// type it was declared as: it starts with a header block (well-formed
/// `Name: value` lines, folding allowed) ended by a blank line within its
/// first 64 KiB. A file named `*.eml` needs any such header block; others
/// need one of [`MESSAGE_FIELDS`] among the fields.
pub fn looks_like_message(name: &str, data: &[u8]) -> bool {
    let eml = name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".eml");
    let head = &data[..data.len().min(64 << 10)];
    let mut fields = 0usize;
    let mut known = false;
    let mut lines = head.split(|&c| c == b'\n').peekable();
    while let Some(line) = lines.next() {
        if lines.peek().is_none() {
            return false; // no end of the header block within the head
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            return fields > 0 && (eml || known);
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if fields == 0 {
                return false;
            }
            continue;
        }
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            return false;
        };
        let field = &line[..colon];
        if field.is_empty() || !field.iter().all(|c| c.is_ascii_graphic()) {
            return false;
        }
        fields += 1;
        let field = String::from_utf8_lossy(field).to_ascii_lowercase();
        known |= MESSAGE_FIELDS.contains(&field.as_str());
    }
    false
}

/// Media types whose content is text and is scanned as such.
pub fn is_text_like(mt: &str) -> bool {
    if mt.starts_with("text/") || mt.starts_with("multipart/") {
        return true; // a multipart without a usable boundary: scan the raw body
    }
    if mt.starts_with("message/") {
        return !matches!(mt, "message/partial" | "message/external-body");
    }
    if mt.ends_with("+json") || mt.ends_with("+xml") {
        return true;
    }
    matches!(
        mt,
        "application/json"
            | "application/xml"
            | "application/csv"
            | "application/x-csv"
            | "application/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "application/yaml"
            | "application/x-yaml"
            | "application/x-sh"
            | "application/sql"
            | "application/x-sql"
            | "application/rtf"
            | "application/x-www-form-urlencoded"
            | "application/x-ndjson"
    )
}

/// Result of [`decode_text`].
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded {
    /// Decoded with confidence (BOM, declared charset, valid UTF-8, UTF-16
    /// by NUL density, or error-free EUC-KR/CP949).
    Text(String),
    /// The declared charset is unknown; best-effort heuristic text.
    UnknownCharset(String),
    /// Last resort: lossy UTF-8 with NULs removed (likely binary).
    Lossy(String),
}

impl Decoded {
    pub fn into_string(self) -> String {
        match self {
            Decoded::Text(s) | Decoded::UnknownCharset(s) | Decoded::Lossy(s) => s,
        }
    }
}

/// Decodes text content: a BOM (UTF-8, UTF-16LE/BE) wins, then the declared
/// charset, then valid UTF-8, UTF-16 detected by NUL density, EUC-KR/CP949,
/// and finally lossy UTF-8 with NULs stripped.
///
/// A declared charset is not trusted when its reading would hide the text:
/// WHATWG "replacement" labels (ISO-2022-KR/CN, HZ-GB-2312, which decode
/// any data to one U+FFFD) are treated as unknown, UTF-16LE/BE declared on
/// valid UTF-8 (ASCII) data without a BOM or UTF-16 NUL pattern is
/// ignored, and a declared decode that is mostly U+FFFD
/// ([`mostly_replacement`]) falls back to the heuristics. Declared UTF-8
/// that is valid UTF-8 is taken as such, whatever NULs pad it. Inspection
/// also reads the charset-independent and plain texts ([`decode_text_all`]).
pub fn decode_text(data: &[u8], charset: Option<&str>) -> Decoded {
    decode_text_with(data, charset, true)
}

/// Charset labels mail clients send that the WHATWG label list
/// (encoding_rs) lacks, with the label of the encoding they mean.
const CHARSET_ALIASES: [(&str, &str); 38] = [
    ("cp949", "euc-kr"),
    ("ms949", "euc-kr"),
    ("x-windows-949", "euc-kr"),
    ("uhc", "euc-kr"),
    ("cp932", "shift_jis"),
    ("ms932", "shift_jis"),
    ("cp936", "gbk"),
    ("euc-cn", "gbk"),
    ("cp950", "big5"),
    ("cp874", "windows-874"),
    ("latin-1", "windows-1252"),
    ("x-cp949", "euc-kr"),
    ("ks_c_5601", "euc-kr"),
    // Names Java uses.
    ("euc_kr", "euc-kr"),
    ("ms936", "gbk"),
    ("euc_cn", "gbk"),
    ("ms950", "big5"),
    ("x-windows-950", "big5"),
    ("ms950_hkscs", "big5"),
    ("ms874", "windows-874"),
    ("x-windows-874", "windows-874"),
    ("tis620", "windows-874"),
    ("euc_jp", "euc-jp"),
    ("iso2022jp", "iso-2022-jp"),
    ("koi8_r", "koi8-r"),
    ("koi8_u", "koi8-u"),
    ("iso8859_1", "windows-1252"),
    ("iso8859_2", "iso-8859-2"),
    ("iso8859_3", "iso-8859-3"),
    ("iso8859_4", "iso-8859-4"),
    ("iso8859_5", "iso-8859-5"),
    ("iso8859_6", "iso-8859-6"),
    ("iso8859_7", "iso-8859-7"),
    ("iso8859_8", "iso-8859-8"),
    ("iso8859_9", "windows-1254"),
    ("iso8859_13", "iso-8859-13"),
    ("iso8859_15", "iso-8859-15"),
    ("sjis", "shift_jis"),
];

/// A charset label (surrounding quotes and whitespace removed) with the
/// [`CHARSET_ALIASES`] resolved to a label encoding_rs knows; any other
/// label is returned trimmed, as it is.
pub(crate) fn charset_label(label: &str) -> String {
    let l = label.trim().trim_matches(['"', '\'']).trim();
    CHARSET_ALIASES
        .iter()
        .find(|(a, _)| l.eq_ignore_ascii_case(a))
        .map_or_else(|| l.to_string(), |(_, to)| (*to).to_string())
}

/// The encoding a charset label names ([`charset_label`] aliases included);
/// None for a label encoding_rs does not know.
pub(crate) fn charset_encoding(label: &str) -> Option<&'static encoding_rs::Encoding> {
    encoding_rs::Encoding::for_label(charset_label(label).as_bytes())
}

/// [`decode_text`]; `bom`: whether a byte-order mark overrides the declared
/// charset (bodies and files). Header values (encoded words, RFC 2231
/// parameters) are decoded with `bom` false: per their declared charset, an
/// unknown one heuristically, never steered by leading bytes.
fn decode_text_with(data: &[u8], charset: Option<&str>, bom: bool) -> Decoded {
    use encoding_rs::{Encoding, REPLACEMENT, UTF_16BE, UTF_16LE, UTF_8};
    if bom {
        if let Some((enc, n)) = Encoding::for_bom(data) {
            return Decoded::Text(enc.decode_without_bom_handling(&data[n..]).0.into_owned());
        }
    }
    let mut unknown = false;
    if let Some(cs) = charset {
        let cs = charset_label(cs).to_ascii_lowercase();
        let ascii = matches!(
            cs.as_str(),
            "us-ascii" | "ascii" | "us_ascii" | "ansi_x3.4-1968"
        );
        if cs == "utf-16" {
            // The bare "utf-16" label is defined by its BOM (RFC 2781), so
            // honour one here even for header values.
            if let Some((enc, n)) = Encoding::for_bom(data) {
                if enc == UTF_16BE || enc == UTF_16LE {
                    return Decoded::Text(
                        enc.decode_without_bom_handling(&data[n..]).0.into_owned(),
                    );
                }
            }
            if let Some(enc) = utf16_guess(data) {
                return Decoded::Text(enc.decode_without_bom_handling(data).0.into_owned());
            }
        } else if !ascii {
            match charset_encoding(&cs) {
                // Declared UTF-8 that is: NULs (UTF-16-like padding) do not
                // turn it into UTF-16.
                Some(enc) if enc == UTF_8 => {
                    if let Ok(s) = std::str::from_utf8(data) {
                        return Decoded::Text(s.to_string());
                    }
                    // Declared UTF-8 that is not: the heuristics.
                }
                // Any data decodes to one U+FFFD: the charset says nothing.
                Some(enc) if enc == REPLACEMENT => unknown = true,
                // ASCII/UTF-8 text declared UTF-16 (CJK garbage when
                // decoded so; a viewer shows the bytes).
                Some(enc)
                    if (enc == UTF_16LE || enc == UTF_16BE)
                        && utf16_guess(data).is_none()
                        && std::str::from_utf8(data).is_ok() => {}
                Some(enc) => {
                    let (t, had_errors) = enc.decode_without_bom_handling(data);
                    if (!had_errors || utf16_guess(data).is_none()) && !mostly_replacement(&t) {
                        return Decoded::Text(t.into_owned());
                    }
                }
                None => unknown = true,
            }
        }
    }
    match heuristic_text(data) {
        Decoded::Text(t) | Decoded::UnknownCharset(t) | Decoded::Lossy(t) if unknown => {
            Decoded::UnknownCharset(t)
        }
        d => d,
    }
}

/// More than a tenth of the characters of `t` are U+FFFD: a declared
/// charset that does not fit the data.
fn mostly_replacement(t: &str) -> bool {
    let (mut n, mut bad) = (0usize, 0usize);
    for c in t.chars() {
        n += 1;
        bad += usize::from(c == '\u{FFFD}');
    }
    bad * 10 > n
}

/// The charset-independent reading of text bytes: BOM, valid UTF-8, UTF-16
/// by NUL density, EUC-KR/CP949, else lossy UTF-8 ([`decode_text`] with no
/// declared charset). What many viewers (spreadsheets, editors) show
/// whatever the MIME charset says.
pub fn charset_free(data: &[u8]) -> String {
    decode_text(data, None).into_string()
}

/// The plain reading of text bytes, steered by nothing in them (no BOM, no
/// declared charset, no UTF-16 guess): lossy UTF-8 of the bytes with NUL
/// bytes removed. What a viewer showing the bytes as they are displays,
/// so leading BOM bytes or NUL padding cannot turn the text into UTF-16
/// garbage for inspection. Linear.
pub fn plain_text(data: &[u8]) -> String {
    plain_bytes(data).0
}

/// [`plain_text`] and the NUL-stripped bytes it was read from (borrowed when
/// there is no NUL).
fn plain_bytes(data: &[u8]) -> (String, std::borrow::Cow<'_, [u8]>) {
    let b: std::borrow::Cow<[u8]> = if data.contains(&0) {
        std::borrow::Cow::Owned(data.iter().copied().filter(|&c| c != 0).collect())
    } else {
        std::borrow::Cow::Borrowed(data)
    };
    (String::from_utf8_lossy(&b).into_owned(), b)
}

/// Adds the plain readings of `data` to `text` ([`add_reading`]): its
/// [`plain_text`] and, when the NUL-stripped bytes are not valid UTF-8, their
/// CP949 (EUC-KR) reading, so Korean keywords next to a value survive a
/// hiding BOM, charset or NUL padding too.
pub fn add_plain_readings(text: &mut String, data: &[u8]) {
    let (plain, b) = plain_bytes(data);
    let utf8 = std::str::from_utf8(&b).is_ok();
    if !utf8 {
        let cp949 = encoding_rs::EUC_KR.decode_without_bom_handling(&b).0;
        if cp949 != plain {
            add_reading(text, cp949.into_owned());
        }
    }
    add_reading(text, plain);
}

/// Appends `other` (another reading of the same bytes, e.g. its
/// [`charset_free`] text) to `text` on a new line when it differs, so
/// inspection covers both. Both readings stay in one location, where a
/// match is counted once however many readings hold it.
pub fn add_reading(text: &mut String, other: String) {
    if other != *text && !text.contains(other.as_str()) {
        text.push('\n');
        text.push_str(&other);
    }
}

/// Every reading of text bytes the DLP inspects, in one string: the declared
/// reading (`primary`), the [`charset_free`] one when a charset is declared
/// (and, when a byte-order mark steered the declared reading, the one the
/// label alone gives), and the plain ones ([`add_plain_readings`]).
pub fn all_readings(mut primary: String, data: &[u8], charset: Option<&str>) -> String {
    if let Some(cs) = charset {
        add_reading(&mut primary, charset_free(data));
        if encoding_rs::Encoding::for_bom(data).is_some() {
            // The BOM steered the declared reading: what a client that
            // follows the label instead shows.
            add_reading(
                &mut primary,
                decode_text_with(data, Some(cs), false).into_string(),
            );
        }
    }
    add_plain_readings(&mut primary, data);
    primary
}

/// [`decode_text`] for inspection: every reading of the bytes
/// ([`all_readings`]); the variant is that of the declared reading.
pub fn decode_text_all(data: &[u8], charset: Option<&str>) -> Decoded {
    let add = |t: String| all_readings(t, data, charset);
    match decode_text(data, charset) {
        Decoded::Text(t) => Decoded::Text(add(t)),
        Decoded::UnknownCharset(t) => Decoded::UnknownCharset(add(t)),
        Decoded::Lossy(t) => Decoded::Lossy(add(t)),
    }
}

/// Undeclared charset: valid UTF-8, UTF-16 by NUL density, EUC-KR/CP949,
/// else lossy UTF-8 without NULs.
fn heuristic_text(data: &[u8]) -> Decoded {
    let utf16 = utf16_guess(data);
    if let (Ok(s), None) = (std::str::from_utf8(data), utf16) {
        return Decoded::Text(s.to_string());
    }
    if let Some(enc) = utf16 {
        return Decoded::Text(enc.decode_without_bom_handling(data).0.into_owned());
    }
    let (t, had_errors) = encoding_rs::EUC_KR.decode_without_bom_handling(data);
    if !had_errors {
        return Decoded::Text(t.into_owned());
    }
    Decoded::Lossy(
        String::from_utf8_lossy(data)
            .chars()
            .filter(|&c| c != '\0')
            .collect(),
    )
}

/// UTF-16 without a BOM, recognized by NULs concentrated on odd (LE) or even
/// (BE) byte positions of the first 64 KiB.
pub(crate) fn utf16_guess(data: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    let s = &data[..data.len().min(64 * 1024)];
    if s.len() < 4 {
        return None;
    }
    let (mut even, mut odd) = (0usize, 0usize);
    for (i, &b) in s.iter().enumerate() {
        if b == 0 {
            if i % 2 == 0 {
                even += 1;
            } else {
                odd += 1;
            }
        }
    }
    let half = s.len() / 2;
    if odd * 10 >= half * 3 && even * 10 < half {
        Some(encoding_rs::UTF_16LE)
    } else if even * 10 >= half * 3 && odd * 10 < half {
        Some(encoding_rs::UTF_16BE)
    } else {
        None
    }
}

/// The text of raw header bytes (a field's value, a file name on a "begin"
/// line): the one place where raw 8-bit bytes in them, which have no declared
/// charset, become text. UTF-8 when they are; else CP949 (EUC-KR), what
/// Korean mailers and groupware send raw, unless the bytes are damaged UTF-8
/// or fit CP949 no better, which then is lossy UTF-8. Encoded words are left
/// for [`decode_header`]. No CP949 character holds a byte that separates
/// parameters or addresses. Linear.
pub fn header_text(b: &[u8]) -> std::borrow::Cow<'_, str> {
    let bad = |t: &str| t.matches('\u{FFFD}').count();
    let utf8 = String::from_utf8_lossy(b);
    if matches!(utf8, std::borrow::Cow::Borrowed(_)) {
        return utf8;
    }
    // (CP949 text hardly ever holds a three-byte UTF-8 sequence.)
    let real = |c: &char| c.len_utf8() > 2 && *c != '\u{FFFD}';
    if utf8.chars().filter(real).count() > bad(&utf8) {
        return utf8;
    }
    let cp949 = encoding_rs::EUC_KR.decode_without_bom_handling(b).0;
    if bad(&cp949) < bad(&utf8) {
        cp949
    } else {
        utf8
    }
}

/// Decodes RFC 2047 encoded words in a header value, in linear time.
/// Whitespace between adjacent encoded words is dropped; adjacent words in
/// the same charset are decoded together (a multi-byte character may be
/// split across words). Unknown charsets decode as lossy UTF-8; malformed
/// words are kept verbatim.
pub fn decode_header(v: &str) -> String {
    decode_header_with(v, decode_charset)
}

/// [`decode_header`] with every encoded word read as plain text
/// ([`plain_text`]), whatever its charset: what a client showing the bytes
/// displays. Used for inspection and for the blocked-extension gate.
pub fn decode_header_plain(v: &str) -> String {
    decode_header_with(v, |_, b| plain_text(b))
}

/// [`decode_header`] with the charset decoder `dec` (charset, bytes).
fn decode_header_with(v: &str, dec: impl Fn(&str, &[u8]) -> String) -> String {
    if !v.contains("=?") {
        return v.to_string();
    }
    let b = v.as_bytes();
    let mut out = String::with_capacity(v.len());
    // Pending run of adjacent encoded words: (charset, decoded bytes).
    let mut run: Option<(String, Vec<u8>)> = None;
    let mut lit = 0; // start of pending literal text
    let mut i = 0;
    let flush = |out: &mut String, run: &mut Option<(String, Vec<u8>)>| {
        if let Some((cs, bytes)) = run.take() {
            out.push_str(&dec(&cs, &bytes));
        }
    };
    while i + 1 < b.len() {
        if !(b[i] == b'=' && b[i + 1] == b'?') {
            i += 1;
            continue;
        }
        match parse_encoded_word(b, i) {
            Some((cs, bytes, end)) => {
                let between = &v[lit..i];
                let adjacent = run.is_some() && between.bytes().all(|c| c == b' ' || c == b'\t');
                if adjacent {
                    let r = run.as_mut().unwrap();
                    if r.0.eq_ignore_ascii_case(&cs) {
                        r.1.extend_from_slice(&bytes);
                    } else {
                        flush(&mut out, &mut run);
                        run = Some((cs, bytes));
                    }
                } else {
                    flush(&mut out, &mut run);
                    out.push_str(between);
                    run = Some((cs, bytes));
                }
                i = end;
                lit = end;
            }
            None => i += 2,
        }
    }
    flush(&mut out, &mut run);
    out.push_str(&v[lit..]);
    out
}

/// Parses "=?charset?B|Q?text?=" at `s`; returns (charset, bytes, end).
/// Scans stop at the first '?' or whitespace, so a failed attempt never
/// re-reads more than it skips (linear overall).
fn parse_encoded_word(b: &[u8], s: usize) -> Option<(String, Vec<u8>, usize)> {
    let mut i = s + 2;
    let cs_start = i;
    while i < b.len() && b[i] != b'?' {
        if b[i].is_ascii_whitespace() || i - cs_start > 64 {
            return None;
        }
        i += 1;
    }
    if i >= b.len() || i == cs_start {
        return None;
    }
    let charset = String::from_utf8_lossy(&b[cs_start..i]).into_owned();
    // RFC 2231 language suffix: "utf-8*ko".
    let charset = charset.split('*').next().unwrap_or("").to_string();
    let enc = *b.get(i + 1)?;
    if b.get(i + 2) != Some(&b'?') {
        return None;
    }
    i += 3;
    let t_start = i;
    while i < b.len() && b[i] != b'?' {
        if b[i] == b' ' || b[i] == b'\t' {
            return None;
        }
        i += 1;
    }
    if b.get(i + 1) != Some(&b'=') {
        return None;
    }
    let text = &b[t_start..i];
    let bytes = match enc {
        b'B' | b'b' => {
            let t: Vec<u8> = text.iter().copied().filter(|&c| c != b'=').collect();
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(&t)
                .ok()?
        }
        b'Q' | b'q' => {
            let mut o = Vec::with_capacity(text.len());
            let mut k = 0;
            while k < text.len() {
                match text[k] {
                    b'_' => o.push(b' '),
                    b'=' if k + 2 < text.len() => match (hex(text[k + 1]), hex(text[k + 2])) {
                        (Some(h), Some(l)) => {
                            o.push(h << 4 | l);
                            k += 2;
                        }
                        _ => o.push(b'='),
                    },
                    c => o.push(c),
                }
                k += 1;
            }
            o
        }
        _ => return None,
    };
    Some((charset, bytes, i + 2))
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Decodes header bytes (an encoded word, an RFC 2231 value) in a named
/// charset (UTF-7 included) as [`decode_text`] does, except that a BOM is
/// never honoured: the declared charset decides (`=?iso-8859-1?Q?=FF=FE...`
/// is Latin-1, not UTF-16); an unknown or untrustworthy charset decodes
/// heuristically.
pub fn decode_charset(cs: &str, bytes: &[u8]) -> String {
    if is_utf7_label(cs) {
        return decode_utf7(bytes);
    }
    match decode_text_with(bytes, Some(cs), false) {
        // Fits nothing as a whole (a name cut in the middle of a character).
        Decoded::Lossy(_) => header_text(bytes).replace('\0', ""),
        d => d.into_string(),
    }
}

/// `data` in the charset `label` names, as it says (no byte-order mark, no
/// guess); None when it names none that is known. Linear.
pub(crate) fn decode_label(label: &str, data: &[u8]) -> Option<String> {
    let label = charset_label(label);
    if is_utf7_label(&label) {
        return Some(decode_utf7(data));
    }
    charset_encoding(&label)
        .filter(|e| *e != encoding_rs::REPLACEMENT)
        .map(|e| e.decode_without_bom_handling(data).0.into_owned())
}

fn is_utf7_label(cs: &str) -> bool {
    matches!(
        cs.trim().to_ascii_lowercase().as_str(),
        "utf-7"
            | "utf7"
            | "unicode-1-1-utf-7"
            | "csunicode11utf7"
            | "x-unicode-1-1-utf-7"
            | "x-unicode-2-0-utf-7"
    )
}

/// Decodes UTF-7 (RFC 2152): "+" opens a modified-base64 run of UTF-16BE
/// code units, ended by any non-base64 character ("-" is absorbed); "+-" is
/// a literal "+". Malformed input decodes leniently (U+FFFD), never fails.
pub fn decode_utf7(b: &[u8]) -> String {
    fn b64(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c != b'+' {
            // Direct characters; any non-ASCII byte is taken leniently.
            let j = b[i..]
                .iter()
                .position(|&x| x == b'+')
                .map_or(b.len(), |k| i + k);
            out.push_str(&String::from_utf8_lossy(&b[i..j]));
            i = j;
            continue;
        }
        i += 1;
        if b.get(i) == Some(&b'-') {
            out.push('+');
            i += 1;
            continue;
        }
        let (mut acc, mut bits) = (0u32, 0u32);
        let mut units: Vec<u16> = Vec::new();
        while i < b.len() {
            let Some(v) = b64(b[i]) else { break };
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 16 {
                bits -= 16;
                units.push((acc >> bits) as u16);
                acc &= (1 << bits) - 1;
            }
            i += 1;
        }
        if b.get(i) == Some(&b'-') {
            i += 1;
        }
        out.extend(char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')));
    }
    out
}

/// Unicode format characters (general category Cf): invisible characters
/// such as zero-width spaces/joiners, the soft hyphen, BOM, bidi embeddings,
/// overrides and isolates, and tag characters.
pub fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD
        | 0x0600..=0x0605
        | 0x061C
        | 0x06DD
        | 0x070F
        | 0x0890..=0x0891
        | 0x08E2
        | 0x180E
        | 0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x2064
        | 0x2066..=0x206F
        | 0xFEFF
        | 0xFFF9..=0xFFFB
        | 0x110BD
        | 0x110CD
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0001
        | 0xE0020..=0xE007F)
}

/// Longest raw name inspected: anything before the last 8 KiB cannot be part
/// of the base name or extension the gate needs.
pub(crate) const MAX_RAW_NAME: usize = 8 * 1024;
/// Longest sanitized name, in characters.
const MAX_NAME_CHARS: usize = 200;

/// Strips directories, control and format characters (incl. every bidi control
/// such as RLO/LRI and zero-width characters), Windows-reserved characters and
/// trailing dots/spaces so the name is safe to show and to use in
/// Content-Disposition, and the blocked-extension gate sees the name the OS
/// resolves. Windows device names (CON, NUL, COM1, ...) are prefixed with "_".
/// A safe name for a file (with the trailing-dot normalization). Runs in linear
/// time.
pub fn sanitize_filename(name: &str) -> String {
    // Only the tail can hold the base name; cap the work on hostile input.
    let name = if name.len() > MAX_RAW_NAME {
        let mut i = name.len() - MAX_RAW_NAME;
        while !name.is_char_boundary(i) {
            i += 1;
        }
        &name[i..]
    } else {
        name
    };
    // path.Base, for both separators.
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let s: String = base
        .chars()
        .filter(|&c| {
            !(c.is_control()
                || is_format_char(c)
                || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
        })
        .collect();
    let mut s = s.trim().trim_start_matches('.');
    // Trailing dots and spaces (and other whitespace), however mixed:
    // Windows drops them on save ("evil.exe . " is evil.exe).
    loop {
        let t = s.trim_end().trim_end_matches([' ', '.']);
        if t.len() == s.len() {
            break;
        }
        s = t;
    }
    let mut s = s.to_string();
    if s.is_empty() {
        return String::new();
    }
    // Truncate an overlong name once, keeping a short extension.
    if s.chars().count() > MAX_NAME_CHARS {
        let ext = path_ext(&s);
        let ext = if ext.chars().count() > 20 { "" } else { ext };
        let stem = &s[..s.len() - ext.len()];
        let keep = MAX_NAME_CHARS - ext.chars().count();
        let cut = stem
            .char_indices()
            .nth(keep)
            .map(|(i, _)| i)
            .unwrap_or(stem.len());
        let stem = stem[..cut].trim_end_matches([' ', '.']);
        s = format!("{stem}{ext}");
    }
    if is_windows_device_name(&s) {
        s.insert(0, '_');
    }
    s
}

/// CON, PRN, AUX, NUL, COM1-9, LPT1-9 (case-insensitive), with or without an
/// extension ("nul.txt" is the NUL device on Windows too).
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let u = stem.to_ascii_uppercase();
    match u.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        _ => {
            let b = u.as_bytes();
            b.len() == 4
                && (u.starts_with("COM") || u.starts_with("LPT"))
                && (b'1'..=b'9').contains(&b[3])
        }
    }
}

fn path_ext(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) => &name[i..],
        None => "",
    }
}

#[cfg(test)]
mod tests {

    /// The outcomes of the Go `TestUnparseableMessageEscalated` and
    /// `TestRepeatedBoundaryEveryReading`, exactly: a part of a multipart
    /// without its close delimiter is scanned, and conflicting boundaries are
    /// reported whatever is found. (Nothing is unparseable here: junk after a
    /// delimiter makes it text; and both orders have both readings scanned.)
    #[test]
    fn unclosed_and_conflicting_boundaries_are_scanned() {
        use base64::Engine;
        let secret = "주민번호 900101-1234567\n";
        let secret = base64::engine::general_purpose::STANDARD.encode(secret);
        let scanner = crate::dlp::Scanner::new(Default::default()).unwrap();
        let open = format!("--A\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{secret}\r\n");
        let both = format!("--A\r\nContent-Type: text/plain\r\n\r\nhello\r\n--Z\r\nContent-Type: application/octet-stream; name=x.txt\r\nContent-Transfer-Encoding: base64\r\n\r\n{secret}\r\n--A--\r\n");
        for (boundary, body, ambiguous) in [
            (
                "boundary=\"A\"",
                format!("{open}--A junk\r\n\r\nx\r\n--A--\r\n"),
                false,
            ),
            ("boundary=\"A\"", open, false),
            ("boundary=\"A\"; boundary=\"Z\"", both.clone(), true),
            ("boundary=\"Z\"; boundary=\"A\"", both, true),
        ] {
            let raw = format!(
                "From: a@corp.example\r\nContent-Type: multipart/mixed; {boundary}\r\n\r\n{body}"
            );
            let rep = scanner.scan_message(raw.as_bytes());
            let found = rep.findings.iter().any(|f| f.detector == "kr_rrn");
            assert!(found, "{boundary}: {rep:?}");
            assert!(rep.incomplete.is_empty(), "{boundary}: {rep:?}");
            let want = opaque_reason(Opaque::Ambiguous);
            let reported = rep.uninspectable.iter().any(|u| u.contains(&want));
            assert_eq!(reported, ambiguous, "{boundary}: {rep:?}");
        }
    }

    #[test]
    fn utf16_label_with_bom_decodes_in_headers() {
        let mut be = vec![0xFE, 0xFF];
        for u in "보고서".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(super::decode_charset("UTF-16", &be), "보고서");
        // A BOM under another label is still not honoured.
        assert_eq!(
            super::decode_charset("iso-8859-1", b"\xFF\xFEab"),
            "\u{ff}\u{fe}ab"
        );
    }
    use super::*;

    /// Raw 8-bit header values: as the Go gateway read them, and damaged
    /// UTF-8 as what it is.
    #[test]
    fn raw_header_bytes() {
        let euc = |s: &str| encoding_rs::EUC_KR.encode(s).0.into_owned();
        for s in [
            "한글",
            "견적서_2026.xlsx",
            "똠방각하 펲시콜라.hwp",
            "주민등록번호 900101-1234567",
            "大韓民國",
            "①Ω",
        ] {
            assert_eq!(header_text(&euc(s)), s);
            assert_eq!(header_text(s.as_bytes()), s);
        }
        // Cut in the middle of a character.
        let e = euc("견적서 최종본");
        assert_eq!(header_text(&e[..e.len() - 1]), "견적서 최종\u{fffd}");
        let u = "견적서 최종본".as_bytes();
        assert_eq!(header_text(&u[..u.len() - 1]), "견적서 최종\u{fffd}");
        // Neither.
        assert_eq!(header_text(b"r\xe9sum\xe9.pdf"), "r\u{fffd}sum\u{fffd}.pdf");
        assert_eq!(header_text(b""), "");
        let raw = [
            b"Subject: ",
            &euc("분기 보고서")[..],
            b" =?utf-8?B?6rCA?=\r\n\r\nx\r\n",
        ]
        .concat();
        assert_eq!(subject_of(&mimetree::parse(&raw)), "분기 보고서 가");
        assert_eq!(
            parse(&raw).unwrap().subject.lines().next(),
            Some("분기 보고서 가")
        );
    }

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(r"C:\Users\x\evil.exe"), "evil.exe");
        assert_eq!(sanitize_filename("...hidden"), "hidden");
        assert_eq!(sanitize_filename("evil.exe."), "evil.exe");
        assert_eq!(sanitize_filename("evil.exe. "), "evil.exe");
        assert_eq!(sanitize_filename("report.pdf..."), "report.pdf");
        assert_eq!(sanitize_filename("quote\".pdf"), "quote.pdf");
        assert_eq!(sanitize_filename("a\u{202E}gpj.exe"), "agpj.exe");
    }

    #[test]
    fn parse_multipart_with_attachment() {
        let raw = b"From: a@ext.org\r\nTo: b@example.com\r\nSubject: =?utf-8?B?7ZWc6riA?=\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
please see the attachment 900101-1234567\r\n\
--B\r\nContent-Type: application/pdf; name=\"invoice.pdf.\"\r\n\
Content-Disposition: attachment; filename=\"invoice.pdf.\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
JVBERi0xLjQK\r\n--B--\r\n";
        let p = parse(raw).unwrap();
        assert_eq!(p.subject, "한글"); // RFC 2047 decoded
        assert!(p
            .text_parts
            .iter()
            .any(|t| t.text.contains("900101-1234567")));
        assert_eq!(p.attachments.len(), 1);
        assert_eq!(p.attachments[0].filename, "invoice.pdf"); // trailing dot stripped
        assert_eq!(p.attachments[0].content_type, "application/pdf");
        assert!(p.attachments[0].data.starts_with(b"%PDF")); // base64 decoded
    }

    #[test]
    fn parse_singlepart_text() {
        let raw =
            b"Subject: hi\r\nContent-Type: text/plain\r\n\r\nsecret AKIAIOSFODNN7EXAMPLE here\r\n";
        let p = parse(raw).unwrap();
        assert_eq!(p.subject, "hi");
        assert_eq!(p.text_parts.len(), 1);
        assert!(p.text_parts[0].text.contains("AKIA"));
        assert!(p.attachments.is_empty());
    }

    #[test]
    fn sanitize_is_linear_and_keeps_extension() {
        let name = "a".repeat(40_000) + ".pdf";
        let t = crate::cputime::Cpu::now();
        let out = sanitize_filename(&name);
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(out.chars().count(), 200);
        assert!(out.ends_with(".pdf"));
        let huge = "가".repeat(2_000_000) + ".exe";
        let out = sanitize_filename(&huge);
        assert!(out.ends_with(".exe") && out.chars().count() == 200);
    }

    #[test]
    fn sanitize_strips_bidi_reserved_and_device_names() {
        for bidi in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}', '\u{200B}', '\u{FEFF}',
        ] {
            assert_eq!(sanitize_filename(&format!("a{bidi}gpj.exe")), "agpj.exe");
        }
        assert_eq!(sanitize_filename("a<b>c:d\"e|f?g*.txt"), "abcdefg.txt");
        assert_eq!(sanitize_filename("x\u{1}y\u{7f}.txt"), "xy.txt");
        assert_eq!(sanitize_filename("CON"), "_CON");
        assert_eq!(sanitize_filename("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_filename("Com1.exe"), "_Com1.exe");
        assert_eq!(sanitize_filename("lpt9"), "_lpt9");
        assert_eq!(sanitize_filename("console.txt"), "console.txt");
        assert_eq!(sanitize_filename("com10.txt"), "com10.txt");
    }

    #[test]
    fn every_leaf_is_classified() {
        let raw = b"From: a@x\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--B\r\nContent-Type: application/json\r\n\r\n{\"rrn\":\"900101-1234567\"}\r\n\
--B\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01binary\r\n\
--B\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n\
--B\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIA=\r\n--B--\r\n";
        let p = parse(raw).unwrap();
        assert!(p
            .text_parts
            .iter()
            .any(|t| t.text.contains("900101-1234567")));
        assert!(p
            .text_parts
            .iter()
            .any(|t| t.location == "첨부 메일 제목" && t.text == "inner"));
        assert!(p
            .text_parts
            .iter()
            .any(|t| t.html && t.location == "첨부 메일 본문"));
        assert_eq!(p.attachments.len(), 1);
        assert_eq!(p.attachments[0].content_type, "application/octet-stream");
        assert_eq!(p.encrypted.len(), 1);
    }

    /// Blocks seen again in a later reading of the body (here the charset
    /// reading, which differs by one byte) do not count against the limit.
    #[test]
    fn repeated_uu_blocks_do_not_exhaust_the_budget() {
        let msg = |n: usize| {
            let mut raw =
                b"From: a@x\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\ncaf\xE9\r\n"
                    .to_vec();
            for i in 0..n {
                raw.extend_from_slice(
                    format!("begin 644 f{i}.txt\r\n#86)C\r\n`\r\nend\r\n").as_bytes(),
                );
            }
            raw
        };
        let over = |p: &Parsed| p.uninspectable.iter().any(|u| u.contains("초과"));
        let p = parse(&msg(300)).unwrap();
        assert!(!over(&p), "{:?}", p.uninspectable);
        let copies = p
            .text_parts
            .iter()
            .filter(|t| t.location.contains(".txt"))
            .count();
        assert_eq!(copies, 300);
        let p = parse(&msg(mimetree::MAX_ATTACHMENTS + 1)).unwrap();
        assert!(over(&p), "{:?}", p.uninspectable);
    }

    #[test]
    fn deep_nesting_is_uninspectable_not_a_crash() {
        let raw = crate::mimetree::tests::deep_message(50_000);
        let h = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || parse(&raw).unwrap())
            .unwrap();
        let p = h.join().expect("no stack overflow");
        assert_eq!(p.uninspectable.len(), 1);
    }

    #[test]
    fn decode_header_rfc2047() {
        assert_eq!(decode_header("=?utf-8?B?7ZWc6riA?="), "한글");
        assert_eq!(decode_header("=?utf-8?q?a?= =?utf-8?q?b?="), "ab");
        assert_eq!(decode_header("x =?utf-8?q?a_b?= y"), "x a b y");
        assert_eq!(decode_header("=?UTF-8?Q?=EC=9D=B4?="), "이");
        // A character split across adjacent words.
        assert_eq!(decode_header("=?utf-8?B?7ZU=?= =?utf-8?B?nA==?="), "한");
        assert_eq!(decode_header("=?euc-kr?B?x9Gx2w==?="), "한글");
        assert_eq!(decode_header("=?utf-8*ko?q?x?="), "x");
        for keep in ["=?utf-8?x?abc?=", "=?", "a=?b", "=?utf-8?q?a b?=", "plain"] {
            assert_eq!(decode_header(keep), keep);
        }
    }

    #[test]
    fn decode_header_is_linear() {
        for v in [
            "=?utf-8?q?a?= ".repeat(150_000),
            "=?a?b?".repeat(300_000),
            "=?".repeat(1_000_000),
            format!("=?utf-8?q?{}", "a".repeat(2_000_000)),
        ] {
            let t = crate::cputime::Cpu::now();
            let _ = decode_header(&v);
            assert!(
                t.elapsed() < std::time::Duration::from_secs(2),
                "{:?}",
                t.elapsed()
            );
        }
        // Subjects are decoded from their first 8 KiB only.
        let raw = format!("Subject: {}\r\n\r\nx", "=?utf-8?q?a?= ".repeat(150_000));
        let p = parse(raw.as_bytes()).unwrap();
        assert!(p.subject.len() <= MAX_RAW_SUBJECT);
    }

    #[test]
    fn delimiter_prefix_is_not_a_boundary() {
        // "--Bx" is not a delimiter for boundary "B": the PII stays in the text
        // part, exactly as the quarantine parser (and recipients) see it.
        let raw = b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--Bx\r\nContent-Type: image/png; name=a.png\r\n\r\nrrn 900101-1234567\r\n--B--\r\n";
        let p = parse(raw).unwrap();
        assert!(p.attachments.is_empty());
        assert!(p.text_parts[0].text.contains("900101-1234567"));
    }

    /// Charset aliases outside the WHATWG list resolve for inspection too.
    #[test]
    fn charset_aliases_resolve() {
        let (euc, _, _) = encoding_rs::EUC_KR.encode("주민등록번호");
        for cs in ["cp949", "MS949", "x-windows-949", "uhc"] {
            match decode_text(&euc, Some(cs)) {
                Decoded::Text(t) => assert_eq!(t, "주민등록번호", "{cs}"),
                _ => panic!("{cs}"),
            }
        }
        assert_eq!(charset_label("\"Latin-1\""), "windows-1252");
        // Names Java uses, and those of UTF-7.
        for (label, bytes, want) in [
            ("tis620", &b"\xa1"[..], "\u{e01}"),
            ("iso8859_1", b"\xe9", "\u{e9}"),
            ("x-windows-949", b"\xb0\xa1", "\u{ac00}"),
            ("x-unicode-2-0-utf-7", b"+rAA-", "\u{ac00}"),
            (" UTF-7 ", b"+rAA-", "\u{ac00}"),
        ] {
            assert_eq!(decode_label(label, bytes).as_deref(), Some(want), "{label}");
        }
        for (_, to) in CHARSET_ALIASES {
            assert!(
                encoding_rs::Encoding::for_label(to.as_bytes()).is_some(),
                "{to}"
            );
        }
        assert_eq!(decode_label("x-unknown", b"a"), None);
        assert_eq!(charset_encoding("cp932"), Some(encoding_rs::SHIFT_JIS));
        assert_eq!(charset_encoding("cp936"), Some(encoding_rs::GBK));
        assert_eq!(charset_encoding("euc-cn"), Some(encoding_rs::GBK));
        assert_eq!(charset_encoding("cp950"), Some(encoding_rs::BIG5));
        assert_eq!(charset_encoding("cp874"), Some(encoding_rs::WINDOWS_874));
    }

    /// A byte-order mark steers the declared reading; the label-directed
    /// one (what a client ignoring the BOM shows) is inspected too.
    #[test]
    fn label_reading_beside_the_bom() {
        let mut data = vec![0xFF, 0xFE];
        for u in "주민등록번호".encode_utf16() {
            data.extend_from_slice(&u.to_be_bytes());
        }
        let t = decode_text_all(&data, Some("utf-16be")).into_string();
        assert!(t.contains("주민등록번호"), "{t:?}");
    }
}
