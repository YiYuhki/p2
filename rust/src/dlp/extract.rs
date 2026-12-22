//! Attachment extraction for DLP: ZIP archives (nested) and ZIP-packaged
//! documents — OOXML (docx/xlsx/pptx), ODF and HWPX — whose XML parts are
//! reduced to text. Port of the ZIP/OOXML path of the Go
//! `internal/dlp/extract.go` with the same kind of bounds: a total inflate
//! budget, a per-entry compression-ratio cap, an entry count and a nesting
//! depth. Entry names are only used as location labels, never as paths.
//!
//! Password-protected entries are reported as encrypted; anything that cannot
//! be read (corrupt archive, limits hit, non-text entry) as a problem, which
//! the policy treats as uninspectable.

use std::io::{Cursor, Read};

use super::scan::{decode_entities, TEXT_EXTS};

/// Extraction bounds (defaults mirror the Go `DefaultLimits` / review
/// requirements).
#[derive(Clone, Debug)]
pub struct Limits {
    /// Nesting depth of archives (an archive inside an archive is depth 1).
    pub max_depth: usize,
    /// Entries read per archive.
    pub max_entries: usize,
    /// Total inflated bytes per attachment.
    pub max_inflate: u64,
    /// Max inflated/compressed ratio of one entry (entries inflating to at
    /// most [`RATIO_FLOOR`] bytes are exempt).
    pub max_ratio: u64,
    /// Text kept per file / document.
    pub max_text_per_file: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: 3,
            max_entries: 1000,
            max_inflate: 200 << 20,
            max_ratio: 100,
            max_text_per_file: 10 << 20,
        }
    }
}

/// Entries inflating to at most this many bytes skip the ratio check (small
/// highly-compressible XML parts are normal).
pub const RATIO_FLOOR: u64 = 1 << 20;

/// What was pulled out of one attachment.
#[derive(Debug, Default)]
pub struct Extracted {
    /// (location, text) pairs.
    pub texts: Vec<(String, String)>,
    /// Parts that could not be inspected ("location: why").
    pub problems: Vec<String>,
    /// Parts that need a password ("location: why").
    pub encrypted: Vec<String>,
}

/// The data is a ZIP archive (local file header or empty archive).
pub fn is_zip(d: &[u8]) -> bool {
    d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06")
}

/// Extracts the text of a ZIP archive / ZIP-packaged document.
pub fn extract(loc: &str, data: &[u8], lim: &Limits) -> Extracted {
    let mut budget = lim.max_inflate;
    extract_budgeted(loc, data, lim, &mut budget)
}

/// [`extract`] drawing on a caller's inflate `budget` (shared by all the
/// attachments of one message), which is reduced by what was inflated.
pub fn extract_budgeted(loc: &str, data: &[u8], lim: &Limits, budget: &mut u64) -> Extracted {
    let mut x = Extractor {
        lim,
        budget: *budget,
        out: Extracted::default(),
    };
    x.zip(loc, data, 0);
    *budget = x.budget;
    x.out
}

struct Extractor<'a> {
    lim: &'a Limits,
    budget: u64,
    out: Extracted,
}

type Archive<'d> = zip::ZipArchive<Cursor<&'d [u8]>>;

/// Entry name as a location label: control characters dropped, bounded.
fn label(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(200).collect()
}

impl Extractor<'_> {
    fn problem(&mut self, loc: &str, why: &str) {
        self.out.problems.push(format!("{loc}: {why}"));
    }

    fn add(&mut self, loc: &str, mut text: String) {
        if text.trim().is_empty() {
            return;
        }
        if text.len() > self.lim.max_text_per_file {
            let mut i = self.lim.max_text_per_file;
            while !text.is_char_boundary(i) {
                i -= 1;
            }
            text.truncate(i);
        }
        self.out.texts.push((loc.to_string(), text));
    }

    /// Reads entry `i` within the inflate budget and ratio cap.
    fn read(&mut self, za: &mut Archive<'_>, i: usize) -> Result<Vec<u8>, String> {
        if self.budget == 0 {
            return Err("압축 해제 한도 초과".into());
        }
        let f = za
            .by_index(i)
            .map_err(|e| format!("압축 해제 실패 ({e})"))?;
        let allowed = f
            .compressed_size()
            .saturating_mul(self.lim.max_ratio)
            .max(RATIO_FLOOR)
            .min(self.budget);
        let mut b = Vec::new();
        // The declared size may lie: the cap is enforced on what inflates.
        f.take(allowed + 1)
            .read_to_end(&mut b)
            .map_err(|e| format!("압축 해제 실패 ({e})"))?;
        if b.len() as u64 > allowed {
            if allowed == self.budget {
                self.budget = 0;
                return Err("압축 해제 한도 초과 (zip bomb 의심)".into());
            }
            return Err("압축률 한도 초과 (zip bomb 의심)".into());
        }
        self.budget -= b.len() as u64;
        Ok(b)
    }

    /// A ZIP archive or ZIP-packaged document at nesting `depth`. The depth
    /// limit is checked here, before anything else, so it bounds every kind
    /// of nesting (archives and office packages in any mix): `zip` is the
    /// only way back into extraction from a member.
    fn zip(&mut self, loc: &str, data: &[u8], depth: usize) {
        if depth >= self.lim.max_depth {
            return self.problem(loc, "압축 중첩 한도 초과");
        }
        let mut za = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(z) => z,
            Err(_) => return self.problem(loc, "손상된 압축파일"),
        };
        if self.is_office_package(&mut za) {
            return self.office(loc, &mut za, depth);
        }
        let n = za.len();
        for i in 0..n.min(self.lim.max_entries) {
            let (name, is_dir, encrypted) = match za.by_index_raw(i) {
                Ok(f) => match f.name() {
                    Ok(name) => (name.into_owned(), f.is_dir(), f.encrypted()),
                    Err(_) => {
                        self.problem(loc, "손상된 압축파일 항목");
                        continue;
                    }
                },
                Err(_) => {
                    self.problem(loc, "손상된 압축파일 항목");
                    continue;
                }
            };
            if is_dir {
                continue;
            }
            let sub = format!("{loc} > {}", label(&name));
            if encrypted {
                self.out
                    .encrypted
                    .push(format!("{sub}: 암호가 설정된 압축파일"));
                continue;
            }
            match self.read(&mut za, i) {
                Ok(b) => self.file(&sub, &name, &b, depth + 1),
                Err(e) => {
                    self.problem(&sub, &e);
                    if self.budget == 0 {
                        return;
                    }
                }
            }
        }
        if n > self.lim.max_entries {
            self.problem(loc, "압축파일 내 파일 수 한도 초과");
        }
    }

    /// One archive member: a nested archive, a text file, or uninspectable.
    fn file(&mut self, loc: &str, name: &str, data: &[u8], depth: usize) {
        if is_zip(data) {
            return self.zip(loc, data, depth);
        }
        if let Some(why) = super::scan::encrypted_payload(data) {
            self.out.encrypted.push(format!("{loc}: {why}"));
            return;
        }
        if String::from_utf8_lossy(&data[..data.len().min(1 << 20)])
            .contains(super::scan::PGP_ARMOR)
        {
            self.out.encrypted.push(format!("{loc}: PGP 암호화 메시지"));
        }
        let lname = name.to_ascii_lowercase();
        let ext = lname.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        match crate::mimeproc::decode_text(data, None) {
            crate::mimeproc::Decoded::Text(t) => self.add(loc, t),
            other if TEXT_EXTS.contains(&ext) => self.add(loc, other.into_string()),
            _ => self.problem(loc, "텍스트로 해석할 수 없는 파일"),
        }
    }

    /// The archive really is an OOXML package (a `[Content_Types].xml`
    /// content-types document) or an ODF / HWPX package (a `mimetype` entry
    /// naming an ODF or HWPX media type). A marker name alone is not enough:
    /// anything else is inspected as a plain archive.
    fn is_office_package(&mut self, za: &mut Archive<'_>) -> bool {
        // Large real-world packages have content-types documents well past
        // 64 KiB; reads are charged to the inflate budget either way.
        const MAX_MARKER: u64 = 4 << 20;
        let mut marker = |name: &str| -> Option<Vec<u8>> {
            let i = za.index_for_name(name)?;
            if za.by_index_raw(i).ok()?.size() > MAX_MARKER {
                return None;
            }
            self.read(za, i).ok()
        };
        if let Some(b) = marker("[Content_Types].xml") {
            let t = String::from_utf8_lossy(&b);
            if t.contains("<Types")
                && t.contains("http://schemas.openxmlformats.org/package/2006/content-types")
            {
                return true;
            }
        }
        if let Some(b) = marker("mimetype") {
            let t = String::from_utf8_lossy(&b);
            let t = t.trim();
            if t.starts_with("application/vnd.oasis.opendocument.")
                || t == "application/hwp+zip"
                || t == "application/haansofthwpx"
            {
                return true;
            }
        }
        false
    }

    /// Text of the XML parts of an OOXML / ODF / HWPX package
    /// (word/document.xml, xl/sharedStrings.xml + sheets, ppt/slides/*.xml,
    /// headers, notes, ...). Every other part is inspected too: embedded
    /// documents, archives and text go through the normal extraction path
    /// (depth, entry and inflate limits apply); real images (by magic bytes)
    /// are skipped (no OCR in this build); anything else is reported as
    /// uninspectable.
    fn office(&mut self, loc: &str, za: &mut Archive<'_>, depth: usize) {
        if depth >= self.lim.max_depth {
            return self.problem(loc, "압축 중첩 한도 초과");
        }
        let mut text = String::new();
        let mut text_full = false;
        let n = za.len();
        for i in 0..n.min(self.lim.max_entries) {
            let (raw_name, is_dir, encrypted) = match za.by_index_raw(i) {
                Ok(f) => match f.name() {
                    Ok(name) => (name.into_owned(), f.is_dir(), f.encrypted()),
                    Err(_) => {
                        self.problem(loc, "손상된 문서 항목");
                        continue;
                    }
                },
                Err(_) => {
                    self.problem(loc, "손상된 문서 항목");
                    continue;
                }
            };
            if is_dir {
                continue;
            }
            if encrypted {
                self.out
                    .encrypted
                    .push(format!("{loc}: 암호가 설정된 문서"));
                return;
            }
            let name = raw_name.to_ascii_lowercase();
            if name == "mimetype" {
                continue; // already checked by is_office_package
            }
            if is_package_internal(&name) {
                continue; // printer settings, embedded fonts, caches: no user content
            }
            let xml = name.ends_with(".xml") || name.ends_with(".rels");
            if xml && text_full {
                continue;
            }
            let sub = format!("{loc} > {}", label(&raw_name));
            let b = match self.read(za, i) {
                Ok(b) => b,
                Err(e) => {
                    self.problem(if xml { loc } else { &sub }, &e);
                    if self.budget == 0 {
                        return;
                    }
                    continue;
                }
            };
            if xml {
                xml_text(&mut text, &b);
                text.push('\n');
                text_full = text.len() > self.lim.max_text_per_file;
            } else if is_image(&b) || (is_media_folder(&name) && is_media(&b)) {
                // Pictures anywhere, and audio/video in the package's own
                // media folders (identified by magic bytes, not by name):
                // no OCR / speech-to-text in this build.
            } else {
                self.file(&sub, &raw_name, &b, depth + 1);
            }
        }
        if n > self.lim.max_entries {
            self.problem(loc, "문서 내 항목 수 한도 초과");
        }
        self.add(loc, text);
    }
}

/// The data is a raster/vector picture (by magic bytes): PNG, JPEG, GIF,
/// BMP, TIFF, WebP, EMF, WMF, JPEG XR / HD Photo (.wdp/.jxr), StarView
/// metafile (ODF ObjectReplacements) or ICO.
fn is_image(d: &[u8]) -> bool {
    d.starts_with(b"II\xbc\x01")
        || d.starts_with(b"II\xbc\x00")
        || d.starts_with(b"VCLMTF")
        || (d.len() >= 22 && d.starts_with(&[0, 0, 1, 0]) && d[4..6] != [0, 0])
        || d.starts_with(b"\x89PNG\r\n\x1a\n")
        || d.starts_with(b"\xff\xd8\xff")
        || d.starts_with(b"GIF87a")
        || d.starts_with(b"GIF89a")
        || (d.starts_with(b"BM") && d.len() > 14)
        || d.starts_with(b"II*\0")
        || d.starts_with(b"MM\0*")
        || (d.len() >= 12 && &d[..4] == b"RIFF" && &d[8..12] == b"WEBP")
        || (d.len() >= 44 && d[..4] == [1, 0, 0, 0] && &d[40..44] == b" EMF")
        || d.starts_with(&[0xd7, 0xcd, 0xc6, 0x9a])
        || (d.len() >= 18 && (d.starts_with(&[1, 0, 9, 0]) || d.starts_with(&[2, 0, 9, 0])))
}

/// The data is audio or video (by magic bytes): MP4/MOV/M4A (ISO base
/// media), WAV/AVI (RIFF), MP3, ASF (WMV/WMA), Ogg, FLAC, MIDI, Matroska /
/// WebM, MPEG program stream.
fn is_media(d: &[u8]) -> bool {
    let at = |i: usize, m: &[u8]| d.len() >= i + m.len() && &d[i..i + m.len()] == m;
    (d.len() >= 12
        && ["ftyp", "moov", "mdat", "wide", "free", "skip"]
            .iter()
            .any(|b| at(4, b.as_bytes())))
        || (at(0, b"RIFF") && (at(8, b"WAVE") || at(8, b"AVI ")))
        || at(0, b"ID3")
        || (d.len() >= 4 && d[0] == 0xff && d[1] & 0xe0 == 0xe0 && d[1] & 0x06 != 0)
        || at(0, &[0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11])
        || at(0, b"OggS")
        || at(0, b"fLaC")
        || at(0, b"MThd")
        || at(0, &[0x1a, 0x45, 0xdf, 0xa3])
        || at(0, &[0, 0, 1, 0xba])
}

/// The (lowercased) part lives in a package's own media / picture folder:
/// OOXML `*/media/`, ODF `Pictures/`, `ObjectReplacements/`, `Thumbnails/`,
/// HWPX `BinData/`, `Preview/`.
fn is_media_folder(lower_name: &str) -> bool {
    let dir = lower_name.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    dir.split('/').any(|c| {
        matches!(
            c,
            "media" | "pictures" | "objectreplacements" | "thumbnails" | "bindata" | "preview"
        )
    })
}

/// Separator emitted after an element (by local name) in OOXML/ODF/HWPX.
fn xml_break(local: &str) -> Option<&'static str> {
    match local {
        "p" | "si" | "row" | "tr" | "br" | "h" => Some("\n"),
        "c" | "tc" | "tab" | "table-cell" => Some("\t"),
        _ => None,
    }
}

/// Appends the character data of an XML document (entities decoded, CDATA
/// kept, comments / processing instructions dropped), with line and cell
/// breaks at paragraph/row/cell ends.
pub fn xml_text(out: &mut String, b: &[u8]) {
    let s = String::from_utf8_lossy(b);
    let mut rest: &str = &s;
    while let Some(i) = rest.find('<') {
        out.push_str(&decode_entities(&rest[..i]));
        let tail = &rest[i..];
        if let Some(t) = tail.strip_prefix("<!--") {
            rest = t.find("-->").map(|k| &t[k + 3..]).unwrap_or("");
            continue;
        }
        if let Some(t) = tail.strip_prefix("<![CDATA[") {
            let k = t.find("]]>").unwrap_or(t.len());
            out.push_str(&t[..k]);
            rest = t.get(k + 3..).unwrap_or("");
            continue;
        }
        let Some(e) = tail.find('>') else {
            return;
        };
        let tag = &tail[1..e];
        rest = &tail[e + 1..];
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        let (end, body) = match tag.strip_prefix('/') {
            Some(b) => (true, b),
            None => (false, tag),
        };
        let self_closing = !end && body.ends_with('/');
        let name = body
            .trim_end_matches('/')
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        if !end && (local == "br" || local == "tab") {
            out.push(' ');
        }
        if end || self_closing {
            if let Some(br) = xml_break(local) {
                out.push_str(br);
            }
        }
    }
    out.push_str(&decode_entities(rest));
}

/// Office package parts that carry no user content (printer settings, font
/// binaries, LibreOffice caches). Everything else that is not XML is
/// extracted or reported; macros (`vbaProject.bin`) stay reported.
fn is_package_internal(lower_name: &str) -> bool {
    let base = lower_name.rsplit('/').next().unwrap_or(lower_name);
    (lower_name.contains("printersettings/") && base.ends_with(".bin"))
        || ((lower_name.contains("/fonts/") || lower_name.starts_with("fonts/"))
            && [".odttf", ".ttf", ".otf", ".fntdata", ".eot"]
                .iter()
                .any(|e| base.ends_with(e)))
        || base == "layout-cache"
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// Builds a ZIP from (name, data, stored?) entries.
    pub(crate) fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            w.start_file(*name, SimpleFileOptions::default()).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn xml_text_breaks_and_entities() {
        let mut s = String::new();
        xml_text(
            &mut s,
            br#"<?xml version="1.0"?><w:document><w:p><w:r><w:t>a &amp; b</w:t></w:r></w:p><!-- x --><w:p><w:t><![CDATA[<c>]]></w:t><w:br/>z</w:p></w:document>"#,
        );
        assert_eq!(s, "a & b\n<c> \nz\n");
    }

    #[test]
    fn plain_zip_text_nested_and_binary() {
        let inner = build_zip(&[("deep.txt", b"inner secret")]);
        let z = build_zip(&[
            ("a.txt", "주민 900101-1234567".as_bytes()),
            ("dir/inner.zip", &inner),
            (
                "img.bin",
                &[0x89u8, b'P', b'N', b'G', 0xff, 0x80, 0xc8, 0xff],
            ),
        ]);
        let x = extract("첨부 a.zip", &z, &Limits::default());
        assert!(x
            .texts
            .iter()
            .any(|(l, t)| l == "첨부 a.zip > a.txt" && t.contains("900101")));
        assert!(x
            .texts
            .iter()
            .any(|(l, t)| l == "첨부 a.zip > dir/inner.zip > deep.txt" && t == "inner secret"));
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(x.problems[0].contains("img.bin"));
    }

    #[test]
    fn depth_limit() {
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..4 {
            z = build_zip(&[(&format!("l{i}.zip"), &z)]);
        }
        let x = extract("a", &z, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
        assert!(x.texts.is_empty());
    }

    #[test]
    fn ratio_and_budget_limits() {
        // 8 MiB of zeros deflates far beyond 100:1.
        let big = vec![b'0'; 8 << 20];
        let z = build_zip(&[("bomb.txt", &big)]);
        let x = extract("a", &z, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("zip bomb")), "{x:?}");
        assert!(x.texts.is_empty());
        // Budget: two 600 KiB entries with a 1 MiB budget.
        let part = vec![b'a'; 600 << 10];
        let z = build_zip(&[("1.txt", &part), ("2.txt", &part)]);
        let lim = Limits {
            max_inflate: 1 << 20,
            ..Default::default()
        };
        let x = extract("a", &z, &lim);
        assert_eq!(x.texts.len(), 1);
        assert!(x.problems.iter().any(|p| p.contains("한도 초과")), "{x:?}");
    }

    #[test]
    fn entry_count_limit() {
        let names: Vec<String> = (0..12).map(|i| format!("{i}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let z = build_zip(&entries);
        let lim = Limits {
            max_entries: 10,
            ..Default::default()
        };
        let x = extract("a", &z, &lim);
        assert_eq!(x.texts.len(), 10);
        assert!(x.problems.iter().any(|p| p.contains("파일 수 한도")));
    }

    #[test]
    fn corrupt_zip_is_a_problem() {
        let x = extract("a", b"PK\x03\x04garbage", &Limits::default());
        assert_eq!(x.problems.len(), 1);
    }

    #[test]
    fn encrypted_entry_flag_is_reported() {
        let mut z = build_zip(&[("s.txt", b"secret")]);
        // Set the "encrypted" general-purpose flag in the local and central
        // headers (byte 6 of "PK\x03\x04", byte 8 of "PK\x01\x02").
        z[6] |= 1;
        let c = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[c + 8] |= 1;
        let x = extract("a", &z, &Limits::default());
        assert_eq!(x.encrypted.len(), 1, "{x:?}");
        assert!(x.texts.is_empty());
    }

    #[test]
    fn office_marker_names_alone_do_not_make_an_office_package() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let csv = "이름,주민번호\n김,900101-1234567\n".as_bytes();
        for marker in ["mimetype", "[Content_Types].xml", "META-INF/manifest.xml"] {
            let z = build_zip(&[(marker, b"x"), ("명단.csv", csv)]);
            let x = extract("a.zip", &z, &Limits::default());
            assert!(
                x.texts
                    .iter()
                    .any(|(l, t)| l == "a.zip > 명단.csv" && t.contains("900101")),
                "{marker}: {x:?}"
            );
            let rep = s.scan_message(&mail_with("a.zip", "application/zip", &z));
            assert!(
                rep.findings.iter().any(|f| f.detector == "kr_rrn"),
                "{marker}: {rep:?}"
            );
        }
        // A real ODF mimetype does make it a package.
        let odt = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                "<office:text><text:p>900101-1234567</text:p></office:text>".as_bytes(),
            ),
        ]);
        let x = extract("b.odt", &odt, &Limits::default());
        assert_eq!(x.texts.len(), 1, "{x:?}");
        assert_eq!(x.texts[0].0, "b.odt");
        assert!(x.problems.is_empty(), "{x:?}");
    }

    #[test]
    fn office_non_xml_parts_are_inspected() {
        let inner_xlsx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "xl/sharedStrings.xml",
                b"<sst><si><t>inner 900101-1234567</t></si></sst>",
            ),
        ]);
        let png = [0x89u8, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0];
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "word/document.xml",
                b"<w:document><w:p><w:t>hello</w:t></w:p></w:document>",
            ),
            ("word/media/image1.png", &png),
            ("word/embeddings/명단.csv", "김,900101-1234567\n".as_bytes()),
            ("word/embeddings/Book1.xlsx", &inner_xlsx),
            (
                "word/embeddings/oleObject1.bin",
                &[
                    0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0xff, 0x00, 0x80,
                ],
            ),
            // A fake "image" whose bytes are not a picture.
            ("word/media/image2.png", "900101-1234567".as_bytes()),
        ]);
        let x = extract("a.docx", &docx, &Limits::default());
        let has = |loc: &str| {
            x.texts
                .iter()
                .any(|(l, t)| l == loc && t.contains("900101"))
        };
        assert!(has("a.docx > word/embeddings/명단.csv"), "{x:?}");
        assert!(
            has("a.docx > word/embeddings/Book1.xlsx"),
            "nested office document: {x:?}"
        );
        assert!(has("a.docx > word/media/image2.png"), "{x:?}");
        assert!(x
            .texts
            .iter()
            .any(|(l, t)| l == "a.docx" && t.contains("hello")));
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(x.problems[0].contains("oleObject1.bin"), "{:?}", x.problems);
        // Nesting limits still apply to embedded archives.
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..4 {
            z = build_zip(&[(&format!("l{i}.zip"), &z)]);
        }
        let docx = build_zip(&[("[Content_Types].xml", CT), ("word/embeddings/x.zip", &z)]);
        let x = extract("a.docx", &docx, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
    }

    fn mail_with(name: &str, ct: &str, data: &[u8]) -> Vec<u8> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        format!(
            "From: a@corp.test\r\nTo: x@ext.example\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--B\r\nContent-Type: {ct}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n"
        )
        .into_bytes()
    }

    const CT: &[u8] = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;

    #[test]
    fn office_documents_are_scanned_through_scan_message() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let rrn = |rep: &crate::dlp::Report| rep.findings.iter().any(|f| f.detector == "kr_rrn");
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            ("word/_rels/document.xml.rels", b"<Relationships/>"),
            (
                "word/document.xml",
                "<w:document><w:body><w:p><w:r><w:t>주민등록번호 900101-</w:t></w:r><w:r><w:t>1234567</w:t></w:r></w:p></w:body></w:document>".as_bytes(),
            ),
        ]);
        let xlsx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "xl/sharedStrings.xml",
                "<sst><si><t>주민번호</t></si><si><t>900101-1234567</t></si></sst>".as_bytes(),
            ),
            (
                "xl/worksheets/sheet1.xml",
                b"<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c t=\"s\"><v>1</v></c></row></sheetData></worksheet>",
            ),
        ]);
        let pptx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "ppt/slides/slide1.xml",
                "<p:sld><a:p><a:r><a:t>주민등록번호: 900101-1234567</a:t></a:r></a:p></p:sld>"
                    .as_bytes(),
            ),
        ]);
        let zipped = build_zip(&[("명단.csv", "이름,주민번호\n김,900101-1234567\n".as_bytes())]);
        for (name, data) in [
            ("a.docx", &docx),
            ("b.xlsx", &xlsx),
            ("c.pptx", &pptx),
            ("d.zip", &zipped),
        ] {
            let rep = s.scan_message(&mail_with(name, "application/octet-stream", data));
            assert!(rrn(&rep), "{name}: {rep:?}");
            assert!(
                rep.uninspectable.is_empty(),
                "{name}: {:?}",
                rep.uninspectable
            );
            assert!(rep
                .findings
                .iter()
                .any(|f| f.location.starts_with(&format!("첨부 {name}"))));
        }
        // scan_attachments: false skips attachments entirely.
        let off = crate::dlp::Scanner::new(crate::dlp::Options {
            scan_attachments: false,
            ..Default::default()
        })
        .unwrap();
        let rep = off.scan_message(&mail_with("a.docx", "application/octet-stream", &docx));
        assert!(!rrn(&rep) && rep.uninspectable.is_empty());
        // An encrypted entry makes the report "encrypted".
        let mut z = build_zip(&[("s.txt", b"secret")]);
        z[6] |= 1;
        let c = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[c + 8] |= 1;
        let rep = s.scan_message(&mail_with("e.zip", "application/zip", &z));
        assert!(rep.has_encrypted(), "{rep:?}");
    }

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            let o = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            w.start_file(*name, o).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn deeply_nested_office_packages_hit_the_nesting_limit() {
        // 1000 docx nested inside each other (stored, ~300 KB): must not
        // recurse without bound (stack overflow aborts the process).
        let mut z = stored_zip(&[("[Content_Types].xml", CT), ("a.txt", b"900101-1234567")]);
        for _ in 0..1000 {
            z = stored_zip(&[("[Content_Types].xml", CT), ("e", &z)]);
        }
        let started = std::time::Instant::now();
        let x = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || extract("a.docx", &z, &Limits::default()))
            .unwrap()
            .join()
            .expect("no stack overflow");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
        // Office packages and archives mixed count towards one depth.
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..6 {
            z = if i % 2 == 0 {
                build_zip(&[("[Content_Types].xml", CT), ("word/embeddings/e.zip", &z)])
            } else {
                build_zip(&[(&format!("l{i}.docx"), &z)])
            };
        }
        let x = extract("a.docx", &z, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
    }

    #[test]
    fn ordinary_office_media_is_not_uninspectable() {
        let mut mp4 = vec![0, 0, 0, 0x20];
        mp4.extend_from_slice(b"ftypisom\0\0\x02\0isomiso2avc1mp41");
        mp4.extend_from_slice(&[0xff; 4096]);
        let mut wav = b"RIFF\x24\x08\0\0WAVEfmt ".to_vec();
        wav.extend_from_slice(&[0x11; 512]);
        let mut mp3 = b"ID3\x03\0\0\0\0\0\x0a".to_vec();
        mp3.extend_from_slice(&[0xfb; 512]);
        let mut wmv = vec![0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9];
        wmv.extend_from_slice(&[0x80; 512]);
        let mut wdp = b"II\xbc\x01\x08\0\0\0".to_vec();
        wdp.extend_from_slice(&[0xc3; 512]);
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>900101-1234567</text></svg>";
        // Large content-types document (many overrides).
        let mut big_ct = String::from(
            r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">"#,
        );
        while big_ct.len() < 200 << 10 {
            big_ct.push_str(r#"<Override PartName="/ppt/slides/slideN.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>"#);
        }
        big_ct.push_str("</Types>");
        let pptx = build_zip(&[
            ("[Content_Types].xml", big_ct.as_bytes()),
            (
                "ppt/slides/slide1.xml",
                b"<p:sld><a:p><a:r><a:t>hello</a:t></a:r></a:p></p:sld>",
            ),
            ("ppt/media/media1.mp4", &mp4),
            ("ppt/media/media2.wav", &wav),
            ("ppt/media/media3.mp3", &mp3),
            ("ppt/media/media4.wmv", &wmv),
        ]);
        let x = extract("a.pptx", &pptx, &Limits::default());
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        assert!(
            x.texts
                .iter()
                .any(|(l, t)| l == "a.pptx" && t.contains("hello")),
            "{x:?}"
        );
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "word/document.xml",
                b"<w:document><w:p><w:t>hi</w:t></w:p></w:document>",
            ),
            ("word/media/hdphoto1.wdp", &wdp),
            ("word/media/image2.svg", svg.as_bytes()),
            (
                "word/vbaProject.bin",
                &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0xff],
            ),
            // Not media by magic bytes: still inspected.
            ("word/media/media9.mp4", "900101-1234567".as_bytes()),
        ]);
        let x = extract("b.docx", &docx, &Limits::default());
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(x.problems[0].contains("vbaProject.bin"), "{:?}", x.problems);
        assert!(
            x.texts
                .iter()
                .any(|(l, t)| l == "b.docx > word/media/image2.svg" && t.contains("900101")),
            "{x:?}"
        );
        assert!(
            x.texts
                .iter()
                .any(|(l, t)| l == "b.docx > word/media/media9.mp4" && t.contains("900101")),
            "{x:?}"
        );
        let mut svm = b"VCLMTF\x01\0\x31\0\0\0".to_vec();
        svm.extend_from_slice(&[0x90; 512]);
        let png = [0x89u8, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0];
        let odt = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                b"<office:text><text:p>hi</text:p></office:text>",
            ),
            ("ObjectReplacements/Object 1", &svm),
            ("Thumbnails/thumbnail.png", &png),
            ("Object 1/content.xml", b"<math/>"),
        ]);
        let x = extract("c.odt", &odt, &Limits::default());
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        let hwpx = build_zip(&[
            ("mimetype", b"application/hwp+zip"),
            (
                "Contents/section0.xml",
                b"<hs:sec><hp:p><hp:t>hi</hp:t></hp:p></hs:sec>",
            ),
            (
                "BinData/image1.bmp",
                &[
                    b'B', b'M', 0x46, 0, 0, 0, 0, 0, 0, 0, 0x36, 0, 0, 0, 0x28, 0,
                ],
            ),
            ("Preview/PrvImage.png", &png),
            ("Preview/PrvText.txt", b"hi"),
        ]);
        let x = extract("d.hwpx", &hwpx, &Limits::default());
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        // Audio/video magic outside the media folders is still inspected.
        let docx = build_zip(&[("[Content_Types].xml", CT), ("word/embeddings/x.bin", &mp4)]);
        let x = extract("e.docx", &docx, &Limits::default());
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
    }

    #[test]
    fn package_internal_parts_are_not_uninspectable() {
        assert!(is_package_internal(
            "xl/printersettings/printersettings1.bin"
        ));
        assert!(is_package_internal("word/fonts/font1.odttf"));
        assert!(is_package_internal("layout-cache"));
        assert!(!is_package_internal("xl/vbaproject.bin"));
        assert!(!is_package_internal("word/embeddings/oleobject1.bin"));
        assert!(!is_package_internal("fonts/secret.csv"));
    }
}
