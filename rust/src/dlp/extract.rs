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
    let mut x = Extractor {
        lim,
        budget: lim.max_inflate,
        out: Extracted::default(),
    };
    x.zip(loc, data, 0);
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

    fn zip(&mut self, loc: &str, data: &[u8], depth: usize) {
        let mut za = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(z) => z,
            Err(_) => return self.problem(loc, "손상된 압축파일"),
        };
        let office = za.file_names().any(|n| {
            matches!(
                n.as_deref(),
                Ok("[Content_Types].xml" | "mimetype" | "META-INF/manifest.xml")
            )
        });
        if office {
            return self.office(loc, &mut za);
        }
        if depth >= self.lim.max_depth {
            return self.problem(loc, "압축 중첩 한도 초과");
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
        let lname = name.to_ascii_lowercase();
        let ext = lname.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        match crate::mimeproc::decode_text(data, None) {
            crate::mimeproc::Decoded::Text(t) => self.add(loc, t),
            other if TEXT_EXTS.contains(&ext) => self.add(loc, other.into_string()),
            _ => self.problem(loc, "텍스트로 해석할 수 없는 파일"),
        }
    }

    /// Text of the XML parts of an OOXML / ODF / HWPX package
    /// (word/document.xml, xl/sharedStrings.xml + sheets, ppt/slides/*.xml,
    /// headers, notes, ...). Pictures are skipped (no OCR in this build).
    fn office(&mut self, loc: &str, za: &mut Archive<'_>) {
        let mut text = String::new();
        let n = za.len();
        for i in 0..n.min(self.lim.max_entries) {
            let (name, encrypted) = match za.by_index_raw(i) {
                Ok(f) => match f.name() {
                    Ok(name) => (name.to_ascii_lowercase(), f.encrypted()),
                    Err(_) => continue,
                },
                Err(_) => continue,
            };
            if !name.ends_with(".xml")
                || name.contains("_rels/")
                || name.contains("theme")
                || name.contains("styles")
                || name.starts_with("[content_types]")
                || name.contains("settings")
                || name.contains("fonttable")
                || name.contains("manifest")
            {
                continue;
            }
            if encrypted {
                self.out
                    .encrypted
                    .push(format!("{loc}: 암호가 설정된 문서"));
                return;
            }
            match self.read(za, i) {
                Ok(b) => {
                    xml_text(&mut text, &b);
                    text.push('\n');
                }
                Err(e) => {
                    self.problem(loc, &e);
                    return;
                }
            }
            if text.len() > self.lim.max_text_per_file {
                break;
            }
        }
        if n > self.lim.max_entries {
            self.problem(loc, "문서 내 항목 수 한도 초과");
        }
        self.add(loc, text);
    }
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

#[cfg(test)]
mod tests {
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
}
