//! What a file is that no parser here reads. Those that may hold what a scan
//! looks for are reported; programs, media and what comes with them are not,
//! nor is any unknown data of a program or its source.

use super::extract::{ext_of, is_image, is_media};
use super::picture;

#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum Kind {
    /// Holds data or documents: always reported.
    Data(&'static str),
    /// Machine code: what is unknown next to it is a program's.
    Program,
    /// Holds none: media, fonts, drawings, caches.
    Other,
    Unknown,
}

/// (where, what stands there, what it is.)
const DATA: &[(usize, &[u8], &str)] = &[
    (0, b"SQLite format 3\0", "SQLite 데이터베이스"),
    (4, b"Standard Jet DB", "Access 데이터베이스"),
    (4, b"Standard ACE DB", "Access 데이터베이스"),
    (0, b"!BDN", "Outlook 데이터 파일"),
    (
        0,
        b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3",
        "OneNote 문서",
    ),
    (0, b"HWP Document File V", "한글 3.0 이하 문서"),
    (0, b"EGGA", "EGG 압축파일"),
    (0, b"ALZ\x01", "ALZ 압축파일"),
    (0, b"\x60\xea", "ARJ 압축파일"),
    (2, b"-lh", "LZH 압축파일"),
    (7, b"**ACE**", "ACE 압축파일"),
    (0x8001, b"CD001", "디스크 이미지"),
    (
        0,
        b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5",
        "KeePass 데이터베이스",
    ),
];

const PROGRAMS: &[&[u8]] = &[
    b"\x7fELF",
    b"MZ",
    b"\xca\xfe\xba\xbe", // Java, and macOS
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\0asm",
    b"dex\n",
    b"JM\x01\0",
    b"BC\xc0\xde",
    b"\x1bLua",
    b"!<arch>\n", // libraries, and .deb
    b"\xed\xab\xee\xdb",
    b"\xde\x12\x04\x95", // translations
    b"\x95\x04\x12\xde",
];

const OTHER: &[(usize, &[u8])] = &[
    // Fonts.
    (0, b"\0\x01\0\0\0"),
    (0, b"OTTO"),
    (0, b"true\0"),
    (0, b"ttcf"),
    (0, b"wOFF"),
    (0, b"wOF2"),
    (0, b"\x80\x01"),
    (0, b"%!PS-AdobeFont"),
    (0, b"%!FontType"),
    (0, b"\x01fcp"),
    (34, b"LP"), // (EOT)
    // Drawings and models.
    (0, b"AC10"),
    (0, b"AC1."),
    (0, b"AC2."),
    (0, b"MC0.0"),
    (0, b"AutoCAD"),
    (0, b"PIAFILEVERSION"),
    (0, b"(DWF V"),
    (0, b"\xff\xfe\xff\x0eS\0k\0e\0t\0c\0h\0U\0p\0"),
    (0, b"V5_CFV2"),
    (0, b"PS\0"),
    (0, b"3D Geometry File Format"),
    (0, b"BLENDER"),
    (0, b"Kaydara FBX Binary"),
    (0, b"glTF"),
    // Pictures and cursors that are not read.
    (0, b"8BPS"),
    (0, b"8BIM"),
    (0, b"gimp xcf"),
    (0, b"FUJIFILMCCD-RAW"),
    (0, b"FOVb"),
    (0, b"IIU\0"),
    (0, b"IIR"),
    (0, b"MMOR"),
    (0, b"v/1\x01"),
    (0, b"DDS "),
    (0, b"icns"),
    (0, b"\0\0\x02\0"),
    (0, b"Xcur"),
    // What systems leave behind.
    (4, b"Bud1"),
    (0, b"\0\x05\x16\x07"),
    (0, b"TZif"),
];

/// Photos that begin like a TIFF file.
const RAW_PHOTOS: &[&str] = &[
    "cr2", "nef", "nrw", "arw", "sr2", "srf", "dng", "pef", "srw", "3fr", "erf", "iiq", "rwl",
];

/// What starts with `head` (64 KiB, or all of it) and has `size` bytes.
pub(super) fn kind(name: &str, head: &[u8], size: u64) -> Kind {
    let at = |i: usize, what: &[u8]| head.get(i..).is_some_and(|b| b.starts_with(what));
    if let Some((.., what)) = DATA.iter().find(|(i, m, _)| at(*i, m)) {
        return Kind::Data(what);
    }
    let compiled = at(2, b"\r\n") && ext_of(name) == "pyc";
    let object = matches!(ext_of(name).as_str(), "obj" | "o" | "lib")
        && [&b"\x64\x86"[..], b"\x4c\x01", b"\x64\xaa", b"\0\0\xff\xff"]
            .iter()
            .any(|m| at(0, m));
    if compiled || object || PROGRAMS.iter().any(|m| at(0, m)) {
        return Kind::Program;
    }
    if picture::magic(head) {
        // One that is damaged, or in a way that is not read.
        return match RAW_PHOTOS.contains(&ext_of(name).as_str()) {
            true => Kind::Other,
            false => Kind::Unknown,
        };
    }
    let public_key = matches!(head, [0x98, _, 4, ..] | [0x99, _, _, 4, ..]); // (PGP)
    if public_key
        || OTHER.iter().any(|(i, m)| at(*i, m))
        || is_image(head)
        || is_media(head)
        || is_certificate(head, size)
        || is_model(head, size)
    {
        return Kind::Other;
    }
    Kind::Unknown
}

/// A certificate, revocation list or public key, or a signature with some, in
/// DER. (Private keys are none: a number comes first.)
fn is_certificate(b: &[u8], size: u64) -> bool {
    let (body, len) = match b {
        [0x30, 0x81, n, body @ ..] => (body, 3 + u64::from(*n)),
        [0x30, 0x82, h, l, body @ ..] => (body, 4 + (u64::from(*h) << 8 | u64::from(*l))),
        [0x30, n @ ..=0x7f, body @ ..] => (body, 2 + u64::from(*n)),
        _ => return false,
    };
    const SIGNED: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
    len == size && (body.first() == Some(&0x30) || body.starts_with(SIGNED))
}

/// A binary STL model: 50 bytes for each of the triangles it counts.
fn is_model(b: &[u8], size: u64) -> bool {
    let n = b.get(80..84).and_then(|n| n.try_into().ok());
    n.is_some_and(|n| 84 + 50 * u64::from(u32::from_le_bytes(n)) == size && size > 84)
}

/// The file belongs to the source of a program.
pub(super) fn is_source(path: &str) -> bool {
    const EXTS: &[&str] = &[
        "rs", "c", "h", "cc", "cpp", "cxx", "hpp", "java", "kt", "scala", "groovy", "py", "pyi",
        "go", "cs", "vb", "php", "rb", "swift", "m", "mm", "pl", "pm", "lua", "ts", "tsx", "jsx",
        "asm", "s", "dart", "r", "jl", "hs", "ml", "vue", "gradle", "cmake", "sln", "vcxproj",
        "csproj", "bat", "cmd", "sh", "vim", "el",
    ];
    const NAMES: &[&str] = &[
        "Makefile",
        "makefile",
        "configure",
        "Dockerfile",
        "package.json",
        "pom.xml",
        "MANIFEST.MF",
    ];
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    EXTS.contains(&ext_of(name).as_str())
        || NAMES.contains(&name)
        || dir.split('/').any(|d| d == ".git" || d == ".svn")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        let iso = [&[0; 0x8001][..], b"CD001\x01"].concat();
        let stl = [&[b'x'; 80][..], &2u32.to_le_bytes(), &[1; 100]].concat();
        let data = |b: &[u8]| matches!(kind("a", b, b.len() as u64), Kind::Data(_));
        assert!(data(b"SQLite format 3\0\x10\0"));
        assert!(data(b"\0\x01\0\0Standard ACE DB\0"));
        assert!(
            data(b"EGGA\0\x01") && data(b"ALZ\x01\n\0") && data(b"\x20\x50-lh5-") && data(&iso)
        );
        for (name, b, want) in [
            ("a", &b"\x7fELF\x02"[..], Kind::Program),
            ("a.dat", b"\xcb\r\r\n\0", Kind::Unknown),
            ("a.pyc", b"\xcb\r\r\n\0", Kind::Program),
            ("a.ttf", b"\0\x01\0\0\0\x0f\0\x80", Kind::Other),
            ("a.dwg", b"AC1032\0\0", Kind::Other),
            (".DS_Store", b"\0\0\0\x01Bud1\0", Kind::Other),
            ("a.stl", &stl, Kind::Other),
            ("a.stl", &stl[1..], Kind::Unknown),
            ("a.cer", b"\x30\x04\x30\x02\x05\0", Kind::Other),
            ("a.pfx", b"\x30\x03\x02\x01\x03", Kind::Unknown),
            ("a.tif", b"II*\0\x08\0\0\0", Kind::Unknown),
            ("a.CR2", b"II*\0\x10\0\0\0CR\x02\0", Kind::Other),
            ("a.dat", b"\x01\x02\x03\x04", Kind::Unknown),
            ("a", b"", Kind::Unknown),
        ] {
            assert_eq!(kind(name, b, b.len() as u64), want, "{name}");
        }
        for (path, want) in [
            ("src/main.rs", true),
            ("a/.git/objects/ab/cd", true),
            ("명단.xyz", false),
            ("a.git/x", false),
        ] {
            assert_eq!(is_source(path), want, "{path}");
        }
    }
}
