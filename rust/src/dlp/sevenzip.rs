//! 7z, RAR, xz and Zstandard archives, unpacked with the 7-Zip program (there
//! are no decoders for all of them that could be trusted with hostile files in
//! this process). Without it those archives are reported as uninspectable.
//! The same as the Go internal/dlp/archive.go.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::extract::Deadline;
use super::process::{find_tool, run_tool, Slots, ToolError, ToolLimits};
use super::tempdir::WorkDir;

/// The start of an archive for 7-Zip.
pub(super) fn is_archive(b: &[u8]) -> bool {
    b.starts_with(b"7z\xbc\xaf\x27\x1c")
        || b.starts_with(b"Rar!\x1a\x07")
        || b.starts_with(b"\xfd7zXZ\0")
        || b.starts_with(b"\x28\xb5\x2f\xfd")
}

#[derive(Debug)]
pub(super) struct SevenZip {
    pub program: Option<PathBuf>,
    pub timeout: Duration,
    slots: Slots,
}

/// The files of an archive, below a directory that is removed with this.
pub(super) struct Unpacked {
    _dir: WorkDir,
    pub root: PathBuf,
    /// Why some of it is missing or cut short.
    pub failed: Option<Failed>,
    /// No file is longer than this.
    pub longest: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Failed {
    /// The archive is damaged, or packed in a way the program cannot read.
    Damaged,
    /// The program ran into a limit (memory, time, the size of a file).
    Limit,
}

/// Why an archive was not unpacked.
#[derive(Debug, PartialEq)]
pub(super) enum Refused {
    /// It cannot be read ("why").
    Problem(&'static str),
    /// A limit ("why").
    Limit(&'static str),
    Encrypted,
    /// It would take this much, more than is left of the inflate budget.
    Budget(u64),
    /// The scan has no more time.
    Deadline,
}

/// What the entries of an archive say, and are held to.
pub(super) struct Bounds {
    pub files: usize,
    pub budget: u64,
}

impl Bounds {
    /// All entries, directories included.
    pub fn entries(&self) -> usize {
        2 * self.files
    }
}

pub(super) const TOO_MANY: &str = "압축파일 내 파일 수 한도 초과 (검사 생략)";
const TOO_SLOW: &str = "압축 해제 시간 초과 (일부 미검사)";

impl SevenZip {
    /// `command`: the configured program, "" to look for it, "none" for none.
    pub fn new(command: &str, processes: usize) -> SevenZip {
        SevenZip {
            program: find_tool(command, &["7z", "7za", "7zr"], true),
            timeout: Duration::from_secs(60),
            slots: Slots::new(processes),
        }
    }

    /// Unpacks an archive. `time` is called when it takes the program's time.
    pub fn unpack(
        &self,
        name: &str,
        data: &[u8],
        max: &Bounds,
        deadline: &Deadline,
        time: impl FnOnce(Duration),
    ) -> Result<Unpacked, Refused> {
        let none = Refused::Problem("압축 형식 해제 도구(7-Zip) 없음 (검사 불가)");
        let program = self.program.as_deref().ok_or(none)?;
        let _slot = self.slots.take(deadline).ok_or(Refused::Deadline)?;
        let dir = WorkDir::new().and_then(|d| Ok((d.write(&safe_name(name), data)?, d)));
        let (file, dir) = dir.map_err(|_| Refused::Problem("임시 파일 생성 실패"))?;
        let own = deadline.within(self.timeout);
        let late = || {
            if deadline.expired() {
                Refused::Deadline
            } else {
                Refused::Limit(TOO_SLOW)
            }
        };

        // List first: refuse to unpack anything whose declared contents exceed
        // the entry count or what is left of the budget, so a bomb never hits
        // the disk. A listing that fails, is too long or cannot be read
        // unambiguously is refused outright. (Sizes a format cannot declare up
        // front, e.g. a Zstandard stream, are bounded by the size of files
        // below and by the check after unpacking.)
        let ls = match list(program, &file, &own) {
            Ok(ls) if ls.encrypted => return Err(Refused::Encrypted),
            Ok(ls) => ls,
            Err(ToolError::Timeout) => return Err(late()),
            Err(_) => return Err(Refused::Problem("압축파일 목록 확인 실패 (검사 불가)")),
        };
        if ls.files > max.files || ls.entries > max.entries() {
            return Err(Refused::Limit(TOO_MANY));
        }
        if max.budget == 0 || ls.size > max.budget {
            return Err(Refused::Budget(ls.size));
        }
        let mut lim = ToolLimits::default();
        lim.output_file_mb = lim.output_file_mb.min(max.budget.div_ceil(1 << 20));
        let root = dir.path().join("out");
        let mut out = std::ffi::OsString::from("-o");
        out.push(&root);
        // -p (an empty password): never wait for a prompt.
        let mut args = ["x", "-p", "-y", "-bd", "-snl-"].map(OsStr::new).to_vec();
        args.extend([out.as_os_str(), file.as_os_str()]);
        let start = std::time::Instant::now();
        let res = run_tool(program, &args, b"", 0, lim, &own);
        time(start.elapsed());
        // (An error may leave some files: they are read. 1: only warnings, 8: not
        // enough memory.)
        let failed = match res {
            Err(ToolError::Timeout) => return Err(late()),
            Err(ToolError::Failed(_)) => Some(Failed::Damaged),
            Ok(o) => match o.code {
                Some(0 | 1) => None,
                None | Some(8) => Some(Failed::Limit),
                Some(_) => Some(Failed::Damaged),
            },
        };
        Ok(Unpacked {
            _dir: dir,
            root,
            failed,
            longest: lim.output_file_mb << 20,
        })
    }
}

impl Unpacked {
    /// The regular files with their paths, in order. The listing was only a
    /// first check (it is made from the archive and may lie), so what is there
    /// is measured before any of it is read, and refused as a whole when it is
    /// too much.
    pub fn files(&self, max: &Bounds) -> Result<Vec<(String, PathBuf)>, Refused> {
        let (mut entries, mut files, mut total) = (0, 0, 0u64);
        let mut out = Vec::new();
        let mut todo = vec![(String::new(), self.root.clone())];
        while let Some((name, path)) = todo.pop() {
            if !name.is_empty() {
                entries += 1;
                if entries > max.entries() {
                    return Err(Refused::Limit(TOO_MANY));
                }
                let Ok(m) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if m.is_file() {
                    total = total.saturating_add(m.len());
                    files += 1;
                    if files > max.files {
                        return Err(Refused::Limit(TOO_MANY));
                    }
                    if m.len() > 0 {
                        out.push((name, path));
                    }
                    continue;
                }
                if !m.is_dir() {
                    continue;
                }
            }
            let dir = std::fs::read_dir(&path).into_iter().flatten().flatten();
            // (Not more than are allowed, to sort them.)
            let mut below: Vec<_> = dir.take(max.entries() + 1).collect();
            below.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
            todo.extend(below.into_iter().map(|e| {
                let own = e.file_name();
                let own = own.to_string_lossy();
                let sep = if name.is_empty() { "" } else { "/" };
                (format!("{name}{sep}{own}"), e.path())
            }));
        }
        if max.budget == 0 || total > max.budget {
            return Err(Refused::Budget(total));
        }
        Ok(out)
    }
}

/// The start of what `7z l -slt` writes that is read.
const MAX_LISTING: usize = 8 << 20;

/// Lists an archive. One whose names are encrypted cannot be listed at all
/// without a password, which counts as encrypted too.
fn list(program: &Path, file: &Path, deadline: &Deadline) -> Result<Listing, ToolError> {
    let mut args = ["l", "-slt", "-p"].map(OsStr::new).to_vec();
    args.push(file.as_os_str());
    let lim = ToolLimits::default();
    let o = run_tool(program, &args, b"", MAX_LISTING, lim, deadline)?;
    let text = String::from_utf8_lossy(&o.out);
    let failed = |why: &str| Err(ToolError::Failed(why.into()));
    if !o.success {
        let err = String::from_utf8_lossy(&o.err);
        let says = |s: &str| text.contains(s) || err.contains(s);
        if says("Wrong password") || says("Cannot open encrypted archive") {
            return Ok(Listing {
                encrypted: true,
                ..Default::default()
            });
        }
        return failed("7z failed");
    }
    if o.overflow {
        return failed("7z listing output too large");
    }
    parse_listing(&text).ok_or(ToolError::Failed("ambiguous 7z listing".into()))
}

/// What `7z l -slt` says of an archive.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Listing {
    pub encrypted: bool,
    /// Entries that are no directories.
    pub files: usize,
    pub entries: usize,
    /// The sum of the sizes the entries declare.
    pub size: u64,
}

/// Reads the blocks for each entry that follow the "----------" of a listing.
/// Names are chosen by whoever made the archive and may contain line ends, so
/// the structure is checked strictly and any ambiguity is refused:
///   - exactly one separator line;
///   - every block (lines up to an empty line) starts with "Path = ", except
///     the only one of an xz file, which stores no name;
///   - inside a block every line is "Key = value" and no key repeats;
///   - "Folder" and "Attributes" agree on whether an entry is a directory, and
///     a size is a number (or missing).
///
/// Sizes are summed over all entries, directories included, so faking a
/// directory gains nothing.
pub(super) fn parse_listing(s: &str) -> Option<Listing> {
    const SEPARATOR: &str = "----------";
    let lines: Vec<&str> = s
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut separators = (0..lines.len()).filter(|&i| lines[i] == SEPARATOR);
    let Some(sep) = separators.next() else {
        return s.contains("Encrypted = +").then(|| Listing {
            encrypted: true,
            ..Default::default()
        });
    };
    if separators.next().is_some() {
        return None;
    }
    let kind = lines[..sep].iter().find(|l| l.starts_with("Type = "));
    let nameless = matches!(kind, Some(&"Type = xz" | &"Type = zstd"));

    let mut ls = Listing::default();
    for block in lines[sep + 1..].split(|l| l.is_empty()) {
        let (mut keys, mut size) = (HashSet::new(), 0);
        let (mut folder, mut attributes) = (None, None);
        for &line in block {
            let field = line.split_once(" = ");
            if keys.is_empty() {
                let Some((k, _)) = field else {
                    continue; // summary text after the last block
                };
                keys.insert("Path");
                if k == "Path" {
                    continue;
                }
                if !nameless || ls.entries > 0 {
                    return None;
                }
            }
            let (k, v) = field?;
            if !keys.insert(k) {
                return None;
            }
            let v = v.trim();
            match k {
                "Size" if v.is_empty() => {} // known when it is unpacked
                "Size" => size = u64::try_from(v.parse::<i64>().ok()?).ok()?,
                "Folder" => {
                    folder = Some(match v {
                        "+" => true,
                        "-" | "" => false,
                        _ => return None,
                    });
                }
                "Attributes" => attributes = Some(v.starts_with('D')),
                "Encrypted" => ls.encrypted |= v == "+",
                _ => {}
            }
        }
        if keys.is_empty() {
            continue;
        }
        if folder.is_some() && attributes.is_some() && folder != attributes {
            return None;
        }
        ls.entries += 1;
        if !(folder.unwrap_or(false) || attributes.unwrap_or(false)) {
            ls.files += 1;
        }
        ls.size = ls.size.saturating_add(size).min(1 << 62);
    }
    Some(ls)
}

/// The name for the file of an archive: the last part of its own, in
/// characters that cannot put lines into the listing.
fn safe_name(name: &str) -> String {
    let base = name.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let safe: String = base
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' => c,
            _ => '_',
        })
        .collect();
    let safe = safe.trim_start_matches(['.', '-']);
    if safe.is_empty() {
        return "archive".into();
    }
    safe[safe.len().saturating_sub(100)..].into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listings() {
        let head = "7-Zip\n\n--\nPath = a.7z\nType = 7z\n\n----------\n";
        let one = |b: &str| parse_listing(&format!("{head}{b}"));
        let ok = one("Path = a\nSize = 10\nFolder = -\nAttributes = A\nEncrypted = -\n\nPath = d\nFolder = +\nAttributes = D\nSize = 0\n\n");
        assert_eq!(
            ok,
            Some(Listing {
                encrypted: false,
                files: 1,
                entries: 2,
                size: 10
            })
        );
        assert!(one("Path = a\nEncrypted = +\n\n").unwrap().encrypted);
        assert_eq!(
            one("Path = a\r\nSize = \r\n\r\nWarnings: 1\r\n")
                .unwrap()
                .entries,
            1
        );
        for bad in [
            "Path = a\nSize = 1\nSize = 2\n\n",         // a key repeats
            "Path = a\nb\nSize = 1\n\n",                // a line end in a name
            "Path = a\nFolder = +\nAttributes = A\n\n", // they disagree
            "Path = a\nSize = -5\n\n",
            "Path = a\nSize = 99999999999999999999\n\n",
            "Path = a\nFolder = x\n\n",
            "Size = 1\n\n", // no name
            "Path = a\n\n----------\nPath = b\n\n",
        ] {
            assert_eq!(one(bad), None, "{bad:?}");
        }
        assert_eq!(parse_listing("no separator"), None);
        assert!(parse_listing("x\nEncrypted = +\n").unwrap().encrypted);
        let xz = "Type = xz\n\n----------\nSize = 777\n\n";
        assert_eq!(parse_listing(xz).unwrap().size, 777);
        assert_eq!(parse_listing(&format!("{xz}Size = 1\n\n")), None);
        let zstd = "Type = zstd\n\n----------\nSize = \nPacked Size = \n\n";
        assert_eq!(parse_listing(zstd).unwrap().entries, 1);
        let many = "Path = a\nSize = 4611686018427387904\n\n".repeat(3);
        assert_eq!(one(&many).unwrap().size, 1 << 62);
    }

    #[test]
    fn names_are_safe() {
        for (name, want) in [
            ("a.7z", "a.7z"),
            ("../x/고객 명단.7z", "_____.7z"),
            ("a\nPath = b.7z", "a_Path___b.7z"),
            ("--x", "x"),
            ("...", "archive"),
            ("", "archive"),
        ] {
            assert_eq!(safe_name(name), want);
        }
        assert_eq!(safe_name(&"n".repeat(300)).len(), 100);
    }
}
