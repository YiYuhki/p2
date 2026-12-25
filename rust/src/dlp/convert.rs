//! Formats that are not read here are turned into PNG or text by external
//! programs:
//!
//!   HEIC/AVIF  -> libheif  (heif-dec, or heif-convert on older versions)
//!   PDF pages  -> poppler  (pdftoppm; renders JBIG2, JPEG 2000, fax data of
//!                 mixed kinds, files restricted by an owner password, ...
//!                 anything poppler can open)
//!   PDF text   -> poppler  (pdftotext; for files the built-in parser rejects)
//!
//! Without a program the files it is for are reported as uninspectable.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::extract::Deadline;
use super::pdf::MAX_IMAGES;
use super::process::{find_tool, run_tool, Slots, ToolError, ToolLimits};
use super::tempdir::WorkDir;

#[derive(Debug)]
pub(super) struct Converter {
    pub heif: Option<PathBuf>,
    pub pdf_render: Option<PathBuf>,
    pub pdf_text: Option<PathBuf>,
    /// The long side of rendered pages in pixels.
    pub scale_to: usize,
    /// Pages rendered per PDF.
    pub max_pages: usize,
    slots: Slots,
}

/// The names of the programs in the configuration: "" to look for them, "none"
/// for none.
#[derive(Clone, Debug, Default)]
pub struct ConverterOptions {
    pub heif_command: String,
    pub pdf_render_command: String,
    pub pdf_text_command: String,
    /// 0: 2400, about A4 at 200 dpi.
    pub scale_to: usize,
    /// 0: 10.
    pub max_pages: usize,
}

/// The text taken from a tool.
pub(super) const MAX_TEXT: usize = 32 << 20;
/// The size of all pictures taken from one.
const MAX_PICTURES: u64 = 256 << 20;

/// What poppler made of a PDF. What was not asked for is empty.
#[derive(Default)]
pub(super) struct Pdf {
    pub text: String,
    /// There is more text than is read.
    pub text_cut: bool,
    /// Why there is no text.
    pub text_failed: Option<ToolError>,
    /// The pages rendered, one picture each.
    pub pages: Vec<Vec<u8>>,
    /// Why there are none, or not all of those asked for.
    pub pages_failed: Option<ToolError>,
    /// There are more pages.
    pub pages_left: bool,
}

impl Converter {
    pub fn new(o: &ConverterOptions, processes: usize) -> Converter {
        let or = |n, default| if n == 0 { default } else { n };
        Converter {
            heif: find_tool(&o.heif_command, &["heif-dec", "heif-convert"], false),
            pdf_render: find_tool(&o.pdf_render_command, &["pdftoppm"], false),
            pdf_text: find_tool(&o.pdf_text_command, &["pdftotext"], false),
            scale_to: or(o.scale_to, 2400),
            max_pages: or(o.max_pages, 10),
            slots: Slots::new(processes),
        }
    }

    /// Converts a HEIC/AVIF file (which may hold several pictures) to PNG; true
    /// if there are more. `time` is told how long each program ran.
    pub fn heif(
        &self,
        data: &[u8],
        sender: &str,
        deadline: &Deadline,
        time: &dyn Fn(&str, Duration),
    ) -> Result<(Vec<Vec<u8>>, bool), ToolError> {
        let program = self.heif.as_deref();
        let program = program.ok_or_else(not_installed)?;
        let _slot = self
            .slots
            .take(sender, deadline)
            .ok_or(ToolError::Timeout)?;
        let dir = WorkDir::new()?;
        let input = dir.write("in.heic", data)?;
        let out = dir.path().join("out.png");
        run(
            program,
            &[input.as_os_str(), out.as_os_str()],
            deadline,
            &|t| time("heif", t),
        )?;
        let pictures = pictures_in(dir.path(), "out")?;
        if pictures.0.is_empty() {
            return Err(ToolError::Failed("no picture".into()));
        }
        Ok(pictures)
    }

    /// Reads the text of a PDF if `with_text`, and renders its first pages in
    /// gray if `with_pages`.
    pub fn pdf(
        &self,
        data: &[u8],
        sender: &str,
        with_text: bool,
        with_pages: bool,
        deadline: &Deadline,
        time: &dyn Fn(&str, Duration),
    ) -> Pdf {
        let mut p = Pdf::default();
        let slot = self.slots.take(sender, deadline).ok_or(ToolError::Timeout);
        let input = slot.and_then(|slot| {
            let dir = WorkDir::new()?;
            Ok((slot, dir.write("in.pdf", data)?, dir))
        });
        let (_slot, input, dir) = match input {
            Ok(i) => i,
            Err(e) => {
                p.text_failed = with_text.then(|| e.clone());
                p.pages_failed = with_pages.then_some(e);
                return p;
            }
        };
        let time = |t| time("pdf", t);
        // The pages there are: a form feed follows the text of each.
        let mut count = None;
        if with_text {
            match self.pdf_text(&input, deadline, &time) {
                Ok((text, cut)) => {
                    count = (!cut).then(|| text.matches('\x0c').count());
                    (p.text, p.text_cut) = (text, cut);
                }
                Err(e) => p.text_failed = Some(e),
            }
        }
        if with_pages {
            match self.render(&input, dir.path(), deadline, &time) {
                Ok(pages) => p.pages = pages,
                Err(e) => p.pages_failed = Some(e),
            }
            let n = p.pages.len();
            let most = self.max_pages.min(MAX_IMAGES);
            p.pages_left = count.map_or(n >= most, |c| c > most);
            if p.pages_failed.is_none() && n < count.map_or(1, |c| c.clamp(1, most)) {
                p.pages_failed = Some(ToolError::Failed("pages missing".into()));
            }
        }
        p
    }

    /// The text of all pages, and whether there is more.
    fn pdf_text(
        &self,
        input: &Path,
        deadline: &Deadline,
        time: &dyn Fn(Duration),
    ) -> Result<(String, bool), ToolError> {
        let program = self.pdf_text.as_deref().ok_or_else(not_installed)?;
        let args = [
            OsStr::new("-enc"),
            OsStr::new("UTF-8"),
            input.as_os_str(),
            OsStr::new("-"),
        ];
        let (out, cut) = run(program, &args, deadline, time)?;
        Ok((String::from_utf8_lossy(&out).into_owned(), cut))
    }

    fn render(
        &self,
        input: &Path,
        dir: &Path,
        deadline: &Deadline,
        time: &dyn Fn(Duration),
    ) -> Result<Vec<Vec<u8>>, ToolError> {
        let program = self.pdf_render.as_deref().ok_or_else(not_installed)?;
        let most = self.max_pages.min(MAX_IMAGES).to_string();
        let scale = self.scale_to.to_string();
        let out = dir.join("p");
        let mut args = ["-scale-to", &scale, "-gray", "-png", "-f", "1", "-l", &most]
            .map(OsStr::new)
            .to_vec();
        args.extend([input.as_os_str(), out.as_os_str()]);
        run(program, &args, deadline, time)?;
        Ok(pictures_in(dir, "p")?.0)
    }
}

fn not_installed() -> ToolError {
    ToolError::Failed("not installed".into())
}

/// Runs a converter: what it writes, and whether there was more.
fn run(
    program: &Path,
    args: &[&OsStr],
    deadline: &Deadline,
    time: &dyn Fn(Duration),
) -> Result<(Vec<u8>, bool), ToolError> {
    let start = std::time::Instant::now();
    let o = run_tool(
        program,
        args,
        b"",
        MAX_TEXT,
        ToolLimits::default(),
        deadline,
    );
    time(start.elapsed());
    let o = o?;
    if !o.success {
        let err = String::from_utf8_lossy(&o.err);
        // (What counts may follow warnings.)
        let password = |l: &&str| l.to_ascii_lowercase().contains("password");
        let line = err.lines().find(password).or(err.trim().lines().next());
        return Err(ToolError::Failed(line.unwrap_or("").to_string()));
    }
    Ok((o.out, o.overflow))
}

/// The PNG files in `dir` whose names start with `prefix`, by their number,
/// and whether there are more than [`MAX_IMAGES`].
fn pictures_in(dir: &Path, prefix: &str) -> Result<(Vec<Vec<u8>>, bool), ToolError> {
    let mut files: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let base = name.strip_suffix(".png")?;
            let number = base.rsplit(['-', '_']).next()?.parse().unwrap_or(0);
            base.starts_with(prefix).then(|| (number, e.path()))
        })
        .collect();
    files.sort();
    let more = files.len() > MAX_IMAGES;
    files.truncate(MAX_IMAGES);
    let (mut out, mut total) = (Vec::new(), 0);
    for (_, f) in files {
        total += std::fs::metadata(&f)?.len();
        if total > MAX_PICTURES {
            return Err(ToolError::Failed("pictures too large".into()));
        }
        out.push(std::fs::read(f)?);
    }
    Ok((out, more))
}
