//! Formats that are not read here are turned into PNG or text by external
//! programs:
//!
//!   HEIC/AVIF  -> libheif  (heif-dec, or heif-convert on older versions)
//!   PDF pages  -> poppler  (pdftoppm; renders JBIG2, JPEG 2000, fax data of
//!                 mixed kinds, files restricted by an owner password, ...
//!                 anything poppler can open)
//!   PDF text   -> poppler  (pdftotext; for files the built-in parser rejects)
//!
//! Without a program the files it is for are reported as uninspectable. The
//! same as the Go internal/dlp/convert.go.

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

/// The pages of a PDF.
pub(super) struct Pages {
    /// The text, if it was asked for.
    pub text: String,
    /// There is more text than is read.
    pub text_cut: bool,
    pub pages: Result<Vec<Vec<u8>>, ToolError>,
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

    /// Converts a HEIC/AVIF file (which may hold several pictures) to PNG.
    /// `time` is told how long each program ran.
    pub fn heif(
        &self,
        data: &[u8],
        deadline: &Deadline,
        time: &dyn Fn(&str, Duration),
    ) -> Result<Vec<Vec<u8>>, ToolError> {
        let program = self.heif.as_deref();
        let program = program.ok_or_else(|| ToolError::Failed("not installed".into()))?;
        let _slot = self.slots.take(deadline).ok_or(ToolError::Timeout)?;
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
        if pictures.is_empty() {
            return Err(ToolError::Failed("no picture".into()));
        }
        Ok(pictures)
    }

    /// Renders the first pages of a PDF in gray, and reads its text if
    /// `with_text`.
    pub fn pdf(
        &self,
        data: &[u8],
        with_text: bool,
        deadline: &Deadline,
        time: &dyn Fn(&str, Duration),
    ) -> Pages {
        let mut p = Pages {
            text: String::new(),
            text_cut: false,
            pages: Ok(Vec::new()),
        };
        p.pages = self.render(
            data,
            with_text,
            deadline,
            time,
            &mut p.text,
            &mut p.text_cut,
        );
        p
    }

    fn render(
        &self,
        data: &[u8],
        with_text: bool,
        deadline: &Deadline,
        time: &dyn Fn(&str, Duration),
        text: &mut String,
        text_cut: &mut bool,
    ) -> Result<Vec<Vec<u8>>, ToolError> {
        let program = self.pdf_render.as_deref();
        let program = program.ok_or_else(|| ToolError::Failed("not installed".into()))?;
        let _slot = self.slots.take(deadline).ok_or(ToolError::Timeout)?;
        let dir = WorkDir::new()?;
        let input = dir.write("in.pdf", data)?;
        let time = |t| time("pdf", t);
        let (pages, scale) = (self.max_pages.to_string(), self.scale_to.to_string());
        if let Some(tool) = self.pdf_text.as_deref().filter(|_| with_text) {
            let mut args = ["-l", &pages, "-enc", "UTF-8"].map(OsStr::new).to_vec();
            args.extend([input.as_os_str(), OsStr::new("-")]);
            // (A file it cannot read may be rendered all the same.)
            if let Ok((out, cut)) = run(tool, &args, deadline, &time) {
                *text = String::from_utf8_lossy(&out).into_owned();
                *text_cut = cut;
                if cut {
                    return Err(ToolError::Failed("output too large".into()));
                }
            }
        }
        let out = dir.path().join("p");
        let mut args = [
            "-scale-to",
            &scale,
            "-gray",
            "-png",
            "-f",
            "1",
            "-l",
            &pages,
        ]
        .map(OsStr::new)
        .to_vec();
        args.extend([input.as_os_str(), out.as_os_str()]);
        run(program, &args, deadline, &time)?;
        pictures_in(dir.path(), "p")
    }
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
        let line = err.trim().lines().next().unwrap_or("").to_string();
        return Err(ToolError::Failed(line));
    }
    Ok((o.out, o.overflow))
}

/// The PNG files in `dir` whose names start with `prefix`, by their number.
fn pictures_in(dir: &Path, prefix: &str) -> Result<Vec<Vec<u8>>, ToolError> {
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
    files.truncate(MAX_IMAGES);
    let (mut out, mut total) = (Vec::new(), 0);
    for (_, f) in files {
        total += std::fs::metadata(&f)?.len();
        if total > MAX_PICTURES {
            return Err(ToolError::Failed("pictures too large".into()));
        }
        out.push(std::fs::read(f)?);
    }
    Ok(out)
}
