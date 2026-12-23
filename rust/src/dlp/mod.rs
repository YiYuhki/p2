//! Data Loss Prevention: finds personal data and credentials in outgoing mail
//! bodies and attachments. Port of the Go `internal/dlp`.
//!
//! [`extract`] pulls the text out of attachments: text files, archives (ZIP,
//! tar, gzip, bzip2; 7z, RAR, xz and Zstandard with 7-Zip), documents (OOXML,
//! ODF, HWPX, HWP 5, old Office files, PDF) and pictures ([`ocr`]), in each
//! other under strict limits. PDF, OLE files and pictures are parsed in child
//! processes with limits of their own ([`child`]), external programs run like
//! that too ([`process`]).

mod bunzip;
mod child;
mod columns;
mod context;
mod convert;
pub mod detectors;
pub mod extract;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod fuzz;
mod inflate;
pub mod memory;
mod ocr;
mod ole;
mod pattern;
mod pdf;
mod picture;
mod process;
pub mod scan;
mod sevenzip;
mod tempdir;
#[cfg(test)]
mod tests;
mod untar;

use std::path::Path;
use std::time::Duration;

pub use child::{parse_here, ParserLimits};
pub use convert::ConverterOptions;
pub use detectors::{Detector, Severity};
pub use ocr::OcrOptions;
pub use process::{run_child, set_program};
pub use scan::{test_rule, Finding, Options, Report, Rule, Scanner};
pub use tempdir::remove_stale_temp;

#[cfg(test)]
pub(crate) use {columns::heads_bare_values, context::reference_lines, scan::CELL, scan::TABLE};

/// The programs and child processes a scanner uses.
#[derive(Debug)]
pub(crate) struct Tools {
    ocr: OcrOptions,
    engine: ocr::Engine,
    converter: convert::Converter,
    parsers: child::Pool,
    seven_zip: sevenzip::SevenZip,
    timer: Option<prometheus::HistogramVec>,
}

impl Tools {
    fn new(o: &Options) -> Tools {
        let ocr = o.ocr.clone().or_default();
        Tools {
            engine: ocr::Engine::new(&ocr),
            converter: convert::Converter::new(&ocr.convert, ocr.max_processes),
            parsers: child::Pool::new(o.parsers.or_default(memory::system_memory())),
            seven_zip: sevenzip::SevenZip::new(&o.sevenzip_command, ocr.max_processes),
            timer: o.timer.clone(),
            ocr,
        }
    }

    /// Records how long a program ran.
    fn time(&self, tool: &str, took: Duration) {
        if let Some(t) = &self.timer {
            t.with_label_values(&[tool]).observe(took.as_secs_f64());
        }
    }
}

/// What a [`Scanner`] works with, for the log.
#[derive(Debug, Clone)]
pub struct Setup {
    pub system_memory_mb: u64,
    pub scan_memory_mb: u64,
    pub parsers: ParserLimits,
    /// The programs found ("none" for those that are not).
    pub heif: String,
    pub pdf_render: String,
    pub pdf_text: String,
    pub archive_7z: String,
}

fn shown(p: &Option<std::path::PathBuf>) -> String {
    let p = p.as_deref().map(Path::display);
    p.map_or("none".into(), |p| p.to_string())
}
