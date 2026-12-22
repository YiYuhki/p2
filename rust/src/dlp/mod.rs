//! Data Loss Prevention: finds personal data and credentials in outgoing mail
//! bodies and attachments. Port of the Go `internal/dlp` text-detection core.
//!
//! Attachments: text files are decoded, ZIP archives and OOXML documents
//! (docx/xlsx/pptx, also ODF/HWPX packages) are unpacked under strict limits
//! ([`extract`]). OCR, PDF, HWP 5 and 7z/RAR extraction are Go-only; those
//! files are reported uninspectable.

mod columns;
mod context;
pub mod detectors;
pub mod extract;
pub mod memory;
mod pattern;
pub mod scan;

pub use detectors::{Detector, Severity};
pub use scan::{test_rule, Finding, Options, Report, Rule, Scanner};

#[cfg(test)]
pub(crate) use {columns::heads_bare_values, context::reference_lines, scan::CELL, scan::TABLE};
