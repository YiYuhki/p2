# What the Go version found

`go.jsonl` has a line for each file in `files`: its texts, pictures and problems
as the Go version of this program extracted them, and the findings of a mail
with it. `same_as_go` (src/dlp/fixtures.rs) compares; `differs` names what is
different on purpose, and why. `inflated` is the share of the inflate budget
used, `grid` the tenfold mean brightness of 4 x 4 parts of a picture as text
recognition gets it.

`patterns.json` has patterns that Go's regexp compiled, with their matches in
some texts, or refused (`same_as_go` in src/dlp/pattern.rs).

The files are synthetic: made by the tests of the Go version, LibreOffice,
Ghostscript, pdfTeX, R, Pillow, tar and 7-Zip. All personal data is made up. The `.rar` files are test archives of rarfile 4.5
(https://pypi.org/project/rarfile/, ISC licence, Copyright (c) 2005-2024 Marko
Kreen <markokr@gmail.com>).
They are the seeds of src/dlp/fuzz.rs as well.

`encrypted` has the same small file (a page, a picture, a form field) in every
kind of encryption that needs no password to open, and `password.pdf`, which
does. Made with pikepdf for src/dlp/pdf/tests.rs. (Go gave AES-256 to poppler,
and showed encrypted pictures to text recognition as they were.)

`zstd` is made with zstandard for src/dlp/tests.rs; the Go version read none of
these.

`elsewhere.jsonl` has the same for samples of other projects whose licences do
not suit this one, by the SHA-256 of the file: HWP 5 documents of pyhwp
(https://github.com/mete0r/pyhwp, AGPL, commit 83239f0d), 7-Zip archives of
py7zr (https://github.com/miurahr/py7zr, LGPL, commit 49ac9a43) and the larger
ones of rarfile. With those in a directory:

    DLP_SAMPLES=directory cargo test elsewhere -- --ignored --nocapture
