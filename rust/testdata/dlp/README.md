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
Ghostscript, pdfTeX, R, Pillow, tar and 7-Zip. All personal data is made up.
They are the seeds of src/dlp/fuzz.rs as well.
