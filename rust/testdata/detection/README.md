# Shared detection table

`cases.json` is run by `detection_table` (src/outbound.rs) with the default
thresholds and actions; the Go version passed it as well. `own.json` has the
same form and holds what the Go version did not find: cards by the header of
their column, and tables after a table of references (a line `---` starts
another table, in an xlsx another worksheet). All personal data is made up.

| field | meaning |
|---|---|
| `kind` | `body`, `html` (a table), `p` (HTML, a paragraph per line), `source` (HTML as written), `txt`, `csv`, `tsv`, `xlsx`, `docx`: how the text is sent; `file`: the attachment `name` in this directory |
| `head`, `row`, `n`, `tail` | the text: `head`, then `row` for i = 0..n-1, then `tail`. In a row `{2000+i}` / `{2000+7i}` count (padded to the width of the base) and `{a\|b\|c}` cycles. Tabs separate cells; in an xlsx cell `=F=>V` is formula F with value V |
| `action` | the resulting policy action |
| `counts` | exact count per detector (1 for `pii_combination`) |
| `none` | detectors that must not report |

`triggers.json` lists lines that name a document or a reference. The tests
put each of them, and every reference word, before each case that finds
something: none may find less (`reference_words_hide_nothing`,
src/outbound.rs).

The `*-libreoffice` files were saved by LibreOffice Calc from CSV: a payroll
with short bank names, and a customer list whose numbers lost their leading 0.
