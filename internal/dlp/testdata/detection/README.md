# Shared detection table

`cases.json` is run by both scanners with the default thresholds and actions:
`TestDetectionTable` (internal/outbound/detection_test.go) and
`detection_table` (rust/src/outbound.rs). All personal data is made up.

| field | meaning |
|---|---|
| `kind` | `body`, `html`, `csv`, `tsv`, `xlsx`, `docx`: how the text is sent; `file`: the attachment `name` in this directory |
| `head`, `row`, `n`, `tail` | the text: `head`, then `row` for i = 0..n-1, then `tail`. In a row `{2000+i}` / `{2000+7i}` count (padded to the width of the base) and `{a\|b\|c}` cycles. Tabs separate cells; in an xlsx cell `=F=>V` is formula F with value V |
| `action` | the resulting policy action |
| `counts` | exact count per detector (1 for `pii_combination`) |
| `none` | detectors that must not report |

The `*-libreoffice` files were saved by LibreOffice Calc from CSV: a payroll
with short bank names, and a customer list whose numbers lost their leading 0.
