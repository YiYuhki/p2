package outbound

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/dlp"
	"github.com/yiyuhki/p2/internal/store"
)

// detectionCase is one row of internal/dlp/testdata/detection/cases.json,
// the table the Go and Rust scanners are both tested with (see the README
// there for the format).
type detectionCase struct {
	Name   string         `json:"name"`
	Kind   string         `json:"kind"`
	Head   string         `json:"head"`
	Row    string         `json:"row"`
	N      int            `json:"n"`
	Tail   string         `json:"tail"`
	Action string         `json:"action"`
	Counts map[string]int `json:"counts"`
	None   []string       `json:"none"`
}

const detectionDir = "../dlp/testdata/detection"

var (
	caseToken = regexp.MustCompile(`\{[^{}]*\}`)
	caseCount = regexp.MustCompile(`^(\d+)\+(\d*)i$`)
	allDigits = regexp.MustCompile(`^[1-9][0-9]*$`)
)

func (c detectionCase) text() string {
	var b strings.Builder
	b.WriteString(c.Head)
	for i := range c.N {
		b.WriteString(caseToken.ReplaceAllStringFunc(c.Row, func(t string) string {
			t = t[1 : len(t)-1]
			if m := caseCount.FindStringSubmatch(t); m != nil {
				base, _ := strconv.Atoi(m[1])
				step := 1
				if m[2] != "" {
					step, _ = strconv.Atoi(m[2])
				}
				return fmt.Sprintf("%0*d", len(m[1]), base+step*i)
			}
			alts := strings.Split(t, "|")
			return alts[i%len(alts)]
		}))
	}
	return b.String() + c.Tail
}

func caseCells(line string) []string {
	if strings.Contains(line, "\t") {
		return strings.Split(line, "\t")
	}
	return strings.Split(line, ",")
}

func caseZip(t *testing.T, parts ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	parts = append([]string{"[Content_Types].xml",
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`}, parts...)
	for i := 0; i < len(parts); i += 2 {
		w, err := zw.Create(parts[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(parts[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// caseXLSX writes the lines as Excel does: strings stored once in
// sharedStrings.xml (after the sheet), numbers in place, no cell elements
// for empty cells; "=F=>V" is formula F with cached value V.
func caseXLSX(t *testing.T, lines []string) []byte {
	var sheet, sst strings.Builder
	index := map[string]int{}
	for r, line := range lines {
		fmt.Fprintf(&sheet, `<row r="%d">`, r+1)
		for i, v := range caseCells(line) {
			ref := fmt.Sprintf("%c%d", 'A'+i, r+1)
			switch f, val, formula := strings.Cut(v, "=>"); {
			case v == "":
			case formula:
				fmt.Fprintf(&sheet, `<c r="%s" t="str"><f>%s</f><v>%s</v></c>`, ref, html.EscapeString(f[1:]), html.EscapeString(val))
			case allDigits.MatchString(v):
				fmt.Fprintf(&sheet, `<c r="%s"><v>%s</v></c>`, ref, v)
			default:
				k, ok := index[v]
				if !ok {
					k = len(index)
					index[v] = k
					fmt.Fprintf(&sst, `<si><t>%s</t></si>`, html.EscapeString(v))
				}
				fmt.Fprintf(&sheet, `<c r="%s" t="s"><v>%d</v></c>`, ref, k)
			}
		}
		sheet.WriteString("</row>")
	}
	return caseZip(t, "xl/worksheets/sheet1.xml", "<worksheet><sheetData>"+sheet.String()+"</sheetData></worksheet>",
		"xl/sharedStrings.xml", "<sst>"+sst.String()+"</sst>")
}

func caseDOCX(t *testing.T, lines []string) []byte {
	para := func(s string) string {
		s = strings.ReplaceAll(html.EscapeString(s), "\u2011", "</w:t><w:noBreakHyphen/><w:t>")
		return "<w:p><w:r><w:t>" + s + "</w:t></w:r></w:p>"
	}
	var b strings.Builder
	table := false
	for _, line := range lines {
		if row := strings.Contains(line, "\t"); row != table {
			b.WriteString(map[bool]string{true: "<w:tbl>", false: "</w:tbl>"}[row])
			table = row
		}
		if !table {
			b.WriteString(para(line))
			continue
		}
		b.WriteString("<w:tr>")
		for _, v := range strings.Split(line, "\t") {
			b.WriteString("<w:tc>" + para(v) + "</w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	if table {
		b.WriteString("</w:tbl>")
	}
	return caseZip(t, "word/document.xml", "<w:document><w:body>"+b.String()+"</w:body></w:document>")
}

func (c detectionCase) message(t *testing.T) string {
	text := c.text()
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	var msg string
	switch c.Kind {
	case "body":
		msg = mail("t", text)
	case "html":
		var b strings.Builder
		b.WriteString("<html><body>\n<table>\n")
		for _, line := range lines {
			b.WriteString(" <tr>\n")
			for _, v := range strings.Split(line, "\t") {
				b.WriteString("  <td width=\"64\">\n   <p>" + html.EscapeString(v) + "</p>\n  </td>\n")
			}
			b.WriteString(" </tr>\n")
		}
		b.WriteString("</table></body></html>")
		msg = strings.Replace(mail("t", b.String()), "text/plain", "text/html", 1)
	case "p":
		msg = strings.Replace(mail("t", "<html><body>\n<p>"+strings.ReplaceAll(html.EscapeString(strings.Join(lines, "\n")),
			"\n", "</p>\n<p>")+"</p>\n</body></html>"), "text/plain", "text/html", 1)
	case "source":
		msg = strings.Replace(mail("t", text), "text/plain", "text/html", 1)
	case "txt":
		msg = withAttachment("t.txt", []byte(text))
	case "csv":
		msg = withAttachment("t.csv", []byte(strings.ReplaceAll(text, "\t", ",")))
	case "tsv":
		msg = withAttachment("t.tsv", []byte(text))
	case "xlsx":
		msg = withAttachment("t.xlsx", caseXLSX(t, lines))
	case "docx":
		msg = withAttachment("t.docx", caseDOCX(t, lines))
	case "file":
		data, err := os.ReadFile(filepath.Join(detectionDir, c.Name))
		if err != nil {
			t.Fatal(err)
		}
		msg = withAttachment(c.Name, data)
	default:
		t.Fatalf("unknown kind %q", c.Kind)
	}
	return strings.ReplaceAll(msg, "\n", "\r\n")
}

// TestDetectionTable runs the shared table with the default thresholds and
// actions.
func TestDetectionTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(detectionDir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []detectionCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	sc, err := dlp.NewScanner(dlp.Options{ScanAttachments: true, CombinePII: true})
	if err != nil {
		t.Fatal(err)
	}
	svc := New(sc, store.NewMemory(), nil, &mailbox{}, Options{Actions: config.DLPActions{High: config.ActionHold,
		Medium: config.ActionNotify, Low: config.ActionAllow, Uninspectable: config.ActionNotify}}, slog.New(slog.DiscardHandler))
	for _, c := range cases {
		t.Run(c.Kind+"/"+c.Name, func(t *testing.T) {
			rep := sc.ScanMessage(context.Background(), []byte(c.message(t)))
			got := map[string]int{}
			for _, f := range rep.Findings {
				if f.Detector == "pii_combination" {
					got[f.Detector] = 1
				} else {
					got[f.Detector] = max(got[f.Detector], f.Count)
				}
			}
			act := svc.Decide(rep)
			ok := act == c.Action && len(rep.Uninspectable) == 0
			for id, n := range c.Counts {
				ok = ok && got[id] == n
			}
			for _, id := range c.None {
				ok = ok && got[id] == 0
			}
			if !ok {
				t.Errorf("%s, want %s %v, none of %v; got %v %v", act, c.Action, c.Counts, c.None, got, rep.Uninspectable)
			}
		})
	}
}
