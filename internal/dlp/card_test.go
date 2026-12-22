package dlp

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// numericSheet builds an xlsx (or ods) sheet of rows x 4 random numeric
// cells of 4-5 digits.
func numericSheet(t *testing.T, rows int, ods bool, extra string) []byte {
	t.Helper()
	rnd := rand.New(rand.NewSource(1))
	var b strings.Builder
	for r := 0; r < rows; r++ {
		if ods {
			b.WriteString("<table:table-row>")
		} else {
			fmt.Fprintf(&b, `<row r="%d">`, r+1)
		}
		for c := 0; c < 4; c++ {
			v := fmt.Sprint(1000 + rnd.Intn(99000))
			if ods {
				fmt.Fprintf(&b, `<table:table-cell office:value-type="float" office:value="%s"><text:p>%s</text:p></table:table-cell>`, v, v)
			} else {
				fmt.Fprintf(&b, `<c r="%c%d"><v>%s</v></c>`, 'A'+c, r+1, v)
			}
		}
		if ods {
			b.WriteString("</table:table-row>")
		} else {
			b.WriteString("</row>")
		}
	}
	if ods {
		return zipOrdered(t, []zipEntry{{"mimetype", []byte("application/vnd.oasis.opendocument.spreadsheet")},
			{"content.xml", []byte("<office:document-content><table:table>" + b.String() +
				"<table:table-row><table:table-cell><text:p>" + extra + "</text:p></table:table-cell></table:table-row></table:table></office:document-content>")}})
	}
	return zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"xl/worksheets/sheet1.xml", []byte("<worksheet><sheetData>" + b.String() + "</sheetData></worksheet>")},
		{"xl/sharedStrings.xml", []byte("<sst><si><t>" + extra + "</t></si></sst>")}})
}

// (b) from the Rust review: numbers in neighbouring cells must not combine
// into a card number, and space-separated card numbers need the exact
// 4-4-4-4 (Amex 4-6-5) grouping. Real card numbers in a cell are found.
func TestCreditCardNotFromSpreadsheetCells(t *testing.T) {
	for _, ods := range []bool{false, true} {
		rep := scanRaw(t, attachmentsMail(map[string][]byte{"n.xlsx": numericSheet(t, 20000, ods, "합계")}))
		if f, ok := ids(rep.Findings)["credit_card"]; ok {
			t.Errorf("ods=%v: credit_card false positive from numeric cells: %+v", ods, f)
		}
		rep = scanRaw(t, attachmentsMail(map[string][]byte{"c.xlsx": numericSheet(t, 100, ods, "카드번호 4111 1111 1111 1111")}))
		if _, ok := ids(rep.Findings)["credit_card"]; !ok {
			t.Errorf("ods=%v: card number in a cell missed", ods)
		}
	}
	s := newScanner(t)
	for text, want := range map[string]bool{
		// Luhn-valid digit sequences that are not card numbers:
		"5469\t5473\t2353\t10006":      false, // cells
		"5469\n5473\n2353\n10006":      false, // rows
		"5469 5473 2353 10006":         false, // not 4-4-4-4
		"5469-5473-2353-10006":         false,
		"12 5469 5473 2353 1007 31":    false, // part of a longer run of numbers
		"5469 5473 2353 1007 31":       false,
		"12 5469 5473 2353 1007":       false,
		"카드 5469 5473 2353 1007":       true,
		"카드 4111 1111 1111 1111 결제":    true,
		"카드: 4111-1111-1111-1111":      true,
		"card 4111111111111111":        true,
		"amex 3782 822463 10005":       true,
		"amex 3782-822463-10005":       true,
		"카드 5555 5555 5555 4444, 유효기간": true,
	} {
		_, got := ids(s.ScanText("t", text))["credit_card"]
		if got != want {
			t.Errorf("%q: credit_card = %v, want %v", text, got, want)
		}
	}
}
