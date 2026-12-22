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

// M1: the trailing guard of the grouped-card pattern rejected any number
// followed by a space and a digit, so a card followed by its expiry date,
// CVC or a short number was missed, as were 19-digit and Diners groupings
// and separators other than one space or dash. Separators of up to three
// spaces, tabs, dashes or dots now join digit groups in free text (cell
// boundaries never do), and only a longer run of same-style groups rejects
// a card.
func TestCreditCardFreeTextForms(t *testing.T) {
	s := newScanner(t)
	for text, want := range map[string]bool{
		"카드번호 4111 1111 1111 1111 12/27":                  true,
		"카드번호: 4111-1111-1111-1111 12/27 CVC 123":         true,
		"카드번호 4111111111111111 1227":                      true,
		"카드번호 6212 3456 7890 1234 569":                    true, // 19 digits, 4-4-4-4-3
		"다이너스 카드 3056 930902 5904":                        true, // Diners 4-6-4
		"카드 결제 1 4111 1111 1111 1111":                     true,
		"카드번호 4111.1111.1111.1111":                        true,
		"카드번호 4111  1111  1111  1111":                     true, // double spaces
		"카드번호 4111 - 1111 - 1111 - 1111":                  true,
		"카드번호 4111-1111 1111.1111":                        true, // mixed separators
		"카드번호\t4111\t1111\t1111\t1111 입니다":                true, // tabs in free text
		"4111 1111 1111 1111":                             true, // canonical grouping needs no keyword
		"결제 5555-5555-5555-4444 (유효기간 12/27)":             true,
		"카드번호 4111 1111 1111 1111 123":                    true,  // CVC after the number (4-4-4-4-3 fails Luhn)
		"4111 1111 1111 1111 123":                         false, // a short trailing group needs a keyword
		"카드 4111 1111 1111 1111 1234":                     false, // 4+ digit group of the same style: a longer run
		"카드 123 4111 1111 1111 1111":                      false, // 3+ digit group before: a longer run
		"4111.1111.1111.1111":                             false, // unusual separators need a keyword
		"4111 1111 1111 1111 12":                          false, // short same-style group without a keyword
		"카드 1234 4111 1111 1111 1111":                     false,
		"카드 4111 1111 1111 1111 1111 1111":                false, // serial / table row
		"카드 4111\x1f1111\x1f1111\x1f1111":                 false, // cell boundaries never join
		"카드 4111\n1111\n1111\n1111":                       false,
		"카드 4111    1111    1111    1111":                 false, // 4 spaces: column alignment
		"카드번호 6212 3456 7890 1234 563":                    false, // Luhn fails
		"카드 3056 930902 59041":                            false,
		"카드 4111 111111 11111":                            false, // 4-6-5 is Amex only
		"amex 3782 822463 10005, diners 3056 930902 5904": true,
	} {
		_, got := ids(s.ScanText("t", text))["credit_card"]
		if got != want {
			t.Errorf("%q: credit_card = %v, want %v", text, got, want)
		}
	}
	// A cellSep byte in the input is invisible, so the digits around it are
	// one number to a reader: it is removed, not treated as a boundary.
	for _, raw := range []string{"카드번호 4111\x1f1111\x1f1111\x1f1111\n", "카드번호 4111 1111\x1f 1111 1111\n"} {
		rep := scanRaw(t, attachmentsMail(map[string][]byte{"c.txt": []byte(raw)}))
		if _, ok := ids(rep.Findings)["credit_card"]; !ok {
			t.Errorf("%q: card hidden by an input cell separator", raw)
		}
	}
	// Cells of an HTML table and of a TSV file are boundaries.
	html := "From: a@corp.example\nContent-Type: text/html\n\n<table><tr><td>5469</td><td>5473</td><td>2353</td><td>1007</td></tr></table>\n"
	if _, ok := ids(scanRaw(t, html).Findings)["credit_card"]; ok {
		t.Error("HTML table cells joined into a card number")
	}
	tsv := "a\tb\tc\td\n5469\t5473\t2353\t1007\n"
	if _, ok := ids(scanRaw(t, attachmentsMail(map[string][]byte{"t.tsv": []byte(tsv)})).Findings)["credit_card"]; ok {
		t.Error("TSV columns joined into a card number")
	}
}

// LOW: the card keyword "pan" matched inside words ("company", "japan",
// "panel"), so any contiguous Luhn-valid number near them was a card.
// ASCII keywords match as words; Hangul keywords still match anywhere.
func TestCardKeywordWordBoundary(t *testing.T) {
	s := newScanner(t)
	for text, want := range map[string]bool{
		"Shipment ref 4532015112830366 for ACME Company Ltd.": false,
		"Order 4532015112830366 shipped to Japan":             false,
		"Panel id 4532015112830366":                           false,
		"PAN: 4532015112830366":                               true,
		"pan=4532015112830366":                                true,
		"Card 4532015112830366":                               true,
		"카드번호4532015112830366":                                true, // Hangul keyword as a substring
		"신용카드로 4532015112830366":                              true,
		"Mastercard 4532015112830366":                         true,
		"cards on file: 4532015112830366":                     true,
		"Expiry 12/27 4532015112830366":                       true,
		"credit 4532015112830366":                             true,
		// camelCase and concatenated keys: long keywords are substrings,
		// short ones accept a lower→Upper transition as a boundary.
		"DebitCard: 4532015112830366":            true,
		`{"debitCardNumber":"4532015112830366"}`: true,
		"giftCardNo 4532015112830366":            true,
		"cardPan=4532015112830366":               true,
		"userPAN 4532015112830366":               true,
		"panNo: 4532015112830366":                true,
		"cvvCode 123 ref 4532015112830366":       true,
		"JAPAN office ref 4532015112830366":      false,
		"Company: ACME, ref 4532015112830366":    false,
		"companyName ACME ref 4532015112830366":  false,
		"Panels shipped, ref 4532015112830366":   false,
		"expectedShipping ref 4532015112830366":  false,
		// LOW-1: long keywords must start a word (or a camelCase hump).
		"discard 4532015112830366":                false,
		"scorecard 4532015112830366":              false,
		"postmaster ref 4532015112830366":         false,
		"webmaster ref 4532015112830366":          false,
		"accredited lab ref 4532015112830366":     false,
		"envisaged order 4532015112830366":        false,
		"debitCardNumber 4532015112830366":        true,
		"creditCard=4532015112830366":             true,
		"MasterCard 4532015112830366":             true,
		"expiry 4532015112830366":                 true,
		"ref 4532015112830366 (credit)":           true,
		"카드 4532015112830366":                     true,
		"Hidden discard 4532015112830366 discard": false,
	} {
		_, got := ids(s.ScanText("t", text))["credit_card"]
		if got != want {
			t.Errorf("%q: credit_card = %v, want %v", text, got, want)
		}
	}
}

// Parity with the Rust review: the account part of a printed German or
// Austrian IBAN is a 4-4-4-4 group run after the 2-digit check group, and
// some pass the issuer and Luhn checks. A grouped candidate right after
// "CC00" (two uppercase letters, two digits) is not a card, keyword or not.
func TestIBANNotCreditCard(t *testing.T) {
	// The review's AT example fails Luhn; AT61 4532 ... models one that
	// passes.
	for _, d := range []string{"2253191126287215", "4532015112830366"} {
		if !validCard(d) {
			t.Fatalf("%s no longer models the case (not a valid card number)", d)
		}
	}
	s := newScanner(t)
	for text, want := range map[string]bool{
		"IBAN: DE87 2253 1911 2628 7215 50":          false,
		"IBAN AT23 3427 3174 8622 9229":              false,
		"카드 결제 계좌 IBAN: DE87 2253 1911 2628 7215 50": false,
		"card refund to AT23 3427 3174 8622 9229":    false,
		"카드번호 2253 1911 2628 7215":                   true, // the same digits alone are a card
		"카드번호 87 2253 1911 2628 7215":                true, // no country code
		// Only a whole, valid IBAN of a known country is exempt; anything
		// else is an ordinary candidate (a short leading group joined by the
		// card's separator needs a keyword, exactly as "87 2253 ..." does).
		"IBAN AT45 4532 0151 1283 0366":        false, // valid AT IBAN, card-valid BBAN
		"card AT45 4532 0151 1283 0366":        false,
		"card AB12 4111 1111 1111 1111":        true, // AB is not an IBAN country
		"카드번호 AB12 4111 1111 1111 1111":        true,
		"card number DE00 4111 1111 1111 1111": true, // DE is 22 long, bad checksum
		"card AT00 4532 0151 1283 0366":        true, // AT length ok, bad checksum
		"card AT45 4532 0151 1283 0366 77":     true, // run longer than an AT IBAN
		"카드번호 GB12 4111 1111 1111 1111":        true,
	} {
		_, got := ids(s.ScanText("t", text))["credit_card"]
		if got != want {
			t.Errorf("%q: credit_card = %v, want %v", text, got, want)
		}
	}
}

// The word-start rule looks at the whole text: a context window that begins
// inside "discard" must not turn its "card" into a word start.
func TestCardKeywordWindowEdgeNotABoundary(t *testing.T) {
	num := "4532015112830366"
	for _, prefix := range []string{"dis", "Dis"} {
		text := prefix + "card" + strings.Repeat(" ", contextWindow-len("card")) + num
		start := strings.Index(text, num)
		if start-contextWindow != len(prefix) {
			t.Fatalf("bad fixture: window starts at %d", start-contextWindow)
		}
		if hasContext(text, asciiLower(text), start, start+len(num), []string{"card"}) {
			t.Errorf("%q: window edge treated as a word boundary", prefix+"card")
		}
	}
	text := "card" + strings.Repeat(" ", contextWindow-len("card")) + num
	if !hasContext(text, asciiLower(text), len(text)-len(num), len(text), []string{"card"}) {
		t.Error("keyword at the window edge and text start must match")
	}
}
