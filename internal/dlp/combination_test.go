package dlp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// validCorpRegNumber is a 법인등록번호 (DDDDDD-DDDDDDD) whose check digit passes.
func validCorpRegNumber(t *testing.T) string {
	t.Helper()
	for c := 0; c < 10; c++ {
		if v := fmt.Sprintf("110111-012345%d", c); validCorpReg(v) {
			return v
		}
	}
	t.Fatal("no valid corporate registration number")
	return ""
}

func scanBody(s *Scanner, body string) *Report {
	return s.ScanMessage(context.Background(), []byte(
		"From: a@example.com\r\nSubject: t\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"+body))
}

func hasDetector(rep *Report, id string) bool {
	_, ok := ids(rep.Findings)[id]
	return ok
}

// MEDIUM regression: pii_combination raised ordinary B2B mail to high (and
// so held it): a signature with 사업자등록번호 + 법인등록번호, a bank
// account + 사업자등록번호, a number matched both as 사업자등록번호 and as
// an account (double-counted), a phone number taken for an account by a
// bank name that is an ordinary word (우리, 하나, 기업, account manager),
// and 20 quoted "From: name <email>" lines (bulk).
func TestCombinationIgnoresBusinessMail(t *testing.T) {
	s := combineScanner(t)
	if !validBizReg("214-86-18758") {
		t.Fatal("test number is not a valid business registration number")
	}
	corp := validCorpRegNumber(t)
	var quoted strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&quoted, "> From: 담당자%d <person%d@partner%d.example.com>\n", i, i, i)
	}
	for _, body := range []string{
		"감사합니다.\n\n(주)한빛 | 사업자등록번호 214-86-18758 | 법인등록번호 " + corp + "\n",
		"대금은 아래 계좌로 입금 부탁드립니다.\n신한은행 110-123-456789 (주)한빛\n사업자등록번호 214-86-18758\n",
		"우리 회사 사업자등록번호는 214-86-18758 입니다.",
		"김철수 과장 | 한빛기업(주) | M. 010-2345-6789 | 사업자등록번호 214-86-18758",
		quoted.String(),
	} {
		rep := scanBody(s, body)
		if rep.MaxSeverity() >= SeverityHigh || hasDetector(rep, "pii_combination") {
			t.Errorf("escalated to high: %q\n%+v", body, rep.Findings)
		}
	}
}

func TestBankAccountNotPhoneOrBizReg(t *testing.T) {
	s := combineScanner(t)
	for _, text := range []string{
		"하나 더 문의드립니다. 연락처 010-2345-6789",
		"Please call our account manager at 010-2345-6789.",
		"우리 회사 사업자등록번호는 214-86-18758 입니다.",
		"계좌 문의는 02-1234-5678 로 연락 주세요.",
	} {
		if f, ok := ids(s.ScanText("본문", text))["bank_account"]; ok {
			t.Errorf("bank_account in %q: %+v", text, f)
		}
	}
	for _, text := range []string{
		"입금 계좌: 신한 110-123-456789 예금주 홍길동",
		"계좌번호 1002-345-678901",
		"Please transfer to bank account 123-456789-01-234.",
		"IBK 123-456789-01-011",
		// The digits of a valid 사업자등록번호, not in its shape.
		"입금 계좌 2148-61-8758",
	} {
		if _, ok := ids(s.ScanText("본문", text))["bank_account"]; !ok {
			t.Errorf("no bank_account in %q", text)
		}
	}
}

// A real combination (personal identifiers) is still high.
func TestCombinationStillHigh(t *testing.T) {
	s := combineScanner(t)
	rrn := validRRNDigits("900101123456")
	rrn = rrn[:6] + "-" + rrn[6:]
	var phones strings.Builder
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&phones, "고객%d 010-%04d-%04d\n", i, 3000+i, 4000+i)
	}
	for _, body := range []string{
		"주민등록번호 " + rrn + "\n" + phones.String(),
		"주민등록번호 " + rrn + "\n입금 계좌 신한은행 110-123-456789\n",
		"카드번호 4111 1111 1111 1111\n여권번호 M12345678\n",
		"여권번호 M12345678\n계좌 국민은행 123-45-678901 예금주 홍길동\n",
	} {
		rep := scanBody(s, body)
		if !hasDetector(rep, "pii_combination") || rep.MaxSeverity() != SeverityHigh {
			t.Errorf("not escalated: %q\n%+v", body, rep.Findings)
		}
	}
	// A business number beside a personal identifier is not a second kind.
	rep := scanBody(s, "주민등록번호 "+rrn+"\n사업자등록번호 214-86-18758\n")
	if hasDetector(rep, "pii_combination") {
		t.Errorf("business number counted: %+v", rep.Findings)
	}
	// A bulk list of phone numbers is still high; of email addresses not.
	var rows strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&rows, "고객%d 010-%04d-%04d\n", i, 1000+i, 2000+i)
	}
	if rep := scanBody(s, rows.String()); !hasDetector(rep, "pii_combination") {
		t.Errorf("phone bulk not escalated: %+v", rep.Findings)
	}
}

// MEDIUM regression: an OOXML chart's cached values were concatenated
// (<c:pt><c:v>4503</c:v></c:pt><c:pt><c:v>3810</c:v></c:pt>... read as
// "4503381041053990"), a card number beside "카드 결제 건수".
func TestChartCacheValuesSeparated(t *testing.T) {
	s := combineScanner(t)
	pts := ""
	for i, v := range []string{"4503", "3810", "4105", "3990"} {
		pts += fmt.Sprintf(`<c:pt idx="%d"><c:v>%s</c:v></c:pt>`, i, v)
	}
	chart := `<c:chartSpace xmlns:c="c"><c:chart><c:plotArea><c:barChart><c:ser>` +
		`<c:tx><c:strRef><c:f>Sheet1!$B$1</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>카드 결제 건수</c:v></c:pt></c:strCache></c:strRef></c:tx>` +
		`<c:val><c:numRef><c:f>Sheet1!$B$2:$B$5</c:f><c:numCache><c:formatCode>General</c:formatCode><c:ptCount val="4"/>` + pts +
		`</c:numCache></c:numRef></c:val></c:ser></c:barChart></c:plotArea></c:chart></c:chartSpace>`
	odf := `<office:document-content xmlns:office="o" xmlns:table="t" xmlns:text="x"><office:body><table:table><table:table-row>` +
		`<table:table-cell><text:p>카드 결제</text:p></table:table-cell><table:table-cell><text:p>4503</text:p></table:table-cell>` +
		`<table:covered-table-cell/><table:table-cell><text:p>3810</text:p></table:table-cell>` +
		`<table:table-cell><text:p>4105</text:p></table:table-cell><table:table-cell><text:p>3990</text:p></table:table-cell>` +
		`<table:table-cell><text:p>4503<text:s/>3810<text:line-break/>4105</text:p></table:table-cell>` +
		`</table:table-row></table:table></office:body></office:document-content>`
	for name, files := range map[string]map[string]string{
		"c.xlsx": {"[Content_Types].xml": "<Types/>", "xl/charts/chart1.xml": chart},
		"c.pptx": {"[Content_Types].xml": "<Types/>", "ppt/charts/chart1.xml": chart},
		"c.ods":  {"mimetype": "application/vnd.oasis.opendocument.spreadsheet", "content.xml": odf},
	} {
		texts, _ := ExtractText("첨부 "+name, name, zipOf(t, files), DefaultLimits())
		if len(texts) == 0 {
			t.Fatalf("%s: no text", name)
		}
		for _, tx := range texts {
			if strings.Contains(tx.Content, "45033810") || strings.Contains(tx.Content, "38104105") {
				t.Errorf("%s: values run together: %q", name, tx.Content)
			}
			if f, ok := ids(s.ScanText(tx.Location, tx.Content))["credit_card"]; ok {
				t.Errorf("%s: credit_card false positive: %+v", name, f)
			}
		}
	}
	// A card number in one value is still found.
	one := strings.Replace(chart, "<c:v>4503</c:v>", "<c:v>4111111111111111</c:v>", 1)
	texts, _ := ExtractText("첨부 d.xlsx", "d.xlsx", zipOf(t, map[string]string{"[Content_Types].xml": "<Types/>", "xl/charts/chart1.xml": one}), DefaultLimits())
	if _, ok := ids(s.ScanText(texts[0].Location, texts[0].Content))["credit_card"]; !ok {
		t.Errorf("card in one value not found: %q", texts[0].Content)
	}
}

// A worksheet is read as displayed: shared strings in their cells, gaps
// kept, formulas apart from values, and a string index that is none as it is.
func TestSheetRowsReadAsDisplayed(t *testing.T) {
	table := sharedStrings([]byte("<sst><si><t>국민</t></si><si><r><t>a</t></r><r><t>b\nc</t></r></si><si/></sst>"))
	if want := []string{"국민", "ab\vc", ""}; !slices.Equal(table, want) {
		t.Fatalf("shared strings %q, want %q", table, want)
	}
	var sb strings.Builder
	xmlTextShared(&sb, []byte(`<sheetData><row r="1"><c r="B1" t="s"><v>0</v></c><c r="D1"><f>A1</f><v>7</v></c></row>`+
		`<row r="2"><c r="A2" t="s"><v>900101-1234567</v></c><c t="s"><v>1</v></c></row></sheetData>`), table)
	want := "\x1f국민\x1f\x1f7\x1f\n900101-1234567\x1fab\vc\x1f\n\nA1\n"
	if sb.String() != want {
		t.Fatalf("got %q, want %q", sb.String(), want)
	}
}

// LOW: the preamble and epilogue (relayed as they are) are scanned as text.
func TestPreambleEpilogueScanned(t *testing.T) {
	s := combineScanner(t)
	rrn := validRRNDigits("900101123456")
	raw := "From: a@example.com\r\nSubject: t\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n" +
		"주민등록번호 " + rrn[:6] + "-" + rrn[6:] + "\r\n--M\r\nContent-Type: text/plain\r\n\r\nhello\r\n--M--\r\n" +
		"AKIAIOSFODNN7EXAMPL2\r\n"
	rep := s.ScanMessage(context.Background(), []byte(raw))
	locs := map[string]string{}
	for _, f := range rep.Findings {
		locs[f.Detector] = f.Location
	}
	if locs["kr_rrn"] != "본문 (프리앰블)" || locs["aws_access_key"] != "본문 (에필로그)" {
		t.Fatalf("frames not scanned: %+v", rep.Findings)
	}
	// White space only is not a location.
	rep = s.ScanMessage(context.Background(), []byte("Content-Type: multipart/mixed; boundary=M\r\n\r\n\r\n\r\n--M\r\n\r\nx\r\n--M--\r\n\r\n"))
	for _, f := range rep.Findings {
		if strings.Contains(f.Location, "프리앰블") || strings.Contains(f.Location, "에필로그") {
			t.Fatalf("whitespace frame reported: %+v", f)
		}
	}
}
