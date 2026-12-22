package dlp

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What surrounds a number decides whether it is a mobile number, an account
// or a reference. rust/src/dlp/context.rs holds the same rules; both are
// tested with testdata/detection/cases.json.

// ctxVerdict is what Detector.Check says about one candidate value.
type ctxVerdict int

const (
	// ctxReject: the surroundings show it is something else.
	ctxReject ctxVerdict = iota
	// ctxPending: nothing says what it is. It counts when its column's
	// header does, or once a value of the same shape is confirmed in the
	// same location.
	ctxPending
	// ctxHeaded: it counts only when its column's header says so.
	ctxHeaded
	ctxConfirmed
)

// ---- mobile numbers ----

// findMobiles finds mobile numbers: 01X-XXX(X)-XXXX, and the international
// form (+82 10-..., +82-10-..., +82 (0)10 ..., +8210...). Groups are joined
// by nothing or by up to 3 of space, '-' and '.', at most one of them not a
// space.
func findMobiles(text string, emit func(start, end int, needContext bool)) {
	n := len(text)
	for i := 0; i < n; i++ {
		c := text[i]
		if c != '0' && c != '+' || i > 0 && isDigitByte(text[i-1]) || isDecimalMobile(text, i) {
			continue
		}
		p := i
		if c == '+' {
			if !strings.HasPrefix(text[i:], "+82") {
				continue
			}
			p += 3
			for k := 0; k < 3 && p < n && strings.IndexByte(" .-)", text[p]) >= 0; k++ {
				p++
			}
			if strings.HasPrefix(text[p:], "(0)") {
				p += 3
				for k := 0; k < 2 && p < n && strings.IndexByte(" .-", text[p]) >= 0; k++ {
					p++
				}
			} else if p < n && text[p] == '0' {
				p++
			}
		} else {
			p++
		}
		if end := mobileEnd(text, p); end > 0 {
			emit(i, end, false)
			i = end - 1
		}
	}
}

// isFraction reports that the digits at text[start:] follow "digit.": they
// are read as the decimals of a number ("3258.0103155339807").
func isFraction(text string, start int) bool {
	return start >= 2 && text[start-1] == '.' && isDigitByte(text[start-2])
}

// isDecimalMobile reports decimals that hold a whole mobile number: 10
// digits or more without a separator. "1.010-1234-5678" is none.
func isDecimalMobile(text string, start int) bool {
	return isFraction(text, start) && digitRun(text[start:min(len(text), start+10)], false) == 10
}

// mobileEnd returns the end of a mobile number whose carrier code without
// its 0 (10, 11, 16...) starts at p, or 0.
func mobileEnd(text string, p int) int {
	if p+2 > len(text) || text[p] != '1' || strings.IndexByte("016789", text[p+1]) < 0 {
		return 0
	}
	run := func(p int) int {
		q := p
		for q < len(text) && q-p < 9 && isDigitByte(text[q]) {
			q++
		}
		return q
	}
	a := skipGroupSep(text, p+2)
	b := run(a)
	// 010 is followed by 8 digits, the old codes by 7 or 8.
	if n := b - a; text[p+1] == '0' && (n == 3 || n == 7) {
		return 0
	}
	switch b - a {
	case 7, 8:
		return b
	case 3, 4:
		if c := skipGroupSep(text, b); c > b {
			if d := run(c); d-c == 4 {
				return d
			}
		}
	}
	return 0
}

func skipGroupSep(text string, p int) int {
	punct := 0
	for q := p; q < len(text) && q-p <= 3; q++ {
		switch text[q] {
		case ' ':
			continue
		case '-', '.':
			if punct++; punct <= 1 {
				continue
			}
		}
		return q
	}
	return p
}

// mobileKey is the domestic form of a mobile number, digits only: the same
// number written in several ways is one value.
func mobileKey(v string) string {
	d := digits(v)
	if strings.HasPrefix(v, "+") {
		d = strings.TrimPrefix(d, "82")
	}
	if !strings.HasPrefix(d, "0") {
		d = "0" + d
	}
	return d
}

// ---- numbers in links, names and logs ----

const (
	// linkWindow bounds the text looked at before a value for the start of
	// its link, nameWindow that after it for the end of its file name.
	linkWindow = 1024
	nameWindow = 100
)

var fileExts = []string{"png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico", "heic", "tif", "tiff", "pdf", "doc",
	"docx", "xls", "xlsx", "ppt", "pptx", "hwp", "hwpx", "txt", "csv", "log", "json", "xml", "htm", "html", "js", "css", "eml",
	"msg", "zip", "gz", "7z", "tar", "mp3", "mp4", "mov", "avi", "wav"}

// endsLink reports a byte that ends a link: text around it, not part of it. (A
// comma may be in one, but separates the columns of a table more often.)
func endsLink(s string, i int) bool {
	c := s[i]
	if c == ';' {
		return !strings.HasSuffix(s[:i], "&amp") // HTML source
	}
	return c <= ' ' || c >= 0x7f || strings.IndexByte("\"'`<>()[]{}|,", c) >= 0
}

// inLinkOrName reports that the digits text[start:end] are part of the path or
// the query of a link, of a Content-ID or Message-ID, or of the name of a file.
func inLinkOrName(text string, start, end int) bool {
	lo := max(0, start-linkWindow)
	s := start
	for s > lo && !endsLink(text, s-1) {
		s--
	}
	head := text[s:start]
	starts := func(w string) bool { return len(head) >= len(w) && strings.EqualFold(head[:len(w)], w) }
	if strings.Contains(head, "://") || strings.Contains(head, `:\/\/`) || starts("www.") || starts("cid:") {
		return true
	}
	// A path without its host ("GET /api/orders/123", "/view?id=123"), not
	// fields that slashes separate ("홍길동/123/서울").
	if len(head) > 2 && head[0] == '/' && isASCIILetter(head[1]) && (s == 0 || text[s-1] < utf8.RuneSelf) &&
		(strings.Contains(head, "?") || strings.Count(head, "/") > 2) {
		return true
	}
	hi := min(len(text), end+nameWindow)
	e := end
	for e < hi && !endsLink(text, e) {
		e++
	}
	tail := text[end:e]
	if s > 0 && text[s-1] == '<' && e < len(text) && text[e] == '>' && strings.Contains(tail, "@") {
		return true
	}
	for i := range len(tail) {
		if tail[i] != '.' {
			continue
		}
		n := i + 1
		for n < len(tail) && isAlnumByte(tail[n]) {
			n++
		}
		if n-i < 6 && equalsAnyFold(tail[i+1:n], fileExts) {
			return true
		}
	}
	return false
}

func equalsAnyFold(s string, words []string) bool {
	for _, w := range words {
		if strings.EqualFold(s, w) {
			return true
		}
	}
	return false
}

var (
	// idKeys are what keys of ids, times and counters end in: "id",
	// "orderId", "trace_id", "ts".
	idKeys = []string{"id", "ids", "uuid", "guid", "ts", "timestamp", "epoch", "seq", "nonce", "idx", "index", "snowflake",
		"tid", "txid", "trace", "barcode", "ean", "gtin", "upc"}
	// idKeyEnds are the same as the last word of several ("created_at").
	idKeyEnds = []string{"at", "time", "date", "ms", "us", "ns", "millis"}
	// carriers stand directly before a tracking number, and so do
	// shipmentWords.
	carriers      = []string{"fedex", "dhl", "usps", "ups", "ems"}
	shipmentWords = []string{"tracking", "waybill", "awb", "운송장", "송장", "등기"}
)

func isKeyByte(c byte) bool { return isAlnumByte(c) || c == '_' || c == '-' || c == '.' }

// isIDKey reports a key or a column header that names an id, a time or a
// counter. Its last word is "At" in "createdAt", "id" in "order_id".
func isIDKey(key string) bool {
	word := 0
	for i := range len(key) {
		if !isKeyByte(key[i]) {
			return false
		}
		if i == 0 {
			continue
		}
		p, c := key[i-1], key[i]
		if !isAlnumByte(p) || p >= 'a' && p <= 'z' && c >= 'A' && c <= 'Z' {
			word = i
		}
	}
	return equalsAnyFold(key[word:], idKeys) || word > 0 && equalsAnyFold(key[word:], idKeyEnds)
}

// afterIDKey reports that the value at start is that of a key which names an
// id, a time or (with the label before it) a reference (`"order_id": "123"`,
// "ts=123"), or that a carrier stands before it. "ref 123" is prose.
func afterIDKey(text string, start int, label string, numbered bool) bool {
	k := start
	for k > 0 && start-k < 8 && strings.IndexByte(" \t:=\"'#", text[k-1]) >= 0 {
		k--
	}
	a := k
	for a > 0 && k-a < labelWindow && isKeyByte(text[a-1]) {
		a--
	}
	key, assigned := text[a:k], strings.ContainsAny(text[k:start], ":=")
	return assigned && isIDKey(key) || (assigned || numbered) && isRefLabel(label, numbered) ||
		k < start && equalsAnyFold(key, carriers) || endsWithAny(label, shipmentWords)
}

// checkPlainCard decides whether a card number written without separators, with
// a word for a card near it, is one. One in ten numbers passes the check
// digit, and many ids begin like a card: in a link, after the key of an id or
// a reference, with 17 or 18 digits (Snowflake ids) or as a barcode it needs a
// label directly before it.
func checkPlainCard(text, lower string, start, end int) ctxVerdict {
	label, numbered := labelBefore(lower, start)
	i := strings.LastIndexFunc(label, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	word := label
	if i >= 0 {
		_, n := utf8.DecodeRuneInString(label[i:])
		word = label[i+n:]
	}
	if strings.Contains(word, "card") || strings.Contains(word, "카드") || word == "pan" {
		return ctxConfirmed
	}
	n := end - start
	if afterIDKey(text, start, label, numbered) || n == 17 || n == 18 || validEAN13(text[start:end]) ||
		inLinkOrName(text, start, end) {
		return ctxReject
	}
	return ctxPending
}

// ---- accounts and licences ----

// checkAccount decides whether an account-shaped value is an account.
func checkAccount(d *Detector, text, lower string, start, end int) ctxVerdict {
	label, numbered := labelBefore(lower, start)
	if afterCountryCode(text, start) || isRefLabel(label, numbered) || isISBN(text[start:]) {
		return ctxReject
	}
	bank := besideShortBankName(text, start, end)
	if startsWithDate(text[start:end]) && !bank && !isAccountLabel(label) {
		return ctxReject
	}
	if bank || hasContext(text, lower, start, end, d.Context) {
		return ctxConfirmed
	}
	return ctxPending
}

// isISBN reports text that starts with a hyphenated ISBN: 978 or 979 and 13
// digits in all, in its 5 groups or with a valid check digit.
func isISBN(text string) bool {
	if !strings.HasPrefix(text, "978-") && !strings.HasPrefix(text, "979-") {
		return false
	}
	n := 0
	for n < len(text) && n < 20 && (isDigitByte(text[n]) || text[n] == '-') {
		n++
	}
	v := strings.TrimRight(text[:n], "-")
	d := digits(v)
	return len(d) == 13 && (strings.Count(v, "-") >= 4 || validEAN13(d))
}

// directAccount returns the end of the account written without hyphens at
// start, or 0: 10-16 digits, contiguous or in space-separated groups
// ("123456 01 234567"), directly after 계좌, 계좌번호 or a bank name. Only
// 계좌 may be in the cell before it.
func directAccount(text, lower string, start int) int {
	before := lower[max(0, start-labelWindow):start]
	for {
		// "계좌번호(국민은행): 123..."
		t := strings.TrimSuffix(strings.TrimRight(before, labelSeps+")]"), "：")
		if t == before {
			break
		}
		before = t
	}
	gap := lower[max(0, start-labelWindow)+len(before) : start]
	if gap == "" || len(gap) > maxBankGap {
		return 0
	}
	end := plainAccountEnd(text, start)
	if end == 0 {
		return 0
	}
	label, numbered := splitLabel(before)
	if strings.HasSuffix(label, "_kb") {
		return 0 // kilobytes
	}
	if strings.HasSuffix(label, "계좌") || strings.HasSuffix(label, "계좌는") {
		return end
	}
	if numbered || strings.ContainsAny(gap, "\t"+cellSep) {
		return 0
	}
	d := digits(text[start:end])
	named := endsWithAny(label, bankNames)
	if r, ok := strings.CutSuffix(label, "은행"); ok {
		c, _ := utf8.DecodeLastRuneInString(r)
		named = unicode.IsLetter(c)
	}
	// After 우체국 a 13-digit number is a parcel's.
	named = named || strings.HasSuffix(label, "우체국") && len(d) != 13 || len(d) > 10 && isShortBankName(label)
	if !named || notAnAccount(d) {
		return 0
	}
	return end
}

var bankNames = []string{"뱅크", "농협", "신한", "수협", "신협", "새마을", "새마을금고", "토스", "kb", "ibk"}

// plainPhoneRE is a Korean phone number, digits only.
var plainPhoneRE = regexp.MustCompile(`^0(?:50\d{8,9}|(?:[2-6]\d|[178]0|1[16-9])\d{7,8})$`)

// notAnAccount reports digits after a bank name that are a phone number, a
// date and serial, a barcode, a business registration or a card number.
func notAnAccount(d string) bool {
	date := d[:4] >= "1990" && d[:4] <= "2049" && d[4:6] >= "01" && d[4:6] <= "12" && d[6:8] >= "01" && d[6:8] <= "31"
	return date || plainPhoneRE.MatchString(d) || isBarcode(d) || len(d) == 10 && validBizReg(d) || validCard(d)
}

func plainAccountEnd(text string, start int) int {
	// A number that goes on, a unit or an amount is something else.
	ends := func(p int) bool {
		if p == len(text) {
			return true
		}
		switch c := text[p]; c {
		case '-', '.', ',', '/':
			return p+1 == len(text) || !isDigitByte(text[p+1])
		default:
			return !isAlnumByte(c) && c != '_' && !strings.HasPrefix(strings.TrimLeft(text[p:min(len(text), p+32)], " "), "원")
		}
	}
	run := func(p int) int {
		q := p
		for q < len(text) && q-p < 17 && isDigitByte(text[q]) {
			q++
		}
		return q
	}
	p := run(start)
	if p-start >= 10 {
		if p-start <= 16 && ends(p) {
			return p
		}
		return 0
	}
	p = start
	n, found := 0, 0
	for i, size := range [][2]int{{2, 6}, {2, 6}, {2, 7}, {1, 7}} {
		if i > 0 {
			if p == len(text) || text[p] != ' ' {
				break
			}
			p++
		}
		e := run(p)
		n += e - p
		if e-p < size[0] || e-p > size[1] || n > 16 {
			break
		}
		p = e
		if i >= 2 && n >= 10 && ends(p) {
			found = p
		}
	}
	return found
}

// checkLicence does the same for driver licence numbers, whose shape
// document numbers share.
func checkLicence(d *Detector, text, lower string, start, end int) ctxVerdict {
	if label, numbered := labelBefore(lower, start); isRefLabel(label, numbered) {
		return ctxReject
	}
	if hasContext(text, lower, start, end, d.Context) {
		return ctxConfirmed
	}
	return ctxPending
}

// numberShape is v with every digit replaced, so values compare by layout.
func numberShape(v string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return '9'
		}
		return r
	}, v)
}

// startsWithDate reports a value whose first groups read as a date: a year
// (1990-2049), then MM or MMDD ("2026-1101-100000", "2026-11-000123"; day
// 00 is accepted, serial numbers have it). "2012-345-678901" and
// "2012-34-567890" are not dates.
func startsWithDate(v string) bool {
	g := strings.Split(v, "-")
	if len(g) < 3 || len(g[0]) != 4 || g[0] < "1990" || g[0] > "2049" {
		return false
	}
	switch m := g[1]; len(m) {
	case 2:
		return m >= "01" && m <= "12"
	case 4:
		return m[:2] >= "01" && m[:2] <= "12" && m[2:] <= "31"
	}
	return false
}

// afterCountryCode reports a value that is the rest of an international
// phone number ("+82-10-...", "+82 (0)10-...", "+1 415-...").
func afterCountryCode(text string, start int) bool {
	p := start
	back := func(set string, limit int) {
		for k := 0; k < limit && p > 0 && strings.IndexByte(set, text[p-1]) >= 0; k++ {
			p--
		}
	}
	back(" .-", 2)
	if strings.HasSuffix(text[:p], "(0)") {
		p -= 3
	}
	back(" .-)", 3)
	back("0123456789", 3)
	return p > 0 && text[p-1] == '+'
}

// labelSeps may stand between a label and its value ("거래번호: ", "ref #").
const labelSeps = " \t\x1f:#.([=\"'-/_"

func trimLabelSeps(s string) string {
	for {
		t := strings.TrimSuffix(strings.TrimRight(s, labelSeps), "：")
		if t == s {
			return s
		}
		s = t
	}
}

// labelWindow bounds the text looked at for a label right before a value.
const labelWindow = 64

// maxLabelTags and maxTagLen bound the markup skipped before a value.
const (
	maxLabelTags = 12
	maxTagLen    = 256
)

// labelBefore returns the text directly before a value, without separators
// and without a word for "number", and whether there was one. In HTML source
// the markup between them is skipped, up to a line or row of the document.
func labelBefore(lower string, start int) (label string, numbered bool) {
	p := start
	for range maxLabelTags {
		q := p
		for q > 0 && p-q < maxTagLen && strings.IndexByte(" \t\r\n", lower[q-1]) >= 0 {
			q--
		}
		if q == 0 || lower[q-1] != '>' {
			break
		}
		lo := max(0, q-maxTagLen)
		i := strings.LastIndexByte(lower[lo:q], '<')
		if i < 0 {
			break
		}
		tag := strings.TrimPrefix(lower[lo+i+1:q], "/")
		if strings.HasPrefix(tag, "br") || strings.HasPrefix(tag, "tr") {
			break
		}
		p = lo + i
	}
	if p < start {
		p = len(strings.TrimRight(lower[:p], " \t\r\n"))
	}
	return splitRefLabel(lower[max(0, p-labelWindow):p])
}

func splitLabel(s string) (label string, numbered bool) {
	s = trimLabelSeps(s)
	for _, w := range []string{"번호는", "번호", "코드", "number", "num", "no", "id"} {
		if endsWithWord(s, w) {
			return trimLabelSeps(s[:len(s)-len(w)]), true
		}
	}
	return s, false
}

// splitRefLabel is splitLabel for reference numbers, where a "#" is a word for
// "number" too ("S/O# 1234").
func splitRefLabel(s string) (label string, numbered bool) {
	label, numbered = splitLabel(s)
	return label, numbered || strings.IndexByte(s[len(label):], '#') >= 0
}

// endsWithWord reports that s ends with w; an ASCII w must be a whole word.
func endsWithWord(s, w string) bool {
	if !strings.HasSuffix(s, w) {
		return false
	}
	i := len(s) - len(w)
	return w[0] >= utf8.RuneSelf || i == 0 || !isASCIILetter(s[i-1])
}

func endsWithAny(s string, words []string) bool {
	for _, w := range words {
		if endsWithWord(s, w) {
			return true
		}
	}
	return false
}

// refWords name a reference number by themselves, refNumberWords only
// together with a word for "number" or a "#" ("거래번호" and "S/O#" are,
// "거래" and "납품" are not).
var (
	refWords = []string{"전표", "송장", "운송장", "등기", "인보이스", "청구서", "견적서", "발주서", "계약서", "영수증",
		"세금계산서", "참조", "ref", "refno", "reference", "order", "orderno", "invoice", "invoiceno", "inv", "receipt",
		"tracking", "transaction", "txn", "voucher", "shipment", "waybill", "awb", "ticket", "quote", "quotation",
		"contract", "document", "doc", "po", "serial", "isbn"}
	refNumberWords = []string{"거래", "주문", "접수", "문서", "관리", "승인", "예약", "계약", "견적", "발주", "청구",
		"품의", "수주", "납품", "출고", "입고", "선적", "생산", "작업지시", "로트", "s/o", "so", "배송", "고객", "회원", "신청", "요청", "처리", "일련", "제품", "상품", "결제", "이체", "사건", "증권"}
	accountLabels = []string{"계좌", "은행", "뱅크", "농협", "신한", "수협", "신협", "우체국", "새마을", "새마을금고",
		"토스", "kb", "ibk", "account", "acct", "a/c"}
)

func isRefLabel(label string, numbered bool) bool {
	return endsWithAny(label, refWords) || numbered && endsWithAny(label, refNumberWords)
}

func isAccountLabel(label string) bool { return endsWithAny(label, accountLabels) }

// shortBankNames are bank names that are also ordinary words (우리 "we",
// 하나 "one", 기업 "company"): they only count as a whole cell or word
// directly beside an account-shaped value.
var shortBankNames = []string{"국민", "우리", "하나", "기업"}

// maxBankGap bounds the separators between a bank name and its account.
const maxBankGap = 24

// isShortBankName reports that s ends with a short bank name that is a word
// of its own.
func isShortBankName(s string) bool {
	for _, w := range shortBankNames {
		if head, ok := strings.CutSuffix(s, w); ok {
			// "한빛기업" and "(주)하나" are company names.
			r, size := utf8.DecodeLastRuneInString(head)
			return size == 0 || r != ')' && r != '㈜' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}
	}
	return false
}

func besideShortBankName(text string, start, end int) bool {
	p := start
	for p > 0 && start-p < maxBankGap && strings.IndexByte(" \t\x1f\r\n,|\"':([-/", text[p-1]) >= 0 {
		p--
	}
	if p < start {
		if endsWithAny(text[:p], shortBankNames) {
			return isShortBankName(text[:p])
		}
	}
	// After the value the name must fill its cell: "... 하나 더" does not.
	p = end
	for p < len(text) && p-end < maxBankGap && strings.IndexByte(" \t\x1f\r\n,|\"'(/", text[p]) >= 0 {
		p++
	}
	gap := text[end:p]
	if nl := strings.LastIndexByte(gap, '\n'); gap == "" || nl >= 0 && strings.IndexByte(gap, cellSep[0]) < nl {
		return false // the name starts the next row
	}
	for _, w := range shortBankNames {
		if strings.HasPrefix(text[p:], w) {
			rest := strings.TrimLeft(text[p+len(w):min(len(text), p+len(w)+maxBankGap)], " ")
			return rest == "" || strings.IndexByte("\t\x1f\r\n,|)\"'/;", rest[0]) >= 0
		}
	}
	return false
}
