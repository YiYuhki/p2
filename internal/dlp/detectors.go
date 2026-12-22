// Package dlp finds personal data and credentials in outgoing mail bodies
// and attachments (Data Loss Prevention).
package dlp

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Severity int

const (
	SeverityNone Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
)

func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	}
	return "none"
}

func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(s) {
	case "low":
		return SeverityLow, true
	case "medium":
		return SeverityMedium, true
	case "high":
		return SeverityHigh, true
	}
	return SeverityNone, false
}

const (
	CategoryPII    = "pii"
	CategorySecret = "secret"
)

// Detector finds one kind of sensitive value.
type Detector struct {
	ID       string
	Name     string // shown to users (Korean)
	Category string
	Severity Severity
	// Re must contain exactly one capture group holding the value, or none
	// (then the whole match is the value).
	Re *regexp.Regexp
	// Validate filters false positives (checksums, dates, entropy...).
	Validate func(value string) bool
	// Context, if set, requires one of these keywords (lower-case) within
	// ContextWindow bytes of the match.
	Context []string
	// MinCount is the number of distinct values needed in one location
	// before the detector reports (bulk detection, e.g. phone lists).
	MinCount int
	Mask     func(string) string
	// NeedsContext, if set, makes Context mandatory only for values it
	// returns true for (e.g. card numbers written without separators).
	NeedsContext func(value string) bool
	// Find, if set, replaces Re: it calls emit with the byte range of each
	// candidate value in text and whether Context is mandatory for it.
	// It must treat cellSep as a hard boundary.
	Find func(text string, emit func(start, end int, needContext bool))
	// Key, if set, normalizes a value: distinct keys are counted.
	Key func(string) string
	// Check, if set, replaces the Context rule: it decides from the text
	// around lower[start:end] (Context holds its keywords).
	Check func(d *Detector, text, lower string, start, end int) ctxVerdict
	// CheckPlain, if set, decides about digits without separators that pass
	// the Context rule. ctxPending: the value does not count in a column of
	// ids.
	CheckPlain func(text, lower string, start, end int) ctxVerdict

	// Pre-filters so that regexes only run near plausible matches:
	//   Digits    - run on number-like tokens (>= 10 digits) only
	//   Hints     - case-sensitive literals that every match contains
	//   HintsFold - lower-case literals searched case-insensitively
	// Detectors without any pre-filter scan the whole text.
	Digits    bool
	Hints     []string
	HintsFold []string
	// Back/Ahead size the window around a hint (defaults 32 / 512 bytes).
	Back, Ahead int
}

const contextWindow = 60

func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---- validators ----

// validRRN checks a Korean resident / alien registration number
// (주민등록번호 / 외국인등록번호). Since Oct 2020 the last digits are random,
// so the checksum cannot be required; the birth date and gender digit are
// always checked. Without a hyphen the checksum must also match to avoid
// flagging arbitrary 13-digit numbers.
func validRRN(v string) bool {
	d := digits(v)
	if len(d) != 13 {
		return false
	}
	g := d[6]
	var century int
	switch g {
	case '1', '2', '5', '6':
		century = 1900
	case '3', '4', '7', '8':
		century = 2000
	default:
		return false
	}
	yy, _ := strconv.Atoi(d[0:2])
	mm, _ := strconv.Atoi(d[2:4])
	dd, _ := strconv.Atoi(d[4:6])
	t := time.Date(century+yy, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	if t.Month() != time.Month(mm) || t.Day() != dd || t.After(time.Now()) {
		return false
	}
	if strings.Contains(v, "-") {
		return true
	}
	return rrnChecksum(d)
}

func rrnChecksum(d string) bool {
	w := []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i, m := range w {
		sum += int(d[i]-'0') * m
	}
	check := (11 - sum%11) % 10
	return check == int(d[12]-'0')
}

// validEAN13 checks the check digit of an EAN-13 barcode.
func validEAN13(d string) bool {
	if len(d) != 13 {
		return false
	}
	sum := 0
	for i := range len(d) {
		sum += int(d[i]-'0') * (1 + 2*(i%2))
	}
	return sum%10 == 0
}

// isBarcode reports 13 digits that are a product barcode of a country whose
// prefix also reads as a birth year and month: Korea (880), Japan (45, 49)
// or China (69). Many are resident numbers too, check digit included.
func isBarcode(d string) bool {
	return validEAN13(d) && (strings.HasPrefix(d, "880") || strings.HasPrefix(d, "45") ||
		strings.HasPrefix(d, "49") || strings.HasPrefix(d, "69"))
}

// isEpochMillis reports 13 digits without a separator that are a time in
// milliseconds between 2017 and 2030 (Unix time 15... to 18...):
// "1801013456784" is 2027-01-27 and also a resident number, check digit
// included.
func isEpochMillis(v string) bool {
	return len(v) == 13 && v[0] == '1' && v[1] >= '5' && v[1] <= '8' && len(digits(v)) == 13
}

// checkRRN decides whether a number that passes validRRN is a resident
// number. With a hyphen it is. Without one it is not when it is the decimals
// of a number, and it does not count when it stands in a reference column
// (ctxPending, see textScan.settle). One that is also a barcode or a time,
// that stands in a link or a file name, or that was joined across two cells of
// a PDF, needs a label or its column's header.
func checkRRN(d *Detector, text, lower string, start, end int) ctxVerdict {
	v := text[start:end]
	switch joined := strings.Contains(v, cellJoin); {
	case strings.Contains(v, "-"):
		return ctxConfirmed
	case isFraction(text, start):
		return ctxReject
	case joined && !hasContext(text, lower, start, end, joinedRRNLabels),
		!joined && (isBarcode(digits(v)) || isEpochMillis(v) || len(v) == 13 && inLinkOrName(text, start, end)) &&
			!hasContext(text, lower, start, end, d.Context):
		return ctxHeaded
	}
	return ctxPending
}

// joinedRRNLabels are the labels of a number joined across two cells. A date
// of birth (생년월일) is not one: beside a salary it is a date.
var joinedRRNLabels = []string{"주민", "외국인등록", "rrn", "jumin", "resident registration", "alien registration"}

func luhn(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// validBizReg checks a Korean business registration number (사업자등록번호,
// 10 digits, DDD-DD-DDDDD) via its official check digit.
func validBizReg(v string) bool {
	d := digits(v)
	if len(d) != 10 || d == "0000000000" {
		return false
	}
	w := []int{1, 3, 7, 1, 3, 7, 1, 3, 5}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(d[i]-'0') * w[i]
	}
	sum += int(d[8]-'0') * 5 / 10
	check := (10 - sum%10) % 10
	return check == int(d[9]-'0')
}

// phoneShapeRE matches a Korean phone number written as one (an area or
// mobile code 0X(X)-XXX(X)-XXXX, 01X included, or a virtual 050X), which the bank account
// pattern also matches.
var phoneShapeRE = regexp.MustCompile(`^0(?:\d{1,2}|50\d)-\d{3,4}-\d{4}$`)

// bizRegShapeRE is the DDD-DD-DDDDD shape of a business registration number.
var bizRegShapeRE = regexp.MustCompile(`^\d{3}-\d{2}-\d{5}$`)

// validBankAccount: 10 to 16 digits, not a phone number and not a
// business registration number (its shape and check digit): those are
// reported, and counted, as what they are. A 10-digit value written
// otherwise is not excluded (about one in ten passes the check digit).
func validBankAccount(v string) bool {
	d := digits(v)
	return len(d) >= 10 && len(d) <= 16 && !phoneShapeRE.MatchString(v) &&
		!(bizRegShapeRE.MatchString(v) && validBizReg(v))
}

// validCorpReg checks a Korean corporate registration number (법인등록번호,
// 13 digits, DDDDDD-DDDDDDD) via its check digit.
func validCorpReg(v string) bool {
	d := digits(v)
	if len(d) != 13 {
		return false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		w := 1
		if i%2 == 1 {
			w = 2
		}
		sum += int(d[i]-'0') * w
	}
	check := (10 - sum%10) % 10
	return check == int(d[12]-'0')
}

// validIBAN checks an International Bank Account Number: a country that has
// them, its length (ibanLengths) and the ISO 7064 mod-97 rule.
func validIBAN(v string) bool {
	s := strings.ToUpper(strings.ReplaceAll(v, " ", ""))
	if len(s) < 4 || ibanLengths[s[:2]] != len(s) {
		return false
	}
	rearranged := s[4:] + s[:4]
	rem := 0
	for _, c := range rearranged {
		var n int
		switch {
		case c >= '0' && c <= '9':
			n = int(c - '0')
		case c >= 'A' && c <= 'Z':
			n = int(c-'A') + 10
		default:
			return false
		}
		if n < 10 {
			rem = (rem*10 + n) % 97
		} else {
			rem = (rem*100 + n) % 97
		}
	}
	return rem == 1
}

func validCard(v string) bool {
	d := digits(v)
	if len(d) < 13 || len(d) > 19 || !luhn(d) {
		return false
	}
	// Issuer prefixes: Visa, Mastercard, Amex, Diners, JCB, Discover,
	// UnionPay, Korean domestic (9xxx).
	p2, _ := strconv.Atoi(d[:2])
	p3, _ := strconv.Atoi(d[:3])
	p4, _ := strconv.Atoi(d[:4])
	n, ok := len(d), false
	switch {
	case d[0] == '4': // 13: old numbers
		ok = n == 13 || n == 16 || n == 19
	case d[0] == '9', p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720:
		ok = n == 16
	case p2 == 34 || p2 == 37:
		ok = n == 15
	case p2 == 30 || p2 == 36 || p2 == 38 || p2 == 39:
		ok = n >= 14
	case p2 == 35 || p2 == 62 || p2 == 65 || p4 == 6011 || (p3 >= 644 && p3 <= 649):
		ok = n >= 16
	}
	if !ok {
		return false
	}
	// Reject trivially repetitive numbers (0000..., 4111 1111 ... is a
	// well-known test number but still a PAN format; keep it).
	return strings.Trim(d, d[:1]) != ""
}

// cardGroupings are the digit-group layouts of written card numbers, tried
// longest first at each group: 4-4-4-4-3 (19 digits), 4-4-4-4, Amex 4-6-5,
// Diners 4-6-4, and 0 for contiguous 13-19 digits.
var cardGroupings = [][]int{{4, 4, 4, 4, 3}, {4, 4, 4, 4}, {4, 6, 5}, {4, 6, 4}, {0}}

// maxCardSep is the longest separator between two digit groups of a card
// number ("4111 - 1111", double spaces).
const maxCardSep = 3

func isCardSep(c byte) bool { return c == ' ' || c == '\t' || c == '-' || c == '.' }

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// findCards finds card numbers in free text. Digit groups joined by
// separators of up to maxCardSep spaces, tabs, dashes or dots form a run;
// newlines, cell boundaries (cellSep) and any other character end it, so
// numbers in neighbouring cells or rows never combine. Within a run a card
// is a known grouping (cardGroupings) with a valid issuer prefix and Luhn
// digit; groupings are tried longest first, so a 4-4-4-4-3 reading that
// fails Luhn falls back to 4-4-4-4. A card is rejected when it is part of
// a longer run of groups of the same style (joined to it by one of its own
// separators: a group of 3+ digits before it or 4+ digits after it, i.e. a
// row of a table or a serial number); a shorter group joined that way (a
// CVC "4111 1111 1111 1111 123"), contiguous digits and unusual separators
// (tabs, dots, several characters, mixed) require a card keyword nearby.
// Numbers that follow in another style (an expiry date "12/27", a CVC after
// the dashes of "4111-1111-1111-1111 123") do not matter.
func findCards(text string, emit func(start, end int, needContext bool)) {
	var gs [][2]int
	n := len(text)
	for i := 0; i < n; {
		if !isDigitByte(text[i]) {
			i++
			continue
		}
		gs = gs[:0]
		j := i
		for {
			k := j
			for k < n && isDigitByte(text[k]) {
				k++
			}
			gs = append(gs, [2]int{j, k})
			m := k
			for m < n && m-k < maxCardSep && isCardSep(text[m]) {
				m++
			}
			if m == k || m >= n || !isDigitByte(text[m]) {
				j = k
				break
			}
			j = m
		}
		cardsInRun(text, gs, emit)
		i = j
	}
}

func cardsInRun(text string, gs [][2]int, emit func(int, int, bool)) {
	glen := func(i int) int { return gs[i][1] - gs[i][0] }
	sep := func(i int) string { return text[gs[i][1]:gs[i+1][0]] } // between group i and i+1
	for i := 0; i < len(gs); {
		adv := 1
	patterns:
		for _, pat := range cardGroupings {
			k := len(pat)
			if i+k > len(gs) {
				continue
			}
			for t, want := range pat {
				l := glen(i + t)
				if (want == 0 && (l < 13 || l > 19)) || (want != 0 && l != want) {
					continue patterns
				}
			}
			start, end := gs[i][0], gs[i+k-1][1]
			d := digits(text[start:end])
			if !validCard(d) {
				continue
			}
			if k == 1 && isFraction(text, start) {
				continue // the decimals of a number
			}
			if k > 1 && i > 0 && printedIBAN(text, gs, i-1) {
				continue // the account part of a printed IBAN ("DE87 2253 ...")
			}
			switch {
			case k == 3 && pat[2] == 5 && d[:2] != "34" && d[:2] != "37":
				continue // 4-6-5 is Amex only
			case k == 3 && pat[2] == 4 && d[:2] != "30" && d[:2] != "36" && d[:2] != "38" && d[:2] != "39":
				continue // 4-6-4 is Diners only
			}
			own := map[string]bool{}
			for t := i; t < i+k-1; t++ {
				own[sep(t)] = true
			}
			needCtx := k == 1 || len(own) != 1 || !(own[" "] || own["-"])
			reject := false
			// A neighbouring group in the card's own separator style makes
			// it part of a longer run (a table row, a serial) when it is
			// long enough to be another column: 3+ digits before, 4+
			// digits after (a 3-digit group after is a CVC). Shorter ones
			// only require a keyword.
			neighbour := func(g int, s string, long int) {
				if !own[s] {
					return // another style: unrelated (a date, a CVC)
				}
				if glen(g) >= long {
					reject = true
				} else {
					needCtx = true
				}
			}
			if i > 0 {
				neighbour(i-1, sep(i-1), 3)
			}
			if i+k < len(gs) {
				neighbour(i+k, sep(i+k-1), 4)
			}
			if reject {
				continue
			}
			emit(start, end, needCtx)
			adv = k
			break
		}
		i += adv
	}
}

// printedIBAN reports whether digit group gs[c] is the check digits of a
// printed IBAN: exactly two digits right after a two-letter country code
// ("DE87", "AT23"), and the whole printed run — country code, check digits
// and every following group up to the end of the run — is a valid IBAN of a
// known IBAN country with that country's length (ISO 13616, mod-97). Only
// then are the groups that follow an account number rather than a card;
// anything else ("AB12 4111 1111 1111 1111") is still a card candidate.
func printedIBAN(text string, gs [][2]int, c int) bool {
	a := gs[c][0]
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	if gs[c][1]-a != 2 || a < 2 || !isUpper(text[a-2]) || !isUpper(text[a-1]) {
		return false
	}
	if a >= 3 && isAlnumByte(text[a-3]) {
		return false // "XDE87": not a standalone country code
	}
	cc := text[a-2 : a]
	if _, ok := ibanLengths[cc]; !ok {
		return false
	}
	var b strings.Builder
	b.WriteString(cc)
	for _, g := range gs[c:] {
		b.WriteString(text[g[0]:g[1]])
	}
	return validIBAN(b.String())
}

func isAlnumByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// ibanLengths is the IBAN length per country (ISO 13616 registry).
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
	"BH": 22, "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24,
	"DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
	"FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27,
	"GT": 28, "HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26,
	"IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20,
	"LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20,
	"MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23, "PK": 24,
	"PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24,
	"SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25,
	"SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
	"YE": 30,
}

// entropy returns the Shannon entropy in bits per character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]float64{}
	for _, r := range s {
		freq[r]++
	}
	n := float64(len([]rune(s)))
	e := 0.0
	for _, c := range freq {
		p := c / n
		e -= p * math.Log2(p)
	}
	return e
}

var placeholders = []string{"xxxx", "****", "....", "your", "example", "sample", "changeme",
	"password", "secret", "dummy", "test1234", "<", "${", "{{", "%s", "redacted", "masked", "none", "null"}

func validGenericSecret(v string) bool {
	lv := strings.ToLower(v)
	for _, p := range placeholders {
		if strings.Contains(lv, p) {
			return false
		}
	}
	return entropy(v) >= 3.0
}

// validDBURL rejects connection strings whose password is a placeholder
// (documentation examples such as postgres://user:password@localhost).
func validDBURL(v string) bool {
	at := strings.LastIndexByte(v, '@')
	scheme := strings.Index(v, "://")
	if at < 0 || scheme < 0 || at < scheme {
		return false
	}
	cred := v[scheme+3 : at]
	c := strings.IndexByte(cred, ':')
	if c < 0 {
		return false
	}
	pw := strings.ToLower(cred[c+1:])
	switch pw {
	case "pass", "pw", "pwd", "user", "username", "root", "admin", "postgres", "mysql", "guest", "123456", "1234":
		return false
	}
	for _, p := range placeholders {
		if strings.Contains(pw, p) {
			return false
		}
	}
	return len(pw) >= 4
}

// ---- maskers ----

func maskMiddle(keepStart, keepEnd int) func(string) string {
	return func(v string) string {
		r := []rune(v)
		if len(r) <= keepStart+keepEnd {
			return strings.Repeat("*", len(r))
		}
		return string(r[:keepStart]) + strings.Repeat("*", len(r)-keepStart-keepEnd) + string(r[len(r)-keepEnd:])
	}
}

func maskRRN(v string) string {
	d := digits(v)
	return d[:6] + "-" + d[6:7] + "******"
}

func maskCard(v string) string {
	d := digits(v)
	return strings.Repeat("*", len(d)-4) + d[len(d)-4:]
}

func maskPhone(v string) string {
	d := digits(v)
	return d[:3] + "-****-" + d[len(d)-4:]
}

func maskEmail(v string) string {
	at := strings.LastIndexByte(v, '@')
	if at <= 0 {
		return maskMiddle(1, 0)(v)
	}
	return v[:1] + strings.Repeat("*", at-1) + v[at:]
}

// ---- built-in detectors ----

// Non-digit / non-alnum guards emulate \b around numbers (RE2 has no
// look-around).
const (
	nd  = `(?:^|[^0-9])`
	ndE = `(?:[^0-9]|$)`
	na  = `(?:^|[^A-Za-z0-9_])`
	naE = `(?:[^A-Za-z0-9_]|$)`
)

func Builtin() []*Detector {
	return []*Detector{
		// --- personal information ---
		{ID: "kr_rrn", Name: "주민등록번호/외국인등록번호", Category: CategoryPII, Severity: SeverityHigh, Digits: true,
			Re: regexp.MustCompile(nd + `(\d{6}(?: ?| ?` + cellJoin + ` ?| {0,2}- {0,2})[1-8]\d{6})` + ndE), Validate: validRRN, Key: digits, Mask: maskRRN,
			Context: []string{"주민", "외국인등록", "생년월일", "rrn", "jumin", "resident registration", "alien registration"},
			Check:   checkRRN},
		{ID: "credit_card", Name: "신용카드번호", Category: CategoryPII, Severity: SeverityHigh,
			Context: []string{"카드", "card", "신용", "체크", "결제", "visa", "master", "amex", "비자", "마스터", "credit", "debit", "expir", "pan",
				"diners", "jcb", "unionpay", "유효기간", "cvc", "cvv"},
			Find: findCards, Validate: validCard, CheckPlain: checkPlainCard, Mask: maskCard},
		{ID: "kr_passport", Name: "여권번호", Category: CategoryPII, Severity: SeverityMedium,
			HintsFold: []string{"여권", "passport"}, Back: 200, Ahead: 200,
			Re:      regexp.MustCompile(na + `([MSRGDmsrgd]\d{8}|[MSRGD]\d{3}[A-Z]\d{4})` + naE),
			Context: []string{"여권", "passport"}, Mask: maskMiddle(2, 2)},
		{ID: "kr_driver_license", Name: "운전면허번호", Category: CategoryPII, Severity: SeverityMedium, Digits: true,
			Re: regexp.MustCompile(nd + `((?:1[1-9]|2[0-8])-\d{2}-\d{6}-\d{2})` + ndE),
			// Document numbers have the same shape.
			Context: []string{"면허", "licence", "license"}, Check: checkLicence,
			Mask: maskMiddle(5, 2)},
		{ID: "kr_biz_reg", Name: "사업자등록번호", Category: CategoryPII, Severity: SeverityMedium, Digits: true,
			Re:       regexp.MustCompile(nd + `(\d{3}-\d{2}-\d{5})` + ndE),
			Validate: validBizReg, Mask: maskMiddle(3, 2)},
		{ID: "kr_corp_reg", Name: "법인등록번호", Category: CategoryPII, Severity: SeverityMedium, Digits: true,
			Re:       regexp.MustCompile(nd + `(\d{6}-\d{7})` + ndE),
			Validate: validCorpReg, Mask: maskMiddle(6, 2)},
		{ID: "bank_account", Name: "계좌번호", Category: CategoryPII, Severity: SeverityMedium, Digits: true,
			Re: regexp.MustCompile(nd + `(\d{2,6}-\d{2,6}-\d{2,7}(?:-\d{1,7})?)` + ndE),
			// Bank names that are also ordinary words (우리 "we", 하나 "one",
			// 기업 "company", 국민, "account manager") only in compound forms,
			// or directly beside the number (see besideShortBankName).
			Context: []string{"계좌", "예금주", "입금", "송금", "은행", "bank", "농협", "신한", "우리은행", "하나은행",
				"기업은행", "ibk", "국민은행", "kb", "카카오뱅크", "토스", "새마을", "우체국", "수협", "대출",
				"account no", "account number", "bank account"},
			Validate: validBankAccount,
			Check:    checkAccount,
			Mask:     maskMiddle(3, 3)},
		{ID: "iban", Name: "IBAN(해외계좌)", Category: CategoryPII, Severity: SeverityMedium,
			Re:       regexp.MustCompile(na + `([A-Z]{2}\d{2}[A-Z0-9]{11,30})` + naE),
			Validate: validIBAN, Mask: maskMiddle(4, 2)},
		{ID: "kr_mobile", Name: "휴대전화번호(대량)", Category: CategoryPII, Severity: SeverityMedium, MinCount: 5,
			Find: findMobiles, Key: mobileKey, Mask: maskPhone},
		{ID: "email_address", Name: "이메일 주소(대량)", Category: CategoryPII, Severity: SeverityLow, MinCount: 20,
			Hints: []string{"@"}, Back: 64, Ahead: 256,
			Re:   regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`),
			Key:  asciiLower,
			Mask: maskEmail},

		// --- credentials / secrets ---
		{ID: "private_key", Name: "개인키(Private Key)", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"-----BEGIN "},
			Re:    regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`),
			Mask:  func(v string) string { return v }},
		{ID: "aws_access_key", Name: "AWS Access Key", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"AKIA", "ASIA"},
			Re:    regexp.MustCompile(na + `((?:AKIA|ASIA)[0-9A-Z]{16})` + naE), Mask: maskMiddle(4, 2)},
		{ID: "aws_secret_key", Name: "AWS Secret Key", Category: CategorySecret, Severity: SeverityHigh,
			HintsFold: []string{"aws"}, Back: 0, Ahead: 160,
			Re:       regexp.MustCompile(`(?i)aws.{0,20}(?:secret|private).{0,20}?[=:"'\s]\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`),
			Validate: func(v string) bool { return entropy(v) >= 3.5 }, Mask: maskMiddle(4, 2)},
		{ID: "github_token", Name: "GitHub 토큰", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
			Re:    regexp.MustCompile(na + `((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})` + naE),
			Mask:  maskMiddle(6, 2)},
		{ID: "gitlab_token", Name: "GitLab 토큰", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"glpat-"},
			Re:    regexp.MustCompile(na + `(glpat-[A-Za-z0-9_-]{20,})`), Mask: maskMiddle(8, 2)},
		{ID: "slack_token", Name: "Slack 토큰", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"xox"},
			Re:    regexp.MustCompile(na + `(xox[baprs]-[A-Za-z0-9-]{10,})`), Mask: maskMiddle(5, 2)},
		{ID: "slack_webhook", Name: "Slack Webhook URL", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"hooks.slack.com"}, Back: 16,
			Re:   regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`),
			Mask: maskMiddle(34, 2)},
		{ID: "google_api_key", Name: "Google API Key", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"AIza"},
			Re:    regexp.MustCompile(na + `(AIza[0-9A-Za-z_-]{35})` + naE), Mask: maskMiddle(6, 2)},
		{ID: "stripe_key", Name: "Stripe Secret Key", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"_live_"},
			Re:    regexp.MustCompile(na + `((?:sk|rk)_live_[0-9a-zA-Z]{24,})`), Mask: maskMiddle(8, 2)},
		{ID: "anthropic_key", Name: "Anthropic API Key", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"sk-ant-"},
			Re:    regexp.MustCompile(na + `(sk-ant-[A-Za-z0-9_-]{32,})`), Mask: maskMiddle(10, 2)},
		{ID: "openai_key", Name: "OpenAI API Key", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"sk-"},
			Re:    regexp.MustCompile(na + `(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{48})` + naE),
			Mask:  maskMiddle(8, 2)},
		{ID: "db_connection", Name: "DB 접속정보(계정 포함)", Category: CategorySecret, Severity: SeverityHigh,
			HintsFold: []string{"postgres://", "postgresql://", "mysql://", "mariadb://", "mongodb://",
				"mongodb+srv://", "redis://", "rediss://", "amqp://", "amqps://", "mssql://", "sqlserver://"},
			Back: 1, Ahead: 256, Validate: validDBURL,
			Re: regexp.MustCompile(`((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@"'<>]+:[^\s@/"'<>]+@[^\s/"'<>]+)`),
			Mask: func(v string) string {
				at := strings.LastIndexByte(v, '@')
				c := strings.LastIndex(v[:at], ":")
				return v[:c+1] + "****" + v[at:]
			}},
		{ID: "azure_storage_key", Name: "Azure Storage Key", Category: CategorySecret, Severity: SeverityHigh,
			Hints: []string{"AccountKey="}, Back: 0,
			Re: regexp.MustCompile(`AccountKey=([A-Za-z0-9+/=]{80,})`), Mask: maskMiddle(4, 2)},
		{ID: "jwt", Name: "JWT 토큰", Category: CategorySecret, Severity: SeverityMedium,
			Hints: []string{"eyJ"}, Ahead: 8192,
			Re:   regexp.MustCompile(na + `(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`),
			Mask: maskMiddle(10, 0)},
		{ID: "generic_secret", Name: "비밀번호/시크릿 값", Category: CategorySecret, Severity: SeverityMedium,
			HintsFold: []string{"password", "passwd", "pwd", "secret", "api_key", "api-key", "apikey", "access_token",
				"access-token", "auth_token", "auth-token", "client_secret", "client-secret", "비밀번호", "패스워드", "암호"},
			Back: 1, Ahead: 128,
			Re:       regexp.MustCompile(`(?i)(?:\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret)\b|비밀번호|패스워드|암호)["']?\s*[:=：]\s*["']?([^\s"'<>,;]{8,64})`),
			Validate: validGenericSecret, Mask: maskMiddle(2, 0)},
	}
}
