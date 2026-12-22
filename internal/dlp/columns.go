package dlp

import (
	"bytes"
	"slices"
	"strings"
)

// columnScan reads a location's text as tables, line by line, to use what a
// column's header says about the values far below it: mobile numbers that a
// spreadsheet stripped of their leading 0 ("1020003000"), accounts (also
// written without hyphens) and licence numbers, resident numbers that could
// be barcodes, and reference numbers that only look like accounts. It is fed the text in order, each byte once, and keeps one line.
// rust/src/dlp/columns.rs is the same.
type columnScan struct {
	phone   func(cell string) // called for each mobile number found
	account func(cell string) // called for each account without hyphens

	line      []byte
	long      bool // the line is over maxTableLine: not a table row
	pendingNL bool

	cells [][2]int

	head   tableHead
	misses int // lines in another layout since the last row

	label      []byte // the last line without long numbers
	labelDelim byte

	run       []string // headerless candidates not reported yet
	runN      int
	runCol    int
	runDelim  byte
	runReject bool

	// Values (as written) of account and licence columns, and of
	// reference columns.
	headed, refs map[string]struct{}
	// refMobiles are the mobileKeys of values of reference columns shaped
	// like mobile numbers, colMobiles those of phone columns, and residents
	// the 13-digit values (digits only) of resident number columns,
	// refResidents those of reference columns.
	refMobiles, colMobiles, residents, refResidents map[string]struct{}
}

func addTracked(m map[string]struct{}, v string) {
	if len(m) < maxTrackedValues {
		m[v] = struct{}{}
	}
}

type tableHead struct {
	active, rows bool
	delim        byte // 0: a single column
	cols         [colKinds]uint64
	n            int // cells of the header
}

type colKind int

const (
	colPhone colKind = iota
	colNumber
	colRef
	colResident // a resident number or birth date
	colAccount  // colNumber too: its values may lack hyphens
	colBirth    // colResident too: names only a birth date
	colKinds
	colOther // a header that rules the others out
	colNone
)

const (
	maxTableLine  = 4096
	maxTableCols  = 64
	maxHeaderCell = 60
	// minBareRun is the number of consecutive rows holding exactly one
	// 10-digit mobile number, in the same column, that count without a
	// phone header.
	minBareRun = 10
	// longNumber is the digits from which a cell is data, not a header.
	longNumber = 7
)

func newColumnScan(phone, account func(string)) *columnScan {
	return &columnScan{phone: phone, account: account,
		headed: map[string]struct{}{}, refs: map[string]struct{}{},
		refMobiles: map[string]struct{}{}, colMobiles: map[string]struct{}{}, residents: map[string]struct{}{},
		refResidents: map[string]struct{}{}}
}

func (c *columnScan) feed(s string) {
	for i := 0; i < len(s); {
		b := s[i]
		if c.pendingNL {
			// A paragraph end inside a table cell ("x\n" + cellSep) does
			// not end the row; one after a cell does.
			c.pendingNL = false
			if b != cellSep[0] || len(c.line) == 0 || c.line[len(c.line)-1] == cellSep[0] {
				c.endLine()
			}
		}
		if b == '\n' {
			c.pendingNL = true
			i++
			continue
		}
		j := strings.IndexByte(s[i:], '\n')
		if j < 0 {
			j = len(s) - i
		}
		if room := maxTableLine - len(c.line); j <= room {
			c.line = append(c.line, s[i:i+j]...)
		} else {
			c.long = true
		}
		i += j
	}
}

func (c *columnScan) finish() {
	c.endLine()
}

func (c *columnScan) endLine() {
	line, long := bytes.TrimRight(c.line, "\r"), c.long
	c.line, c.long = c.line[:0], false
	if long {
		c.runN, c.run = 0, c.run[:0]
		return
	}
	if len(bytes.Trim(line, " \t\r\x1f")) == 0 {
		return
	}
	delim := c.delimiter(line)
	c.split(line, delim)
	data := false
	for _, r := range c.cells {
		data = data || digitCount(line[r[0]:r[1]]) >= longNumber
	}
	if c.head.active && delim != c.head.delim {
		if c.misses++; c.misses > 3 {
			c.head = tableHead{}
		}
	}
	if !data {
		c.header(line, delim)
		c.runN, c.run = 0, c.run[:0]
		return
	}
	bare, bareN, used := -1, 0, false
	inTable := c.head.active && delim == c.head.delim
	if inTable {
		c.misses, c.head.rows = 0, true
	}
	for i, r := range c.cells {
		cell := line[r[0]:r[1]]
		in := func(k colKind) bool { return inTable && c.head.cols[k]&(1<<i) != 0 }
		joined := bytes.IndexByte(cell, cellJoin[0]) >= 0
		if in(colRef) {
			c.refNumbers(cell)
		}
		switch {
		case in(colAccount) && isPlainAccount(cell):
			c.account(string(cell))
		case digitCount(cell) == 13 && (in(colResident) && !joined || inTable && joined && c.joinedResident(i)):
			addTracked(c.residents, digits(string(cell)))
		case isBareMobile(cell):
			switch {
			case in(colPhone):
				c.mobile(string(cell))
				used = true
			case !in(colRef) && !in(colNumber) && cell[2] >= '2':
				// 010-0... and 010-1... are not assigned; ids are
				// often 1000000001.
				bare, bareN = i, bareN+1
			}
		case in(colRef) && isMobileDigits(cell):
			addTracked(c.refMobiles, mobileKey(string(cell)))
		case in(colPhone) && isMobileDigits(cell):
			c.mobile(string(cell)) // also when a reference column has it
		case isDashedNumber(cell):
			if in(colRef) {
				addTracked(c.refs, string(cell))
			} else if in(colNumber) {
				addTracked(c.headed, string(cell))
			}
		}
	}
	if used || bareN != 1 {
		c.runN, c.run = 0, c.run[:0]
		return
	}
	if c.runN == 0 || c.runCol != bare || c.runDelim != delim {
		c.runN, c.run = 0, c.run[:0]
		c.runCol, c.runDelim = bare, delim
	}
	r := c.cells[bare]
	cell := string(line[r[0]:r[1]])
	if c.runN == 0 {
		c.runReject = c.labelRejects(bare, delim) // reuses c.cells
	}
	c.runN++
	if c.runReject {
		return
	}
	c.run = append(c.run, cell)
	if c.runN >= minBareRun {
		for _, v := range c.run {
			c.mobile(v)
		}
		c.run = c.run[:0]
	}
}

// joinedResident reports whether cell i, a number joined across two cells of
// a PDF (cellJoin), is below a resident number header. The row lacks the cell
// it was joined with, and those the PDF draws elsewhere, so the header may be
// as many cells further on.
func (c *columnScan) joinedResident(i int) bool {
	cols := c.head.cols[colResident] &^ c.head.cols[colBirth]
	for k := i; k <= i+max(0, c.head.n-len(c.cells)) && k < maxTableCols; k++ {
		if cols&(1<<k) != 0 {
			return true
		}
	}
	return false
}

// refNumbers records the 13-digit numbers of a reference cell ("2605123250001",
// "260512 3250001", "2605123250001-01").
func (c *columnScan) refNumbers(cell []byte) {
	if digitCount(cell) == 13 {
		addTracked(c.refResidents, digits(string(cell)))
		return
	}
	for i := 0; i < len(cell); i++ {
		j := i
		for j < len(cell) && isDigitByte(cell[j]) {
			j++
		}
		if j-i == 13 {
			addTracked(c.refResidents, string(cell[i:j]))
		}
		i = max(i, j-1)
	}
}

func (c *columnScan) mobile(v string) {
	addTracked(c.colMobiles, mobileKey(v))
	c.phone(v)
}

// header records the columns a line without long numbers names.
func (c *columnScan) header(line []byte, delim byte) {
	c.label, c.labelDelim = append(c.label[:0], line...), delim
	next := tableHead{active: true, delim: delim, n: len(c.cells)}
	if c.head.active && c.head.rows && delim == c.head.delim {
		next = c.head // a row without numbers, or a header further down
	}
	named := false
	for i, r := range c.cells {
		k := headerKind(line[r[0]:r[1]])
		if k == colNone {
			continue
		}
		for j := range next.cols {
			next.cols[j] &^= 1 << i
		}
		if k < colKinds {
			next.cols[k] |= 1 << i
			named = true
			if k == colNumber && namesAccounts(line[r[0]:r[1]], delim) {
				next.cols[colAccount] |= 1 << i
			}
			if k == colResident && !namesResidents(line[r[0]:r[1]]) {
				next.cols[colBirth] |= 1 << i
			}
		}
	}
	if named || next.rows {
		c.head = next
		c.misses = 0
	}
	if !named && delim == 0 {
		// Prose after the word: a number further down is not its value.
		c.head.cols[colAccount] = 0
	}
}

func (c *columnScan) labelRejects(col int, delim byte) bool {
	if len(c.label) == 0 || c.labelDelim != delim {
		return false
	}
	c.split(c.label, delim)
	if col >= len(c.cells) {
		return false
	}
	r := c.cells[col]
	k := headerKind(c.label[r[0]:r[1]])
	return k != colNone && k != colPhone && k != colResident
}

func (c *columnScan) delimiter(line []byte) byte {
	for _, d := range []byte{cellSep[0], '\t'} {
		if bytes.IndexByte(line, d) >= 0 {
			return d
		}
	}
	if h := c.head; h.active && (h.delim == 0 || bytes.IndexByte(line, h.delim) >= 0) {
		return h.delim
	}
	best, bestN := byte(0), 0
	for _, d := range []byte{',', ';', '|'} {
		if n := bytes.Count(line, []byte{d}); n > bestN {
			best, bestN = d, n
		}
	}
	return best
}

// split sets c.cells to the trimmed cells of line, without their quotes
// (a delimiter inside "..." does not split).
func (c *columnScan) split(line []byte, delim byte) {
	c.cells = c.cells[:0]
	add := func(a, b int) {
		for a < b && strings.IndexByte(" \r\"'", line[a]) >= 0 {
			a++
		}
		for a < b && strings.IndexByte(" \r\"'", line[b-1]) >= 0 {
			b--
		}
		c.cells = append(c.cells, [2]int{a, b})
	}
	// blank: only spaces since the start of the cell.
	start, quoted, blank := 0, false, true
	for i, b := range line {
		if b == delim && delim != 0 && !quoted {
			add(start, i)
			start, blank = i+1, true
			if len(c.cells) == maxTableCols {
				return
			}
			continue
		}
		if b == '"' && (delim == ',' || delim == ';') {
			quoted = !quoted && blank
		}
		blank = blank && b == ' '
	}
	add(start, len(line))
}

func digitCount(b []byte) int {
	n := 0
	for _, c := range b {
		if isDigitByte(c) {
			n++
		}
	}
	return n
}

// isBareMobile reports a mobile number without its leading 0.
func isBareMobile(b []byte) bool {
	return len(b) == 10 && b[0] == '1' && b[1] == '0' && digitCount(b) == 10
}

// isMobileDigits reports a mobile number, digits only, with its leading 0.
func isMobileDigits(b []byte) bool {
	n := 10
	if bytes.HasPrefix(b, []byte("010")) {
		n = 11
	}
	return len(b) >= n && len(b) <= 11 && bytes.HasPrefix(b, []byte("01")) && digitCount(b) == len(b)
}

// isPlainAccount reports 10-16 digits, or groups of them joined by single
// spaces.
func isPlainAccount(b []byte) bool {
	n := digitCount(b)
	return n >= 10 && n <= 16 && n+bytes.Count(b, []byte(" ")) == len(b) && !bytes.Contains(b, []byte("  "))
}

func isDashedNumber(b []byte) bool {
	n := digitCount(b)
	return n >= 10 && len(b) <= 24 && n < len(b) && n+bytes.Count(b, []byte("-")) == len(b)
}

var (
	phoneHeaders = []string{"전화", "휴대폰", "핸드폰", "연락처", "연락 처", "모바일", "폰번호", "손전화", "phone", "mobile"}
	phoneWords   = []string{"tel", "telno", "hp", "hpno", "cell", "cellular", "contact"}
	// residentHeaders name columns of resident numbers.
	residentHeaders = []string{"주민", "외국인등록", "생년월일", "resident registration", "alien registration"}
	residentWords   = []string{"rrn", "jumin"}
	// idHeaders name columns of ids and amounts, unless they also name a
	// phone ("customer phone").
	idHeaders = []string{"자산", "증번", "예산", "실적", "품번", "부품", "설비", "도면"}
	idWords   = []string{"material", "customer", "vendor", "supplier", "part", "product", "asset", "equipment",
		"budget", "actual", "lot", "batch"}
	// otherHeaders name columns of ids and amounts.
	otherHeaders = []string{"요금", "비용", "통신비", "금액", "합계", "매출", "잔액", "단가", "가격", "수량", "건수",
		"모델", "기종", "코드", "사번", "주문", "송장", "상품", "제품", "품목", "자재", "거래", "고객번호", "회원번호",
		"관리번호", "문서번호", "접수번호", "일련", "사업자", "headphone", "earphone", "microphone"}
	otherWords = []string{"id", "ids", "order", "invoice", "amount", "total", "price", "code", "sku", "item", "ref",
		"reference", "serial", "tracking", "cost", "costs", "charge", "charges", "fee", "fees", "sales", "revenue",
		"count", "qty", "quantity", "balance", "model", "sum"}
	numberHeaders = []string{"계좌", "통장", "면허", "account no", "account number", "bank account", "acct", "licence", "license"}
	// accountHeaders name accounts whose values may lack hyphens ("account
	// no" may be any customer's account); with accountAmounts the column
	// holds something else, and accountProse, the words with a particle, is
	// a sentence.
	accountHeaders = []string{"계좌", "통장", "bank account"}
	accountAmounts = []string{"금액", "잔액", "잔고", "합계", "한도", "수수료", "건수", "일시",
		"amount", "balance", "total", "limit", "fee", "date"}
	accountProse = []string{"계좌로", "계좌를", "계좌에", "계좌가", "계좌는", "계좌와",
		"계좌번호를", "계좌번호로", "계좌번호가", "계좌번호는", "계좌번호와",
		"통장으로", "통장을", "통장에", "통장과"}
)

// namesAccounts reports an account header whose values may lack hyphens. A
// line of its own (no delimiter) must end with the word.
func namesAccounts(cell []byte, delim byte) bool {
	s := asciiLower(string(cell))
	has := func(words []string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
	}
	label, numbered := splitLabel(s)
	return has(accountHeaders) && !has(accountAmounts) && !has(accountProse) &&
		!isRefLabel(label, numbered) && (delim != 0 || endsWithAny(label, accountHeaders))
}

// namesResidents reports a resident number header that names more than a
// birth date.
func namesResidents(cell []byte) bool {
	s := strings.ReplaceAll(asciiLower(string(cell)), "생년월일", "")
	return headerKind([]byte(s)) == colResident
}

// headerKind says what a header cell announces.
func headerKind(cell []byte) colKind {
	if len(cell) == 0 || len(cell) > maxHeaderCell || digitCount(cell) > 2 || bytes.IndexByte(cell, '@') >= 0 {
		return colNone
	}
	s := asciiLower(string(cell))
	has := func(subs, words []string) bool {
		for _, w := range subs {
			if strings.Contains(s, w) {
				return true
			}
		}
		if len(words) == 0 {
			return false
		}
		// "H.P." is one word, "order_id" two.
		for _, f := range strings.FieldsFunc(strings.ReplaceAll(s, ".", ""), func(r rune) bool { return r < 'a' || r > 'z' }) {
			for _, w := range words {
				if f == w {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has(numberHeaders, nil):
		return colNumber
	case isRefLabel(splitLabel(s)):
		return colRef
	case has(otherHeaders, otherWords):
		return colOther
	case has(phoneHeaders, phoneWords):
		return colPhone
	case has(residentHeaders, residentWords):
		return colResident
	case has(idHeaders, idWords):
		return colOther
	}
	return colNone
}
