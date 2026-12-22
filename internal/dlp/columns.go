package dlp

import (
	"bytes"
	"strings"
)

// columnScan reads a location's text as tables, line by line, to use what a
// column's header says about the values far below it: mobile numbers that a
// spreadsheet stripped of their leading 0 ("1020003000"), accounts and
// licence numbers, and reference numbers that only look like accounts. It
// is fed the text in order, each byte once, and keeps one line.
// rust/src/dlp/columns.rs is the same.
type columnScan struct {
	phone func(cell string) // called for each mobile number found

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
}

type tableHead struct {
	active, rows bool
	delim        byte // 0: a single column
	cols         [colKinds]uint64
}

type colKind int

const (
	colPhone colKind = iota
	colNumber
	colRef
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

func newColumnScan(phone func(string)) *columnScan {
	return &columnScan{phone: phone, headed: map[string]struct{}{}, refs: map[string]struct{}{}}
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
		switch {
		case isBareMobile(cell):
			switch {
			case in(colPhone):
				c.phone(string(cell))
				used = true
			case !in(colRef) && !in(colNumber) && cell[2] >= '2':
				// 010-0... and 010-1... are not assigned; ids are
				// often 1000000001.
				bare, bareN = i, bareN+1
			}
		case isDashedNumber(cell):
			if in(colRef) && len(c.refs) < maxTrackedValues {
				c.refs[string(cell)] = struct{}{}
			} else if in(colNumber) && len(c.headed) < maxTrackedValues {
				c.headed[string(cell)] = struct{}{}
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
			c.phone(v)
		}
		c.run = c.run[:0]
	}
}

// header records the columns a line without long numbers names.
func (c *columnScan) header(line []byte, delim byte) {
	c.label, c.labelDelim = append(c.label[:0], line...), delim
	next := tableHead{active: true, delim: delim}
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
		}
	}
	if named || next.rows {
		c.head = next
		c.misses = 0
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
	return k != colNone && k != colPhone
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
	start, quoted := 0, false
	for i, b := range line {
		switch {
		case b == '"' && (delim == ',' || delim == ';'):
			quoted = !quoted && len(bytes.TrimLeft(line[start:i], " ")) == 0
		case b == delim && delim != 0 && !quoted:
			add(start, i)
			start = i + 1
			if len(c.cells) == maxTableCols {
				return
			}
		}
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

func isDashedNumber(b []byte) bool {
	n := digitCount(b)
	return n >= 10 && len(b) <= 24 && n < len(b) && n+bytes.Count(b, []byte("-")) == len(b)
}

var (
	phoneHeaders = []string{"전화", "휴대폰", "핸드폰", "연락처", "연락 처", "모바일", "폰번호", "손전화", "phone", "mobile"}
	phoneWords   = []string{"tel", "telno", "hp", "hpno", "cell", "cellular", "contact"}
	// otherHeaders name columns of ids and amounts.
	otherHeaders = []string{"요금", "비용", "통신비", "금액", "합계", "매출", "잔액", "단가", "가격", "수량", "건수",
		"모델", "기종", "코드", "사번", "주문", "송장", "상품", "제품", "품목", "자재", "거래", "고객번호", "회원번호",
		"관리번호", "문서번호", "접수번호", "일련", "사업자", "headphone", "earphone", "microphone"}
	otherWords = []string{"id", "ids", "order", "invoice", "amount", "total", "price", "code", "sku", "item", "ref",
		"reference", "serial", "tracking", "cost", "costs", "charge", "charges", "fee", "fees", "sales", "revenue",
		"count", "qty", "quantity", "balance", "model", "sum"}
	numberHeaders = []string{"계좌", "통장", "면허", "account no", "account number", "bank account", "acct", "licence", "license"}
)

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
	}
	return colNone
}
