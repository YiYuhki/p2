package dlp

import (
	"bytes"
	"slices"
	"strings"
	"unicode/utf8"
)

// columnScan reads a location's text as tables, line by line, to use what a
// column's header says about the values far below it: mobile numbers that a
// spreadsheet stripped of their leading 0 ("1020003000"), accounts (also
// written without hyphens) and licence numbers, resident numbers that could
// be barcodes, and reference numbers that only look like accounts. It is fed
// the text in order, each byte once, and keeps one line.
//
// A line with a single cell is a header only for the bare values right below
// it (see endSingle): it may as well be a sentence or a title.
// rust/src/dlp/columns.rs is the same.
type columnScan struct {
	phone   func(cell string) // called for each mobile number found
	account func(cell string) // called for each account without hyphens

	line      []byte
	long      bool // the line is over maxTableLine: not a table row
	pendingNL bool

	cells [][2]int

	// idCols are the columns whose header is the key of an id or a time
	// ("order_id", "created_at"), idDelim the delimiter of their table.
	idCols  uint64
	idDelim byte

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
	// ids are 13-19 digits without separators of columns of references and
	// ids.
	ids map[string]struct{}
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
	// single: the header line had one cell with text, and only bare values
	// have followed it.
	single bool
}

type colKind int

const (
	colPhone colKind = iota
	colNumber
	colRef
	colResident // a resident number or birth date
	colAccount  // colNumber too: its values may lack hyphens
	colBirth    // colResident too: names only a birth date
	colWeakRef  // colRef too: a word like 계약서 or 참조 without "number"
	colValued   // colWeakRef too: it had a 13-digit value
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
		refResidents: map[string]struct{}{}, ids: map[string]struct{}{}}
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
		if c.head.single {
			c.head = tableHead{}
		}
		c.runN, c.run = 0, c.run[:0]
		return
	}
	if len(bytes.Trim(line, " \t\r\x1f")) == 0 {
		return
	}
	delim := c.delimiter(line)
	c.split(line, delim)
	data, filled, bareLine := false, 0, true
	for _, r := range c.cells {
		cell := line[r[0]:r[1]]
		data = data || digitCount(cell) >= longNumber
		if len(cell) > 0 {
			filled++
			bareLine = bareLine && isBareValue(cell)
		}
	}
	bareLine = bareLine && filled == 1
	if filled > 0 {
		c.endSingle(delim, filled, bareLine)
	}
	if delim != c.idDelim {
		c.idCols = 0
	}
	if c.head.active && delim != c.head.delim {
		if c.misses++; c.misses > 3 {
			c.head = tableHead{}
		}
	}
	if !data {
		if bareLine && delim == 0 {
			c.label, c.labelDelim = append(c.label[:0], line...), delim
		} else {
			c.header(line, delim, filled)
		}
		c.runN, c.run = 0, c.run[:0]
		return
	}
	if delim == 0 && !bareLine {
		c.label = c.label[:0] // prose: the next lines have another heading
	}
	c.labelledResidents(line)
	bare, bareN, used := -1, 0, false
	inTable := c.head.active && delim == c.head.delim
	if inTable {
		c.misses, c.head.rows = 0, true
	}
	for i, r := range c.cells {
		cell := line[r[0]:r[1]]
		in := func(k colKind) bool { return inTable && c.head.cols[k]&(1<<i) != 0 }
		joined := bytes.IndexByte(cell, cellJoin[0]) >= 0
		ref := in(colRef)
		if in(colWeakRef) {
			c.endWeakRef(line, i)
			ref = isBareValue(cell) && !c.labelledCell(line, i)
		}
		if ref {
			c.refNumbers(cell)
		}
		if n := len(cell); (ref || c.idCols&(1<<i) != 0) && n >= 13 && n <= 19 && digitCount(cell) == n {
			addTracked(c.ids, string(cell))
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
			case !ref && !in(colNumber) && cell[2] >= '2':
				// 010-0... and 010-1... are not assigned; ids are
				// often 1000000001.
				bare, bareN = i, bareN+1
			}
		case ref && isMobileDigits(cell):
			addTracked(c.refMobiles, mobileKey(string(cell)))
		case in(colPhone) && isMobileDigits(cell):
			c.mobile(string(cell)) // also when a reference column has it
		case isDashedNumber(cell):
			if ref {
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

// endSingle ends what a header of a single cell says once a line follows that
// is no bare value: the header was a sentence or a title ("붙임: 근로계약서"),
// or its values are over. filled is the number of cells with text. A row of
// several cells below a single header cell of a real table keeps what the
// header finds, not what it excludes.
func (c *columnScan) endSingle(delim byte, filled int, bare bool) {
	switch h := &c.head; {
	case !h.active || !h.single || bare && delim == h.delim:
	case filled == 1 || h.delim == 0 || delim != h.delim:
		*h = tableHead{}
	default:
		h.cols[colRef], h.cols[colWeakRef], h.single = 0, 0, false
	}
}

// endWeakRef ends the reference column i at a cell of words: the columns of a
// form ("제출서류 | 근로계약서", "부서 | 영업팀") hold no references. A state in
// place of a number ("취소", "합계", "N/A") does not end it, except in what
// looks like a form: a word and the state, and no reference number yet.
func (c *columnScan) endWeakRef(line []byte, i int) {
	if c.head.cols[colWeakRef]&(1<<i) == 0 {
		return
	}
	at := func(i int) []byte { return line[c.cells[i][0]:c.cells[i][1]] }
	cell := at(i)
	if digitCount(cell) == 13 && isBareValue(cell) {
		c.head.cols[colValued] |= 1 << i
	}
	form := c.head.cols[colValued]&(1<<i) == 0 && i > 0 && c.filled() == 2 && isWords(at(i-1))
	if isWords(cell) && (form || !isState(cell)) {
		c.head.cols[colRef] &^= 1 << i
		c.head.cols[colWeakRef] &^= 1 << i
	}
}

// filled is the number of cells with text.
func (c *columnScan) filled() int {
	n := 0
	for _, r := range c.cells {
		if r[0] < r[1] {
			n++
		}
	}
	return n
}

// labelledCell reports that the cell before cell i says what it is: a phone,
// an account, a licence or a resident number.
func (c *columnScan) labelledCell(line []byte, i int) bool {
	for i--; i >= 0; i-- {
		if r := c.cells[i]; r[0] < r[1] {
			k := headerKind(line[r[0]:r[1]], true)
			return k == colPhone || k == colNumber || k == colResident
		}
	}
	return false
}

// labelledResidents records the resident numbers without a hyphen of a line
// that names them ("주민등록번호: 9001011234568"): the label wins over any
// reference column.
func (c *columnScan) labelledResidents(line []byte) {
	labelled := false
	for i := 0; i < len(line); i++ {
		if !isDigitByte(line[i]) {
			continue
		}
		a := i
		for i < len(line) && isDigitByte(line[i]) {
			i++
		}
		n := i - a
		if n == 6 {
			b := i
			for b < len(line) && b-i < 2 && line[b] == ' ' {
				b++
			}
			e := b
			for e < len(line) && isDigitByte(line[e]) {
				e++
			}
			if b > i && e-b == 7 {
				n, i = 13, e
			}
		}
		if n != 13 {
			continue
		}
		if !labelled && !namesResidentNumber(line) {
			return
		}
		labelled = true
		addTracked(c.residents, digits(string(line[a:i])))
	}
}

// residentLabels name a resident number, unlike 주민세 or 주민센터.
var residentLabels = []string{"주민등록번호", "주민등록 번호", "주민번호", "주민 번호", "주민no", "외국인등록번호",
	"외국인 등록번호", "외국인등록 번호", "resident registration n", "alien registration n", "jumin"}

func namesResidentNumber(line []byte) bool {
	s := asciiLower(string(line))
	if slices.ContainsFunc(residentLabels, func(w string) bool { return strings.Contains(s, w) }) {
		return true
	}
	return slices.Contains(strings.FieldsFunc(s, func(r rune) bool { return r < 'a' || r > 'z' }), "rrn")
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
func (c *columnScan) header(line []byte, delim byte, filled int) {
	c.label, c.labelDelim = append(c.label[:0], line...), delim
	if delim == c.head.delim {
		for i := range c.cells {
			c.endWeakRef(line, i)
		}
	}
	c.idHeader(line, delim, filled)
	next := tableHead{active: true, delim: delim, n: len(c.cells), single: filled == 1}
	if c.head.active && c.head.rows && delim == c.head.delim {
		next = c.head // a row without numbers, or a header further down
	}
	named := false
	strict := strictHeader(delim, filled)
	for i, r := range c.cells {
		cell := line[r[0]:r[1]]
		k := headerKind(cell, strict)
		if k == colNone {
			continue
		}
		if filled == 1 && next.rows && !next.single && (k == colRef || k == colOther) {
			continue // a title or sentence within a table
		}
		if next.rows && next.cols[colRef]&(1<<i) != 0 && isState(cell) {
			continue // "합계" in place of a number
		}
		for j := range next.cols {
			next.cols[j] &^= 1 << i
		}
		if k < colKinds {
			next.cols[k] |= 1 << i
			named = true
			if k == colRef && headerKind(cell, true) != colRef {
				next.cols[colWeakRef] |= 1 << i
			}
			if k == colNumber && namesAccounts(cell, delim) {
				next.cols[colAccount] |= 1 << i
			}
			if k == colResident && !namesResidents(cell) {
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

// idHeader records the columns of ids and times a line without long numbers
// names.
func (c *columnScan) idHeader(line []byte, delim byte, filled int) {
	var cols uint64
	named := false
	strict := strictHeader(delim, filled)
	for i, r := range c.cells {
		if cell := line[r[0]:r[1]]; len(cell) > 0 {
			if filled > 1 && isIDKey(string(cell)) {
				cols |= 1 << i
			}
			named = named || c.idCols != 0 && headerKind(cell, strict) != colNone
		}
	}
	if cols != 0 || named {
		c.idCols, c.idDelim = cols, delim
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
	filled := c.filled()
	r := c.cells[col]
	cell := c.label[r[0]:r[1]]
	switch headerKind(cell, strictHeader(delim, filled)) {
	case colNone, colPhone, colResident:
		return false
	case colOther:
		return filled > 1 || !isSentence(string(cell))
	}
	return true
}

// strictHeader reports a header line that may as well be a sentence or a
// title: one cell, or cells that only punctuation separates ("붙임: 이력서,
// 근로계약서"). There a reference column needs a word for "number".
func strictHeader(delim byte, filled int) bool {
	return filled <= 1 || delim != cellSep[0] && delim != '\t'
}

// isSentence reports a line that is no header of a column of amounts or ids:
// over 3 words, words after a colon ("RE: Order"), the end of a sentence or
// a word for a document ("송장").
func isSentence(s string) bool {
	if label, numbered := splitRefLabel(asciiLower(s)); !numbered && isRefLabel(label, false) {
		return true
	}
	s = strings.TrimRight(s, " :：")
	return len(strings.Fields(s)) > 3 || strings.Contains(s, ": ") || strings.Contains(s, "：") ||
		slices.ContainsFunc([]string{".", "!", "?", "니다", "세요"}, func(e string) bool { return strings.HasSuffix(s, e) })
}

func (c *columnScan) delimiter(line []byte) byte {
	for _, d := range []byte{cellSep[0], '\t'} {
		if bytes.IndexByte(line, d) >= 0 {
			return d
		}
	}
	if h := c.head; h.active && h.delim != 0 && bytes.IndexByte(line, h.delim) >= 0 {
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

// isBareValue reports a cell of digits, spaces and hyphens only (and
// cellJoin, a space between two cells of a PDF).
func isBareValue(b []byte) bool {
	for _, c := range b {
		if !isDigitByte(c) && c != ' ' && c != '-' && c != cellJoin[0] {
			return false
		}
	}
	return digitCount(b) > 0
}

// isWords reports a cell with text but no digit.
func isWords(b []byte) bool {
	return digitCount(b) == 0 && bytes.ContainsFunc(b, func(r rune) bool { return r >= utf8.RuneSelf || isASCIILetter(byte(r)) })
}

// states stand in a column of numbers for a missing one, or for their sum.
var states = []string{"취소", "취소됨", "취소건", "합계", "총계", "소계", "누계", "총합계", "계", "미정", "보류", "완료", "대기", "대기중",
	"진행", "진행중", "처리중", "반려", "승인", "미승인", "발행", "미발행", "폐기", "삭제", "없음", "해당없음", "n/a", "na", "none", "null",
	"nil", "tbd", "total", "subtotal", "cancelled", "canceled", "cancel", "void", "pending", "done", "hold"}

func isState(cell []byte) bool {
	if len(cell) > 24 {
		return false
	}
	s := strings.ReplaceAll(asciiLower(string(cell)), " ", "")
	return slices.Contains(states, strings.Trim(s, "()[].:*-"))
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
	label, numbered := splitRefLabel(s)
	return has(accountHeaders) && !has(accountAmounts) && !has(accountProse) &&
		!isRefLabel(label, numbered) && (delim != 0 || endsWithAny(label, accountHeaders))
}

// namesResidents reports a resident number header that names more than a
// birth date.
func namesResidents(cell []byte) bool {
	s := strings.ReplaceAll(asciiLower(string(cell)), "생년월일", "")
	return headerKind([]byte(s), false) == colResident
}

// strongRefWords name a reference number without a word for "number".
var strongRefWords = []string{"refno", "orderno", "invoiceno", "isbn"}

// headerKind says what a header cell announces. With strict, words that only
// name a document ("계약서", "참조") announce no reference numbers.
func headerKind(cell []byte, strict bool) colKind {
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
	label, numbered := splitRefLabel(s)
	switch {
	case has(numberHeaders, nil):
		return colNumber
	case isRefLabel(label, numbered) && (!strict || numbered || endsWithAny(label, strongRefWords)):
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
