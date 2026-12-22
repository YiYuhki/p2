package dlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/text/encoding/korean"
)

// useParsers sets the limits of the parser children for one test.
func useParsers(t testing.TB, l ParserLimits) {
	t.Helper()
	old := parsers
	SetParserLimits(l)
	t.Cleanup(func() { parsers = old })
}

func useMemory(t *testing.T, bytes int64) {
	t.Helper()
	old := scanMemory
	SetScanMemory(bytes)
	t.Cleanup(func() { scanMemory = old })
}

// A nested 7z held one of the slots for 7-Zip while its contents waited for
// another: five levels, or four files of two levels, waited forever.
func TestNested7zDoesNotWaitForItself(t *testing.T) {
	need7z(t)
	SetArchiveTools("", 4)
	s := newScanner(t)
	ctx, cancel := context.WithTimeout(context.Background(), slow(20*time.Second))
	defer cancel()
	rep := s.ScanMessage(ctx, attachMsg("a.7z", "application/x-7z-compressed", nested7z(t, 5)))
	if !hasRRN(rep) || rep.Escalated {
		t.Errorf("five levels: %+v", rep)
	}
	two := attachMsg("a.7z", "application/x-7z-compressed", nested7z(t, 2))
	SetArchiveTools("", 1)
	defer SetArchiveTools("", 4)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if rep := s.ScanMessage(ctx, two); !hasRRN(rep) || rep.Escalated {
				t.Errorf("two levels: %+v", rep)
			}
		})
	}
	wg.Wait()
}

// A scan waiting for a slot ends with its context, and its file counts as
// not inspected.
func TestWaitingForASlotEndsWithContext(t *testing.T) {
	need7z(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	tools := DetectArchiveTools("", 1)
	conv := &Converter{HEIFCmd: "true", PDFToPPMCmd: "true", sem: make(chan struct{}, 1)}
	tess := NewTesseract("true", "", 0, 1)
	pool := newChildPool(ParserLimits{Procs: 1, MemoryMB: 256, Timeout: time.Second})
	tools.sem <- struct{}{}
	conv.sem <- struct{}{}
	tess.sem <- struct{}{}
	pool.sem <- struct{}{}
	oldTools, oldParsers := archiveTools, parsers
	defer func() { archiveTools, parsers = oldTools, oldParsers }()
	archiveTools = tools
	start := time.Now()
	s := newScanner(t)
	for name, data := range map[string][]byte{"a.7z": fixture(t, "rrn.7z")} {
		if rep := s.ScanMessage(ctx, attachMsg(name, "a/b", data)); !rep.Escalated || hasRRN(rep) {
			t.Errorf("%s: %+v", name, rep)
		}
	}
	if _, err := conv.HEIF(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("HEIF: %v", err)
	}
	if _, _, err := conv.PDF(ctx, nil, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("PDF: %v", err)
	}
	if _, err := tess.Recognize(ctx, tinyPNG()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("OCR: %v", err)
	}
	parsers = pool
	if rep := s.ScanMessage(ctx, attachMsg("a.pdf", "a/b", minimalPDF("900101-1234567"))); !rep.Escalated || hasRRN(rep) {
		t.Errorf("a.pdf: %+v", rep)
	}
	if took := time.Since(start); took > slow(2*time.Second) {
		t.Errorf("took %v", took)
	}
}

// Whatever ends a child leaves the file uninspected, and the next one is read
// by another.
func TestParserChildFailures(t *testing.T) {
	bomb := hostileNamed(t, "a.pdf: a cross-reference table of 400 million")
	outOfMemory := "메모리 한도"
	if raceEnabled {
		outOfMemory = childDied // it looks like anything then
	}
	loop := hostileNamed(t, "a.pdf: an object stream of 4 billion")
	good := attachMsg("a.pdf", "a/b", minimalPDF("900101-1234567"))
	s := newScanner(t)
	for _, c := range []struct {
		name, want string
		data       []byte
		lim        ParserLimits
		deadline   time.Duration
	}{
		{"memory", outOfMemory, bomb, ParserLimits{Procs: 1, MemoryMB: 128}, 0},
		{"time", "시간 한도", loop, ParserLimits{Procs: 1, Timeout: 300 * time.Millisecond}, 0},
		{"context", "취소", loop, ParserLimits{Procs: 1}, 300 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			useParsers(t, c.lim)
			ctx := context.Background()
			if c.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, c.deadline)
				defer cancel()
			}
			start := time.Now()
			rep := s.ScanMessage(ctx, attachMsg("a.pdf", "a/b", c.data))
			took := time.Since(start)
			if !rep.Escalated || !strings.Contains(fmt.Sprint(rep.Uninspectable), c.want) {
				t.Errorf("escalated %v, %v", rep.Escalated, rep.Uninspectable)
			}
			if c.name != "memory" && took > slow(1500*time.Millisecond) {
				t.Errorf("took %v", took)
			}
			parsers.lim.Timeout = time.Minute
			if rep := s.ScanMessage(context.Background(), good); !hasRRN(rep) || rep.Escalated {
				t.Errorf("the next file: %+v", rep)
			}
		})
	}
	// An image to OCR.
	useParsers(t, ParserLimits{Procs: 1, Timeout: time.Millisecond})
	ocr, err := NewScanner(Options{ScanAttachments: true, OCR: OCROptions{Engine: NewTesseract("true", "", 0, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	if rep := ocr.ScanMessage(context.Background(), attachMsg("a.png", "a/b", blank(2000, 1500, 200))); !rep.Escalated ||
		!strings.Contains(fmt.Sprint(rep.Uninspectable), "시간 한도") {
		t.Errorf("image: %+v", rep)
	}
	// Killed, and more output than allowed.
	useParsers(t, ParserLimits{Procs: 1})
	req := childRequest{Kind: "image", MaxPixels: 1 << 20}
	if _, err := parsers.call(context.Background(), req, blank(400, 300, 200), 10, nil); fmt.Sprint(err) != "분석 프로세스 출력 한도 초과" {
		t.Errorf("output: %v", err)
	}
	if _, err := parsers.call(context.Background(), req, tinyPNG(), 1<<20, func(byte, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { recover() }()
		parsers.call(context.Background(), req, blank(400, 300, 200), 1<<20, func(byte, []byte) error { panic("x") })
		t.Error("no panic")
	}()
	if _, err := parsers.call(context.Background(), req, tinyPNG(), 1<<20, func(byte, []byte) error { return nil }); err != nil {
		t.Fatalf("after a panic: %v", err)
	}
	syscall.Kill(parsers.idle[0].cmd.Process.Pid, syscall.SIGKILL)
	<-parsers.idle[0].exited
	if rep := s.ScanMessage(context.Background(), good); !hasRRN(rep) || rep.Escalated {
		t.Errorf("killed while idle: %+v", rep)
	}
}

func hostileNamed(t *testing.T, name string) []byte {
	t.Helper()
	for _, h := range hostileFiles() {
		if h.String() == name {
			return h.make(t, h.n)
		}
	}
	t.Fatal(name)
	return nil
}

// Children are limited in number, and reused.
func TestParserChildrenBounded(t *testing.T) {
	useParsers(t, ParserLimits{Procs: 2})
	s := newScanner(t)
	files := map[string][]byte{}
	for i := range 20 {
		files[fmt.Sprintf("%d.pdf", i)] = minimalPDF("900101-1234567")
	}
	msg := []byte(strings.ReplaceAll(attachmentsMail(map[string][]byte{"a.zip": zipFiles(t, files)}), "\n", "\r\n"))
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if rep := s.ScanMessage(context.Background(), msg); len(rep.Findings) < 20 || rep.Escalated {
				t.Errorf("%+v", rep)
			}
		})
	}
	wg.Wait()
	parsers.mu.Lock()
	defer parsers.mu.Unlock()
	if n := len(parsers.idle); n == 0 || n > 2 {
		t.Errorf("%d idle children", n)
	}
}

// Images are decoded in a child with the memory they need; what they claim to
// be does not count against anybody else.
func TestHostileImages(t *testing.T) {
	var progressive bytes.Buffer
	if err := jpeg.Encode(&progressive, image.NewGray(image.Rect(0, 0, 4000, 3000)), nil); err != nil {
		t.Fatal(err)
	}
	peak := peakHeap(func() {
		out, err := prepareIsolated(context.Background(), progressive.Bytes(), 60_000_000)
		if err != nil || len(out) == 0 {
			t.Errorf("a photo: %d bytes, %v", len(out), err)
		}
	})
	if peak > 32<<20 && !raceEnabled {
		t.Errorf("a photo took %d MiB here", peak>>20)
	}
	bmp := append([]byte("BM\x00\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00\x60\xea\x00\x00\xe0\x03\x00\x00\x01\x00\x18\x00"), make([]byte, 100)...)
	for name, img := range map[string][]byte{
		"60 million pixels of 8 bytes, 1 MB of data": pngSized(7700, 7700),
		"too many pixels":     pngSized(1<<31-1, 3),
		"a bitmap of nothing": bmp,
		"a TIFF of counts":    []byte("II*\x00\x08\x00\x00\x00\x02\x00\x00\x01\x04\x00\xff\xff\xff\x3f\x08\x00\x00\x00\x01\x01\x04\x00\xff\xff\xff\x3f\x08\x00\x00\x00"),
	} {
		start := time.Now()
		if _, err := prepareIsolated(context.Background(), img, 60_000_000); err == nil {
			t.Errorf("%s: no error", name)
		}
		if took := time.Since(start); took > slow(5*time.Second) {
			t.Errorf("%s: took %v", name, took)
		}
	}
}

// ---- memory ----

func TestMemBudget(t *testing.T) {
	bg := context.Background()
	soon := func() context.Context {
		ctx, cancel := context.WithTimeout(bg, 30*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	b := newMemBudget(100)
	first, second, third := b.lease(), b.lease(), b.lease()
	if !first.acquire(soon(), 60) || !second.acquire(soon(), 30) {
		t.Fatal("within the budget")
	}
	// One scan may go past it; the others wait until their context ends.
	if !first.acquire(soon(), 60) {
		t.Fatal("the first to wait must go on")
	}
	if second.acquire(soon(), 60) || third.acquire(soon(), 1) {
		t.Fatal("memory past the budget")
	}
	got := make(chan bool)
	go func() { got <- second.acquire(bg, 60) }()
	for {
		b.mu.Lock()
		n := len(b.waiting)
		b.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if third.acquire(soon(), 1) {
		t.Fatal("a new scan must not overtake one that holds memory")
	}
	first.close()
	if !<-got {
		t.Fatal("not woken")
	}
	second.close()
	third.close()
	if b.used != 0 || b.elder != nil || len(b.waiting) != 0 {
		t.Fatalf("left: %+v", b)
	}
	// Scans that each hold some and want more do not wait for each other.
	b = newMemBudget(10)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(bg, 20*time.Second)
	defer cancel()
	for i := range 50 {
		wg.Go(func() {
			l := b.lease()
			defer l.close()
			for n := range 4 {
				if !l.acquire(ctx, int64(1+(i+n)%4)) {
					t.Error("not granted")
				}
				time.Sleep(time.Millisecond / 4)
			}
		})
	}
	wg.Wait()
	if b.used != 0 || b.elder != nil {
		t.Fatalf("left: %+v", b)
	}
}

func TestSystemMemory(t *testing.T) {
	const gib = 1 << 30
	mem := "MemTotal:       16777216 kB\nMemFree: 1 kB\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  int64
	}{
		"nothing known": {nil, 2 * gib},
		"machine":       {map[string]string{"/proc/meminfo": mem}, 16 * gib},
		"container v2":  {map[string]string{"/proc/meminfo": mem, "/sys/fs/cgroup/memory.max": "1073741824\n"}, gib},
		"no limit v2":   {map[string]string{"/proc/meminfo": mem, "/sys/fs/cgroup/memory.max": "max\n"}, 16 * gib},
		"no limit v1":   {map[string]string{"/proc/meminfo": mem, "/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n"}, 16 * gib},
		"a parent": {map[string]string{"/proc/meminfo": mem, "/proc/self/cgroup": "0::/system.slice/secmail.service\n",
			"/sys/fs/cgroup/system.slice/secmail.service/memory.max": "max\n", "/sys/fs/cgroup/system.slice/memory.max": "2147483648\n"}, 2 * gib},
		"v1 group": {map[string]string{"/proc/meminfo": mem, "/proc/self/cgroup": "5:cpu:/x\n4:memory:/a\n",
			"/sys/fs/cgroup/memory/a/memory.limit_in_bytes": "3221225472"}, 3 * gib},
	} {
		got := systemMemory(func(f string) ([]byte, error) {
			if s, ok := c.files[f]; ok {
				return []byte(s), nil
			}
			return nil, os.ErrNotExist
		})
		if got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// 190 MB of text in a mail of 1.2 MB took 800 MB, and six at once 4.7 GB.
func TestTextBombMemory(t *testing.T) {
	size := 16 << 20
	if raceEnabled {
		size = 4 << 20
	}
	text := append(bytes.Repeat([]byte("2026-12-22 INFO user=u12345 path=/api/v1/items status=200\n"), size/58), testRRN...)
	msg := attachMsg("a.zip", "a/b", zipOrdered(t, []zipEntry{{"app.log", text}, {"xl/x.txt", []byte("x")}}))
	sheet := `<sheetData>` + strings.Repeat(`<row><c><v>1</v></c><c t="s"><v>0</v></c></row>`, size/200) + `<row><c><v>` + testRRN + `</v></c></row></sheetData>`
	xlsx := attachMsg("a.xlsx", "a/b", zipOrdered(t, []zipEntry{{"[Content_Types].xml", []byte("<Types/>")},
		{"xl/worksheets/sheet1.xml", []byte(sheet)}, {"xl/sharedStrings.xml", []byte("<sst><si><t>a</t></si></sst>")}}))
	s := newScanner(t)
	peak := peakHeap(func() {
		var wg sync.WaitGroup
		for _, m := range [][]byte{msg, msg, xlsx} {
			wg.Go(func() {
				if rep := s.ScanMessage(context.Background(), m); !hasRRN(rep) || rep.Escalated {
					t.Errorf("%+v", rep)
				}
			})
		}
		wg.Wait()
	})
	if peak > 80<<20 {
		t.Errorf("three scans of %d MB took %d MiB", size>>20, peak>>20)
	}
}

// Files that must be held whole wait for memory, and count as not inspected
// when the deadline comes first.
func TestNoMemoryEscalates(t *testing.T) {
	useMemory(t, 1<<20)
	other := scanMemory.lease()
	other.acquire(context.Background(), 2<<20) // the elder
	data := zipOrdered(t, []zipEntry{{"a.pdf", minimalPDF("900101-1234567")}})
	s := newScanner(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	rep := s.ScanMessage(ctx, attachMsg("a.zip", "a/b", data))
	if !rep.Escalated || hasRRN(rep) || time.Since(start) > slow(time.Second) {
		t.Errorf("after %v: %+v", time.Since(start), rep)
	}
	other.close()
	if rep := s.ScanMessage(context.Background(), attachMsg("a.zip", "a/b", data)); !hasRRN(rep) || rep.Escalated {
		t.Errorf("with memory: %+v", rep)
	}
	if scanMemory.used != 0 {
		t.Errorf("%d bytes not given back", scanMemory.used)
	}
}

// Text read piece by piece gives what it gives read whole, in every encoding
// and wherever the pieces are cut.
func TestStreamedTextSameAsWhole(t *testing.T) {
	defer func(n int) { streamMin = n }(streamMin)
	rnd := rand.New(rand.NewSource(1))
	words := []string{testRRN, "010-2345-6789", "카드 4111 1111 1111 1111", "AKIAIOSFODNN7EXAMPLE", "한글 문장입니다", "log line 12345", "\t", "\n", "\n",
		"a\u00a0b", "900101\u20111234567", "이름,주민번호\n", "begin with 3 things"}
	texts := map[string][]byte{}
	for i := range 2 {
		var b strings.Builder
		for b.Len() < 400<<10 {
			b.WriteString(words[rnd.Intn(len(words))])
			b.WriteString(strings.Repeat(" ", rnd.Intn(3)))
			if rnd.Intn(300) == 0 {
				b.WriteString(strings.Repeat("가", rnd.Intn(3000)))
			}
		}
		s := b.String()
		cp949, err := korean.EUCKR.NewEncoder().String(strings.NewReplacer("\u00a0", "", "\u2011", "").Replace(s))
		if err != nil {
			t.Fatal(err)
		}
		texts[fmt.Sprintf("%d.txt", i)] = []byte(s)
		texts[fmt.Sprintf("%d-bom.csv", i)] = []byte("\ufeff" + s)
		texts[fmt.Sprintf("%d.tsv", i)] = []byte(s)
		texts[fmt.Sprintf("%d-cp949.csv", i)] = []byte(cp949)
		texts[fmt.Sprintf("%d-cp949.tsv", i)] = []byte(cp949)
		texts[fmt.Sprintf("%d-broken.txt", i)] = []byte(strings.ReplaceAll(s, "sentence", "\xff\xfe\xff"))
	}
	texts["uu.txt"] = append([]byte(strings.Repeat("log\n", 200<<10)), uuencodeForTest("a.zip", zipOf(t, map[string]string{"a.txt": testRRN}))...)
	texts["nul.txt"] = append(bytes.Repeat([]byte("log\n"), 200<<10), "9\x000\x000\x001\x000\x001\x00-\x001234567 주민번호"...)
	texts["utf16.txt"] = append([]byte("\xff\xfe"), utf16le(strings.Repeat("가 "+testRRN+"\n", 20<<10))...)
	run := func(name string, data []byte, min int) (string, int64) {
		streamMin = min
		var sb strings.Builder
		sink := func(loc string) func(string, int, int, bool) {
			return func(s string, lo, hi int, _ bool) { sb.WriteString(loc + "|" + s[lo:hi]) }
		}
		ex := extract(context.Background(), "x", name, data, DefaultLimits(), 1<<30, builtinOverlap(), extractImageOpts, sink)
		return fmt.Sprint(strings.ReplaceAll(sb.String(), "x|", ""), ex.Problems, ex.Images, ex.Truncated, ex.Unknown), ex.Inflated
	}
	same := func(what, name string, data []byte) {
		streamed, a := run(name, data, 100<<10)
		whole, b := run(name, data, 1<<30)
		if streamed != whole || a != b {
			i := 0
			for i < min(len(streamed), len(whole)) && streamed[i] == whole[i] {
				i++
			}
			t.Errorf("%s: %d and %d bytes, differ at %d: %.40q %.40q", what, len(streamed), len(whole), i, streamed[i:], whole[i:])
		}
	}
	for name, data := range texts {
		same(name, name, data)
		same(name+" in a zip", "a.zip", zipOrdered(t, []zipEntry{{name, data}, {"b.txt", []byte(testRRN)}}))
		var gz bytes.Buffer
		w := gzip.NewWriter(&gz)
		w.Name = name
		w.Write(data)
		w.Close()
		same(name+" in gzip", "a.gz", gz.Bytes())
		same(name+" cut short", "a.gz", gz.Bytes()[:gz.Len()-100])
	}
	same("unknown", "a.zip", zipOrdered(t, []zipEntry{{"a.bin", bytes.Repeat([]byte{0, 1, 2, 3}, 100<<10)}}))
}

func TestXMLSurvey(t *testing.T) {
	x := strings.Repeat("x", 1000)
	for in, want := range map[string]int{
		"<a>" + x + "</a>":                   1003,
		"<a " + x + ">" + x + "</a>":         2004,
		"<!--" + x + "<b>" + x + "--><a>":    2010,
		"<![CDATA[" + x + "<b>]]><a>":        1015,
		"<?a " + x + "<?><a>":                1007,
		"<!DOCTYPE a [<b><c><d>]>" + x + "<": 1024,
		"<a><b><c>":                          3,
	} {
		var s xmlSurvey
		if err := s.read(iotestOneByte{strings.NewReader(in)}); err != nil || s.longest != want+1 || s.size != len(in) || s.sheet {
			t.Errorf("%.20s: %d, want %d; %+v %v", in, s.longest, want, s, err)
		}
	}
	var s xmlSurvey
	if s.read(iotestOneByte{strings.NewReader("<sheetData/>")}); !s.sheet {
		t.Error("sheetData not found")
	}
}

type iotestOneByte struct{ r *strings.Reader }

func (o iotestOneByte) Read(p []byte) (int, error) { return o.r.Read(p[:min(len(p), 1)]) }

// ---- PDF character maps ----

func TestPDFSpans(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	code := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rnd.Intn(7))
		}
		return string(b)
	}
	for range 300 {
		var s pdfSpans
		var lo, hi []string
		for i := range rnd.Intn(20) {
			lo, hi = append(lo, code(2)), append(hi, code(1+rnd.Intn(2)))
			s.add(lo[i], hi[i], i)
		}
		for range 50 {
			v, want := code(2), -1
			for i := range lo {
				if lo[i] <= v && v <= hi[i] {
					want = i
					break
				}
			}
			if got := s.find(v); got != want {
				t.Fatalf("%q in %q-%q: %d, want %d", v, lo, hi, got, want)
			}
		}
	}
}

// 100,000 code space ranges and as many characters took four minutes.
func TestPDFDecodeStopsAndIsFast(t *testing.T) {
	m := &pdfCMap{chars: map[string]string{"\x41": "\x00\x41"}, memo: map[string]string{}}
	var args []pdfCMapArg
	for i := range 100_000 {
		c := string([]byte{0xf0, byte(i >> 16), byte(i >> 8), byte(i)})
		args = append(args, pdfCMapArg{s: c}, pdfCMapArg{s: c})
	}
	m.define("endcodespacerange", args)
	if !m.over {
		t.Error("no limit")
	}
	for i := 0; i < len(args); i += 2 {
		m.ranges = append(m.ranges, pdfCMapRange{lo: args[i].s, hi: args[i].s})
		m.spans[3].add(args[i].s, args[i].s, i/2)
	}
	f := &pdfFont{uni: m, codes: 2}
	start := time.Now()
	if got := f.decode(strings.Repeat("A", 100_000), func(int) bool { return true }); got != strings.Repeat("A", 100_000) {
		t.Errorf("got %d bytes", len(got))
	}
	if took := time.Since(start); took > slow(time.Second) {
		t.Errorf("took %v", took)
	}
	if got := f.decode(strings.Repeat("A", 100_000), func(n int) bool { return n < 5000 }); len(got) > 5000+pdfDecodeStep {
		t.Errorf("not stopped: %d bytes", len(got))
	}
}

// ---- temporary files ----

func TestRemoveStaleTemp(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	mine, _, remove, err := workDir("a.7z", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * tempStale)
	mk := func(dir string, when time.Time, files ...string) string {
		dir = filepath.Join(tmp, dir)
		for _, f := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o700)
			os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600)
		}
		os.Chtimes(dir, when, when)
		return dir
	}
	dead := mk("secmail-conv-1", time.Now(), "9/in.pdf")
	legacyOld := mk("secmail-conv-2", old, "in.pdf")
	legacyNew := mk("secmail-conv-3", time.Now(), "in.pdf")
	foreign := mk("secmail-other", old, "in.pdf")
	os.Symlink(foreign, filepath.Join(tmp, "secmail-conv-4"))
	if n := RemoveStaleTemp(); n != 2 {
		t.Errorf("removed %d", n)
	}
	for dir, want := range map[string]bool{mine: true, dead: false, legacyOld: false, legacyNew: true, foreign: true} {
		if fileExists(dir) != want {
			t.Errorf("%s: exists %v", dir, !want)
		}
	}
	remove()
	if left, _ := filepath.Glob(filepath.Join(tmp, "secmail-conv-*", "*")); len(left) != 2 || tempBase.dir != "" {
		t.Errorf("left: %v, %q", left, tempBase.dir)
	}
	// A directory deleted by others is made again.
	_, _, remove, err = workDir("a", nil)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(tempBase.dir)
	_, _, remove2, err := workDir("b", nil)
	if err != nil {
		t.Fatal(err)
	}
	remove()
	remove2()
}

// A child that read a large image serves small files after it: what it keeps
// mapped must not count against their limit.
func TestParserChildAfterLargeImage(t *testing.T) {
	useParsers(t, ParserLimits{Procs: 1})
	large := encJPEG(image.NewGray(image.Rect(0, 0, 3000, 2500)))
	small := blank(1200, 900, 200)
	for range 2 {
		for _, img := range [][]byte{large, small, small} {
			if _, err := prepareIsolated(context.Background(), img, 60_000_000); err != nil {
				t.Fatal(err)
			}
		}
	}
}
