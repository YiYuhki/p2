package mimeproc

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Three times a cost per part, per boundary or per depth multiplied with
// another one: a few MB took a minute. This test builds hostile messages along
// every axis (parts, depth, parameters, sections, header fields, quotes,
// comments, encoded words, boundaries, lines of bodies, preambles and
// epilogues, messages in messages), alone and in pairs, and checks what all
// the work on one costs: per byte, and that twice the size costs about twice
// as much. It counts allocated bytes and the CPU time of its own thread, not
// the time on the clock, so a busy machine does not matter. The same as the
// Rust rust/tests/cost.rs.

const (
	// The dearest messages take about 250 bytes and 400 ns a byte.
	maxAllocPerByte = 400
	maxCPUPerByte   = 2000 * raceSlowdown // ns
	maxAllocGrowth  = 2.6                 // for twice the size
)

// costValues are what a hostile parameter value repeats.
var costValues = []string{
	`;name*0="a%4`, `;name*0="a\"%4`, ";name*1*=a'b'%41", `;name=(x)"a"`, ";name=a.exe", ";name(", `;filename="=?utf-8?q?a?=`,
	`;name="=?utf-16?b?YQ==?= =?x?q?=41?= `, `;name=\`, `;x="`, ";x=y", ";\r\n x=y", "\r\n ", "(", "()", "(()", `"`, `\`, "'", "=?", "=?a?q?b?= ",
	";boundary=b", `;xboundary*="a''%41`, ";name\x01=x", `;n=";name=`, "\xff",
}

// costHeads and costBodies are what the parts of the other messages have.
var (
	costHeads = []string{
		"", "Content-Type: text/plain\r\n", "Content-Type: text/plain; charset=utf-7; format=flowed\r\n",
		"Content-Type: text/plain; charset=utf-16\r\nContent-Transfer-Encoding: base64\r\n",
		"Content-Transfer-Encoding: quoted-printable\r\n", "Content-Type: text/html\r\n", "Content-Type: message/rfc822\r\n",
		"Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n",
		"Content-Type: a/b; name=x\r\nContent-Transfer-Encoding: x-uuencode\r\n",
		"Content-Type: image/png\r\nContent-ID: <a>\r\nContent-Transfer-Encoding: base64\r\n",
		"Content-Type: text/plain; boundary=q\r\n",
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=e\r\n",
	}
	costBodies = []string{
		"", "x", "begin 644 a\r\nend\r\n", "begin 644 a\r\n#abc\r\n", "=ybegin line=1 size=1 name=a\r\nx\r\n",
		"(This file must be converted with BinHex\r\n:a:\r\n", "--\r\n", "--b x\r\n", "--q\r\n", "-", "\r\n", "<", "</body", "<meta charset=",
		"Content-Type:x;name=a\r\n", "Content-Type: text/plain\r\n\r\n", "=", "=3D", "=\r\n", "+AGI-egin 644 a\r\n", "\xff", "a:b\r\n",
		"--e\r\n\r\n", "YmVnaW4gNjQ0IGEK",
	}
	costShapes = []string{"flat", "nested", "signed"}
)

// repeated is s as often as fits n bytes, at least once.
func repeated(s string, n int) string { return strings.Repeat(s, max(1, n/max(1, len(s)))) }

// costMessage is a message of about size bytes of parts with head and body.
func costMessage(shape, head, body string, size int) []byte {
	var b bytes.Buffer
	b.WriteString("From: a@b\r\n")
	part := head + "\r\n" + body + "\r\n"
	before, after := "Content-Type: multipart/mixed; boundary=b\r\n\r\n", "--b--\r\n"
	switch shape {
	case "nested": // stacks of multiparts
		var stack bytes.Buffer
		for d := range maxDepth - 2 {
			fmt.Fprintf(&stack, "Content-Type: multipart/alternative; boundary=b%dq\r\n\r\n--b%[1]dq\r\n", d)
		}
		stack.WriteString(part)
		for d := maxDepth - 3; d >= 0; d-- {
			fmt.Fprintf(&stack, "\r\n--b%dq\r\n%s\r\n--b%[1]dq--\r\n", d, part)
		}
		part = stack.String()
	case "signed": // looked through whether it may pass as it is
		before = "Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\n" + before
		sig, _ := os.ReadFile("testdata/pgp-detached.asc")
		after += "\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\n" + string(sig) + "\r\n--s--\r\n"
	}
	b.WriteString(before)
	for ok := true; ok; ok = b.Len() < size {
		b.WriteString("--b\r\n" + part)
	}
	b.WriteString(after)
	return b.Bytes()
}

type costCase struct {
	name string
	make func(size int) []byte
	big  bool // also as a message of some MB
}

func costCases() (out []costCase) {
	add := func(big bool, make func(size int) []byte, name string, args ...any) {
		out = append(out, costCase{fmt.Sprintf(name, args...), make, big})
	}
	i := 0
	shape := func() string { i++; return costShapes[i%len(costShapes)] }
	// Parameters, with many parts or long.
	for _, v := range costValues {
		for _, n := range []int{15 * len(v), 60 * len(v), 60 << 10} {
			v, s := "x="+repeated(v, n), shape()
			head := "Content-Type: image/png; " + v + "\r\nContent-Disposition: inline; " + v + "\r\nContent-ID: <a>\r\n"
			add(strings.HasPrefix(v, `x=;name*0="a%`), func(size int) []byte { return costMessage(s, head, "x", size) },
				"%s: %d bytes of %.40q", s, n, v)
		}
	}
	// Kinds of parts with lines of all kinds in them.
	for _, h := range costHeads {
		for _, l := range costBodies {
			n := []int{60, 20 << 10}[len(out)%2]
			s, body := shape(), repeated(l, n)
			add(false, func(size int) []byte { return costMessage(s, h, body, size) }, "%s: %q, %d bytes of %q", s, h, n, l)
		}
	}
	// Preambles and epilogues.
	for _, l := range costBodies {
		add(false, func(size int) []byte {
			part := fmt.Sprintf("Content-Type: multipart/mixed; boundary=c\r\n\r\n%s\r\n--c\r\n\r\nx\r\n--c--\r\n%[1]s", repeated(l, 60))
			m := bytes.TrimPrefix(costMessage("flat", strings.SplitAfter(part, "\r\n")[0], part[strings.Index(part, "\r\n")+4:], size/2), []byte("From: a@b\r\n"))
			m = bytes.Replace(m, []byte("\r\n\r\n"), []byte("\r\n\r\n"+repeated(l, size/4)+"\r\n"), 1)
			return append(m, repeated(l, size/4)...)
		}, "frames of %q", l)
	}
	// Header fields.
	for _, f := range []string{"a:b\r\n", "Content-Type: text/plain; name=a\r\n", "Content-Disposition: inline; name*0=a\r\n", "Content-X: y\r\n"} {
		for _, n := range []int{20, MaxHeaderFields - 5} {
			s := shape()
			add(n > 20, func(size int) []byte { return costMessage(s, strings.Repeat(f, n), "x", size) }, "%s: %d fields %q", s, n, f)
		}
	}
	// Boundary parameters, by depth and lines.
	for _, l := range []string{"--b\r\n", "--------1\r\n", "-", "Content-Type:\r\n"} {
		add(true, func(size int) []byte { return nestedMessage(15, l, size, true) }, "boundaries, lines %q", l)
		add(false, func(size int) []byte {
			head, body, _ := strings.Cut(string(nestedMessage(15, l, 100, false)), "\r\n\r\n")
			return costMessage("flat", head+"\r\n", body, size)
		}, "many boundaries, lines %q", l)
	}
	// Messages in messages, each in the last one: attached, or its header
	// after the blank line of a part without any (see headerlessReading).
	const qp = "Content-Transfer-Encoding: quoted-printable\r\n"
	for _, level := range []string{
		"Content-Type: message/rfc822\r\n\r\n",
		"Content-Type: message/rfc822\r\n" + qp + "\r\n",
		"Content-Type: multipart/mixed; boundary=b%dq\r\n\r\n--b%[1]dq\r\nContent-Type: message/rfc822\r\n" + qp + "\r\n",
		"Content-Type: multipart/mixed; boundary=b%dq\r\n\r\n--b%[1]dq\r\n\r\n",
	} {
		for _, depth := range []int{4, 8, 1 << 30} {
			add(depth >= 8, func(size int) []byte {
				var m strings.Builder
				for d := 0; d < depth && m.Len() < size/2; d++ {
					m.WriteString(strings.ReplaceAll(strings.ReplaceAll(level, "%d", fmt.Sprint(d)), "%[1]d", fmt.Sprint(d)))
				}
				m.WriteString("Content-Type: text/plain\r\n\r\n" + repeated("a:=3D3D3D3D3D3D3D3D3D\r\n", size-m.Len()))
				head, body, _ := strings.Cut(m.String(), "\r\n\r\n")
				return costMessage("signed", head+"\r\n", body, 1)
			}, "%d deep: %q", depth, level)
		}
	}
	return out
}

// costOf is what the work on a message takes: the bytes allocated, and the
// CPU time.
func costOf(t *testing.T, raw []byte) (alloc uint64, cpu time.Duration) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread := func() time.Duration {
		var u syscall.Rusage
		if err := syscall.Getrusage(1, &u); err != nil { // RUSAGE_THREAD
			t.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := thread()
	if root, err := Parse(raw); err == nil {
		if _, err := Extract(root, Options{KeepInlineImages: true, SignedPassthrough: true, Blocked: blockedExe}); err == nil {
			InsertBanner(root, Banner{Text: "banner", HTML: "<p>banner</p>"})
			if _, err := root.Bytes(); err != nil {
				t.Error(err)
			}
		}
	}
	cpu = thread() - start
	runtime.ReadMemStats(&m1)
	return m1.TotalAlloc - m0.TotalAlloc, cpu
}

// The time a text takes does not grow faster than its size: a quadratic
// decoder takes no time for 32 KB and half a minute for 12 MB.
func TestBodiesScale(t *testing.T) {
	small, big := 2<<20, 8<<20
	if raceSlowdown > 1 {
		small, big = small/8, big/8
	}
	const maxGrowth = 8 // for 4 times the size (16 when it is quadratic)
	check := func(name string, work func(size int) time.Duration) {
		a := max(work(small), 15*time.Millisecond)
		b := work(big)
		if b > maxGrowth*a {
			b = min(b, work(big)) // the machine may be busy
		}
		if testing.Verbose() {
			t.Logf("%v %v %s", a, b, name)
		}
		if b > maxGrowth*a {
			t.Errorf("%s: %d bytes took %v, %d %v", name, small, a, big, b)
		}
	}
	typ := func(cs string) string { return "Content-Type: text/plain; charset=" + cs + "\r\n" }
	for _, c := range []struct {
		head, line string
		parts      int
	}{
		{typ("utf-7"), "+AGI-", 1},
		{typ("utf-7"), "+", 1},
		{typ("utf-7") + "Content-Transfer-Encoding: quoted-printable\r\n", "+AGI-=\r\n", 1},
		{typ("utf-7"), "+AGI-egin 644 a\r\n", 8},
		{typ("utf-8"), "=?utf-7?Q?+AGI-?= ", 1},
		{typ("iso-2022-jp"), "\x1b$B\x1b(B", 1},
		{"", "begin 644 a\r\n", 1},
		{"Content-Type: text/html\r\n", "<meta charset=", 1},
	} {
		check(fmt.Sprintf("%q, %d of %q", c.head, c.parts, c.line), func(size int) time.Duration {
			raw := "From: a@b\r\n" + c.head + "\r\n" + repeated(c.line, size)
			if c.parts > 1 {
				raw = "From: a@b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
					strings.Repeat("--b\r\n"+c.head+"\r\n"+repeated(c.line, size/c.parts)+"\r\n", c.parts) + "--b--\r\n"
			}
			_, cpu := costOf(t, []byte(raw))
			return cpu
		})
	}
	// Reading a text in each charset a body may name. (The single-byte ones
	// share one decoder.)
	for _, cs := range strings.Fields(`utf-7 utf-8 utf-16 utf-16le utf-16be us-ascii euc-kr iso-2022-kr
		iso-2022-jp shift_jis euc-jp gbk gb18030 big5 iso-8859-8 windows-1252 x-user-defined x-unknown`) {
		for _, l := range []string{"+AGI-", "\x1b$B\xe9~{"} {
			if l == "+AGI-" && !strings.Contains(cs, "utf") {
				continue // ASCII there
			}
			check(fmt.Sprintf("text in %s, %q", cs, l), func(size int) time.Duration {
				b := []byte(repeated(l, size))
				start := time.Now()
				DecodeText(cs, b)
				CharsetReading(cs, b)
				return time.Since(start)
			})
		}
	}
}

func TestCostIsLinear(t *testing.T) {
	check := func(c costCase, size int) {
		one, two := c.make(size), c.make(2*size)
		a1, _ := costOf(t, one)
		a2, cpu := costOf(t, two)
		perByte, ns := float64(a2)/float64(len(two)), float64(cpu)/float64(len(two))
		if testing.Verbose() {
			t.Logf("%-7d %6.1f bytes/B %6.0f ns/B  x%.1f  %s", len(two), perByte, ns, float64(a2)/float64(a1), c.name)
		}
		if perByte > maxAllocPerByte || ns > maxCPUPerByte {
			t.Errorf("%s: %d bytes took %d of memory and %v", c.name, len(two), a2, cpu)
		} else if a2 > 4<<20 && float64(a2) > maxAllocGrowth*float64(a1)*float64(len(two))/float64(2*len(one)) {
			t.Errorf("%s: %d bytes took %d of memory, %d bytes %d", c.name, len(one), a1, len(two), a2)
		}
	}
	small, big := 128<<10, 2<<20
	if raceSlowdown > 1 {
		small, big = 32<<10, 0
	}
	for _, c := range costCases() {
		check(c, small)
		if c.big && big > 0 {
			check(c, big)
		}
	}
}
