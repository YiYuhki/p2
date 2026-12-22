package mimeproc

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"slices"
	"strings"
	"testing"
)

func manyParts(n int, part func(i int) string) []byte {
	var b strings.Builder
	b.WriteString("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n")
	for i := range n {
		b.WriteString("--B\r\n" + part(i) + "\r\n")
	}
	b.WriteString("--B--\r\n")
	return []byte(b.String())
}

// Beyond MaxAttachments everything goes into one last blob.
func TestAttachmentsAreCapped(t *testing.T) {
	for _, n := range []int{MaxAttachments - 1, MaxAttachments, 3000} {
		raw := manyParts(n, func(i int) string {
			return fmt.Sprintf("Content-Type: application/pdf; name=f%d.pdf\r\n\r\ndata-%d.", i, i)
		})
		root := mustParse(t, raw)
		res, err := Extract(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		got := res.Attachments
		if len(got) != min(n, MaxAttachments) || len(root.Children) != 0 {
			t.Fatalf("%d parts: %d attachments, %d left", n, len(got), len(root.Children))
		}
		last := got[len(got)-1]
		if n < MaxAttachments {
			if last.Filename != fmt.Sprintf("f%d.pdf", n-1) {
				t.Errorf("last: %q", last.Filename)
			}
			continue
		}
		if last.Filename != OverflowName || got[MaxAttachments-2].Filename != fmt.Sprintf("f%d.pdf", MaxAttachments-2) {
			t.Errorf("last: %q after %q", last.Filename, got[MaxAttachments-2].Filename)
		}
		for i := MaxAttachments - 1; i < n; i++ {
			data := fmt.Sprintf("data-%d.", i)
			if want := fmt.Sprintf("----- f%d.pdf (application/pdf, %d bytes) -----\r\n%s", i, len(data), data); !strings.Contains(string(last.Data), want) {
				t.Fatalf("%d is not in the blob", i)
			}
		}
	}
}

// Readings of names are bounded for the whole message, too: past that, parts
// are quarantined by what their names plainly are.
func TestNameReadingsPerMessage(t *testing.T) {
	hostile := "image/png; x=" + strings.Repeat(`;name*0="a%4`, 60)
	raw := manyParts(2000, func(i int) string {
		return "Content-Type: " + hostile + "\r\nContent-ID: <a>\r\n\r\nx"
	})
	root := mustParse(t, raw)
	last := root.Children[len(root.Children)-1]
	if _, ok := last.nameParts(); !ok {
		t.Fatal("a single part is over the limit")
	}
	root = mustParse(t, raw)
	res, err := Extract(root, Options{KeepInlineImages: true})
	if err != nil || len(root.Children) != 0 || len(res.Attachments) != MaxAttachments {
		t.Fatalf("%d attachments, %d left, %v", len(res.Attachments), len(root.Children), err)
	}
	if l := root.limits(); l.readings != 0 {
		t.Errorf("%d bytes of readings left", l.readings)
	}
}

// A hundred attachments with long names cut into sections are far from it.
func TestOrdinaryNamesWithinLimits(t *testing.T) {
	name := func(i int) string {
		return fmt.Sprintf("%d번 %s 보고서.hwp", i, strings.Repeat("분기별 매출 현황 ", 5))
	}
	raw := manyParts(100, func(i int) string {
		var sections strings.Builder
		for n, enc := 0, strings.ReplaceAll(mime.FormatMediaType("a/b", map[string]string{"n": name(i)}), "a/b; n*=", ""); enc != ""; n++ {
			c := min(len(enc), 60)
			for strings.LastIndexByte(enc[:c], '%') > c-3 && c < len(enc) {
				c--
			}
			fmt.Fprintf(&sections, ";\r\n %%s*%d*=%s", n, enc[:c])
			enc = enc[c:]
		}
		s := sections.String()
		return "Content-Type: application/x-hwp" + strings.ReplaceAll(s, "%s", "name") +
			"\r\nContent-Disposition: attachment" + strings.ReplaceAll(s, "%s", "filename") + "\r\n\r\nx"
	})
	root := mustParse(t, raw)
	res, err := Extract(root, Options{KeepInlineImages: true})
	if err != nil || len(res.Attachments) != 100 {
		t.Fatalf("%d attachments, %v", len(res.Attachments), err)
	}
	for i, a := range res.Attachments {
		if a.Filename != SanitizeFilename(name(i)) {
			t.Errorf("%d: %q", i, a.Filename)
		}
	}
	if l := root.limits(); l.readings < maxMessageReadings/2 {
		t.Errorf("only %d bytes of readings left", l.readings)
	}
}

// An unclosed quoted section is read to the end of the field once; the names
// of the sections after it are still found.
func TestUnclosedSections(t *testing.T) {
	names, parts, ok := nameReadings([]byte(`x/y; name*0="a\"b;name*1="evil.exe;name*2="c`), nil)
	if !ok || !slices.Contains(parts, "evil.exe") || !slices.Contains(parts, `a"b;name*1=`) {
		t.Errorf("%q %q %v", names, parts, ok)
	}
	_, parts, _ = nameReadings([]byte(`x/y; name*0="a\"b;name*1=x.exe`), nil)
	if !slices.Contains(parts, `a"b;name*1=x.exe`) {
		t.Errorf("%q", parts)
	}
}

func TestCacheFollowsHeader(t *testing.T) {
	p := mustParse(t, []byte("Content-Type: image/png; name=a.png\r\n\r\nx"))
	if n := p.Filenames(); !slices.Equal(n, []string{"a.png"}) {
		t.Fatal(n)
	}
	mt, params := p.MediaType()
	params["name"] = "changed"
	if _, again := p.MediaType(); mt != "image/png" || again["name"] != "a.png" {
		t.Errorf("%s %v", mt, again)
	}
	p.Header.Set("Content-Type", "text/plain; name=b.txt")
	if mt, _ := p.MediaType(); mt != "text/plain" || !slices.Equal(p.Filenames(), []string{"b.txt"}) {
		t.Errorf("%s %q", mt, p.Filenames())
	}
}

// lateContext ends after it was asked n times.
type lateContext struct {
	context.Context
	n int
}

func (c *lateContext) Err() error {
	if c.n--; c.n < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

func TestExtractStops(t *testing.T) {
	raw := manyParts(5000, func(int) string { return "Content-Type: a/b\r\n\r\nx" })
	ctx := &lateContext{context.Background(), 10}
	root := mustParse(t, raw)
	if res, err := ExtractContext(ctx, root, Options{}); !errors.Is(err, context.DeadlineExceeded) || res != nil {
		t.Fatalf("%v %v", res, err)
	}
	if ctx.n < -5 {
		t.Errorf("went on for %d parts", -ctx.n)
	}
}
