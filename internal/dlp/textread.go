package dlp

import (
	"io"
	"strings"

	"golang.org/x/net/html"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// textReadings returns the readings of a text body or file the scanner
// must inspect: the declared charset (when one is declared), the
// charset-independent and plain readings (mimeproc.DecodeTextReadings),
// each with cellSep bytes removed, and for HTML the rendered text, the
// attribute values and the hidden content (comments, scripts) of each,
// for text/plain format=flowed the RFC 3676 unwrapped text of each.
// htmlDoc marks HTML (declared text/html or an .html/.htm file).
func textReadings(mt string, params map[string]string, b []byte, htmlDoc bool) []string {
	rs := mimeproc.DecodeTextReadings(params["charset"], b)
	for i := range rs {
		rs[i] = plainSeparators(stripCellSep(rs[i]))
	}
	var extra []string
	if mt == "text/plain" && strings.EqualFold(strings.TrimSpace(params["format"]), "flowed") {
		delsp := strings.EqualFold(strings.TrimSpace(params["delsp"]), "yes")
		for _, r := range rs {
			extra = append(extra, unflow(r, delsp))
		}
	}
	if htmlDoc {
		for _, r := range rs {
			text, attrs, hidden := htmlReadings(r)
			extra = append(extra, text, attrs, hidden)
		}
	}
	for _, r := range extra {
		if strings.TrimSpace(r) == "" {
			continue
		}
		rs = appendDistinct(rs, plainSeparators(r))
	}
	return rs
}

// separatorReplacer maps Unicode spaces (NBSP, ...) to ' ' and dash variants
// to '-', the separators the number patterns know.
var separatorReplacer = strings.NewReplacer(
	"\u00a0", " ", "\u1680", " ", "\u2000", " ", "\u2001", " ", "\u2002", " ", "\u2003", " ", "\u2004", " ",
	"\u2005", " ", "\u2006", " ", "\u2007", " ", "\u2008", " ", "\u2009", " ", "\u200a", " ", "\u202f", " ",
	"\u205f", " ", "\u3000", " ",
	"\u2010", "-", "\u2011", "-", "\u2012", "-", "\u2013", "-", "\u2014", "-", "\u2015", "-", "\u2043", "-",
	"\u2212", "-", "\ufe58", "-", "\ufe63", "-", "\uff0d", "-")

// plainSeparators writes the spaces and dashes of s as ASCII ones, as the
// Rust scanner does.
func plainSeparators(s string) string {
	if isASCII(s) {
		return s
	}
	return separatorReplacer.Replace(s)
}

// appendDistinct adds r to rs unless a reading already holds it.
func appendDistinct(rs []string, r string) []string {
	for _, o := range rs {
		if strings.Contains(o, r) {
			return rs
		}
	}
	return append(rs, r)
}

// isHTMLName reports a file name with an HTML extension.
func isHTMLName(ext string) bool {
	switch ext {
	case ".html", ".htm", ".xhtml", ".shtml", ".mht", ".mhtml":
		return true
	}
	return false
}

// isHTMLType reports an HTML media type.
func isHTMLType(mt string) bool {
	return mt == "text/html" || mt == "application/xhtml+xml"
}

// htmlBlockTags end a line of rendered text.
var htmlBlockTags = map[string]bool{
	"br": true, "p": true, "div": true, "tr": true, "li": true, "ul": true, "ol": true,
	"table": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
	"hr": true, "blockquote": true, "pre": true, "section": true, "article": true,
	"header": true, "footer": true, "dt": true, "dd": true, "dl": true, "title": true,
	"caption": true, "address": true, "center": true, "form": true, "option": true,
}

// htmlReadings tokenizes HTML as a browser does (golang.org/x/net/html:
// a "<" that does not open a tag is text, character references are
// decoded) and returns three readings: text is what is rendered (text
// nodes, inline elements joined as they are displayed, block elements on
// their own lines, table cells separated by cellSep), attrs the attribute
// names and values (one per line: alt and title text, tooltips, values of
// form fields), hidden the comments and script/style contents. Linear in
// len(s).
func htmlReadings(s string) (text, attrs, hidden string) {
	var ab, hb strings.Builder
	var tb []byte
	cellAt := 0 // where the open table cell's text starts in tb
	z := html.NewTokenizer(strings.NewReader(s))
	inHidden := ""
	// edge: at the start of a table row or cell, or after a cell. White
	// space there is not displayed, and a line break would split the row.
	edge := false
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if z.Err() != io.EOF {
				// The tokenizer only fails on read errors (none from a
				// strings.Reader) or a buffer limit (none is set).
				tb = append(tb, ' ')
			}
			return string(tb), ab.String(), hb.String()
		case html.TextToken:
			t := stripCellSep(string(z.Text()))
			if inHidden != "" {
				hb.WriteString(t)
				hb.WriteByte('\n')
			} else if !edge || strings.Trim(t, " \t\r\n") != "" {
				if edge {
					t = strings.TrimLeft(t, " \t\r\n")
				}
				tb = append(tb, t...)
				edge = false
			}
		case html.CommentToken:
			hb.WriteString(stripCellSep(string(z.Text())))
			hb.WriteByte('\n')
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				ab.WriteString(stripCellSep(string(k)))
				ab.WriteByte('\n')
				if len(v) > 0 {
					ab.WriteString(stripCellSep(string(v)))
					ab.WriteByte('\n')
				}
			}
			switch {
			case tt == html.StartTagToken && (tag == "script" || tag == "style"):
				inHidden = tag
			case tt == html.EndTagToken && tag == inHidden:
				inHidden = ""
			case tag == "td" || tag == "th":
				// The end tag is optional: "<td>a<td>b" are two cells.
				if n := len(tb); tt == html.EndTagToken {
					for n > cellAt && strings.IndexByte(" \t\r\n", tb[n-1]) >= 0 {
						n--
					}
					tb = append(tb[:n], cellSep...)
				} else if n > 0 && tb[n-1] != '\n' && tb[n-1] != cellSep[0] {
					tb = append(tb, cellSep...)
				}
				cellAt = len(tb)
				edge = true
			case tag == "tr" || tag == "table":
				tb = append(tb, '\n')
				edge = true
			case htmlBlockTags[tag] && !edge:
				tb = append(tb, '\n')
			}
		}
	}
}

// unflow undoes RFC 3676 format=flowed line wrapping: a line ending in a
// space (after quote markers and space-stuffing are removed) continues on
// the next line of the same quote depth; with delsp=yes that space was
// added by the wrapping and is deleted. The signature separator "-- " is
// a hard break. Quoted paragraphs keep their ">" markers.
func unflow(s string, delsp bool) string {
	var out, para strings.Builder
	paraDepth, open := 0, false
	flush := func() {
		if !open {
			return
		}
		if paraDepth > 0 {
			out.WriteString(strings.Repeat(">", paraDepth))
			out.WriteByte(' ')
		}
		out.WriteString(para.String())
		out.WriteByte('\n')
		para.Reset()
		open = false
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(s, "\n"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		depth := 0
		for depth < len(line) && line[depth] == '>' {
			depth++
		}
		content := strings.TrimPrefix(line[depth:], " ") // space-stuffing
		if open && depth != paraDepth {
			flush()
		}
		soft := strings.HasSuffix(content, " ") && content != "-- "
		if soft && delsp {
			content = content[:len(content)-1]
		}
		para.WriteString(content)
		paraDepth, open = depth, true
		if !soft {
			flush()
		}
	}
	flush()
	return out.String()
}
