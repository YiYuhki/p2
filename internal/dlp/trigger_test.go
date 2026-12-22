package dlp

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var triggerToken = regexp.MustCompile(`\{(?:(\d+)\+(\d*)i|([^{}]*))\}`)

// triggerRows is the number of rows of a case that are read: enough for
// every threshold but the bulk ones.
const triggerRows = 12

// triggerTexts returns the texts of the cases of testdata/detection that find
// something, as plain text and as the cells of a table.
func triggerTexts(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("testdata/detection/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Kind, Head, Row, Tail string
		N                     int
		Counts                map[string]int
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range cases {
		if c.Kind == "file" || len(c.Counts) == 0 {
			continue
		}
		text := c.Head
		for i := range min(c.N, triggerRows) {
			text += triggerToken.ReplaceAllStringFunc(c.Row, func(s string) string {
				m := triggerToken.FindStringSubmatch(s)
				if m[1] == "" {
					alts := strings.Split(m[3], "|")
					return alts[i%len(alts)]
				}
				base, _ := strconv.Atoi(m[1])
				step := 1
				if m[2] != "" {
					step, _ = strconv.Atoi(m[2])
				}
				return fmt.Sprintf("%0*d", len(m[1]), base+step*i)
			})
		}
		text += c.Tail
		for _, v := range []string{text, strings.ReplaceAll(text, "\t", ","), strings.NewReplacer("\t", cellSep, "\n", cellSep+"\n").Replace(text)} {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// triggerLines returns lines that name documents and references: every
// reference word as a heading and in a sentence, and triggers.json.
func triggerLines(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("testdata/detection/triggers.json")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	if err := json.Unmarshal(raw, &lines); err != nil {
		t.Fatal(err)
	}
	for _, w := range refWords {
		lines = append(lines, w, "아래는 "+w)
	}
	for _, w := range refNumberWords {
		lines = append(lines, w+"번호")
	}
	return lines
}

// A line that ends in a reference word, written before personal data as a
// heading or a sentence, hides none of it.
func TestReferenceWordsHideNothing(t *testing.T) {
	s, err := NewScanner(Options{})
	if err != nil {
		t.Fatal(err)
	}
	counts := func(text string) map[string]int {
		m := map[string]int{}
		for _, f := range s.ScanText("t", text) {
			m[f.Detector] = f.Count
		}
		return m
	}
	lines := triggerLines(t)
	n, pairs := 0, 0
	for _, text := range triggerTexts(t) {
		want := counts(text)
		first, _, _ := strings.Cut(text, "\n")
		first = strings.TrimRight(first, cellSep)
		for _, line := range lines {
			if k := headerKind([]byte(line), true); isBareValue([]byte(first)) && (k == colRef || k == colNumber) {
				continue // "고객번호" right above bare numbers is their header
			}
			if pairs++; raceEnabled && pairs%23 != 0 {
				continue // a sample: the race detector takes 20 times as long
			}
			end := "\n"
			if strings.Contains(text, cellSep) {
				end = cellSep + "\n"
			}
			got := counts(line + end + text)
			for id, w := range want {
				if got[id] < w {
					if n++; n <= 40 {
						t.Errorf("%q before %.150q: %s %d, want %d", line, text, id, got[id], w)
					}
				}
			}
		}
	}
	if n > 40 {
		t.Errorf("%d in all", n)
	}
}
