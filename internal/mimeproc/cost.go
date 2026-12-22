package mimeproc

import (
	"bytes"
	"errors"
	"slices"
)

// This file keeps the work on one message in proportion to its size. What is
// read from the headers of a part is computed once (partCache), however many
// checks ask for it, and what could multiply with something else (the readings
// of names with the number of parts, the parsing of messages in messages with
// their depth) draws on allowances for the whole message (limits). A part that
// finds one used up fails closed, as one over a limit of its own does.

const (
	// maxMessageReadings is the most bytes in all readings of names in one
	// message (see maxNameReadings), readingOverhead what each one counts on
	// top of its length. A name of 60 sections takes about 100 KB, one of
	// five 10 KB.
	maxMessageReadings = 16 << 20
	readingOverhead    = 64
	// maxNestedParses is how many times its own size, and nestedAllowance
	// how many bytes more, of a message is parsed again as messages inside
	// it (see blockedOrConflicting, headerlessReading).
	maxNestedParses = 4
	nestedAllowance = 1 << 20
)

// limits is what is left of the allowances of one message; nil for a part
// built by hand: no limit.
type limits struct{ readings, nested int }

func newLimits(size int) *limits {
	return &limits{readings: maxMessageReadings, nested: maxNestedParses*size + nestedAllowance}
}

// takeReading draws a reading of n bytes; false when that is too much.
func (l *limits) takeReading(n int) bool {
	if l == nil {
		return true
	}
	if l.readings -= n + readingOverhead; l.readings < 0 {
		l.readings = 0
		return false
	}
	return true
}

func (p *Part) limits() *limits {
	if p.orig == nil {
		return nil
	}
	return p.orig.tree.limits
}

var errNestedTooMuch = errors.New("mimeproc: too much to parse in nested messages")

// parseInside parses raw, a message found in p, within the allowance of the
// message p is in.
func (p *Part) parseInside(raw []byte) (*Part, error) {
	l := p.limits()
	if l == nil {
		return Parse(raw)
	}
	if l.nested < len(raw) {
		l.nested = 0
		return nil, errNestedTooMuch
	}
	l.nested -= len(raw)
	return parse(raw, l)
}

// partCache holds what was read from the headers of a part, and the fields it
// was read from: it is dropped when they change.
type partCache struct {
	media struct {
		done   bool
		ct     string // the Content-Type, and defaultType
		def    string
		mt     string
		params map[string]string
	}
	fields [][]byte // the raw Content-Type, -Disposition and -Transfer-Encoding fields
	body   []byte

	names    map[string]*fieldNames // by field name
	all      *[]string              // Filenames
	parts    *partNames             // nameParts
	conflict *bool                  // conflictingFields
	hides    *bool                  // hidesParts
	inner    *innerPart             // headerlessReading
}

type fieldNames struct {
	names, parts []string
	ok           bool
}

type partNames struct {
	names []string
	ok    bool
}

type innerPart struct {
	p  *Part
	ok bool
}

// cached is p's cache, valid for its current headers and body.
func (p *Part) cached() *partCache {
	c := &p.cache
	n, same := 0, sameSlice(c.body, p.Body)
	fields := c.fields
	for _, k := range [...]string{"Content-Type", "Content-Disposition", "Content-Transfer-Encoding"} {
		for f := p.Header.FieldsByKey(k); f.Next(); n++ {
			b, err := f.Raw()
			if err != nil {
				b = []byte(k + ":" + f.Value())
			}
			if n < len(c.fields) && (sameSlice(b, c.fields[n]) || bytes.Equal(b, c.fields[n])) {
				continue
			}
			if same = false; n <= len(c.fields) {
				fields = slices.Clone(c.fields[:n])
			}
			fields = append(fields, b)
		}
	}
	if !same || n != len(c.fields) {
		*c = partCache{media: c.media, fields: fields[:n], body: p.Body}
	}
	return c
}

// once is *v, computed by f the first time.
func once[T any](v **T, f func() T) T {
	if *v == nil {
		t := f()
		*v = &t
	}
	return **v
}

// distinctNames is names without empty and repeated ones, in order.
type distinctNames struct {
	names []string
	seen  map[string]bool
}

func (d *distinctNames) add(n string) {
	if n == "" || d.seen[n] {
		return
	}
	if d.seen == nil {
		d.seen = map[string]bool{}
	}
	d.seen[n] = true
	d.names = append(d.names, n)
}

func (d *distinctNames) list() []string { return slices.Clip(d.names) }
