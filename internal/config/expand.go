package config

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// envRef is a reference to an environment variable: ${NAME} or
// ${NAME:-default}. Every other "$" is an ordinary character (passwords,
// regular expressions).
var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}\n]*))?\}`)

// expandEnv replaces the references in the YAML text s, except in comments.
// ${NAME} fails when NAME is not set (an empty value is a value);
// ${NAME:-default} stands for the default when it is not set or empty.
// rust/src/config.rs does the same.
func expandEnv(s string) (string, error) {
	var out strings.Builder
	var missing []string
	expand := func(s string) string {
		return envRef.ReplaceAllStringFunc(s, func(ref string) string {
			m := envRef.FindStringSubmatch(ref)
			v, ok := os.LookupEnv(m[1])
			switch {
			case m[2] != "" && v == "":
				return m[3]
			case !ok && m[2] == "":
				missing = append(missing, m[1])
			}
			return v
		})
	}
	var c commentFinder
	for line := range strings.SplitAfterSeq(s, "\n") {
		n := c.comment(line)
		out.WriteString(expand(line[:n]))
		out.WriteString(line[n:])
	}
	if len(missing) > 0 {
		seen := map[string]bool{}
		var names []string
		for _, n := range missing {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		return "", fmt.Errorf("environment variables not set: %s (set them, or write ${NAME:-default}, or ${NAME:-} for an optional value)",
			strings.Join(names, ", "))
	}
	return out.String(), nil
}

// commentFinder finds the comments of YAML text fed to it line by line.
type commentFinder struct {
	quote byte // the open quote: ' or ", or 0
	// Inside a block scalar (| or >): lines indented more than block.
	inBlock bool
	block   int
}

// comment returns where the comment of line starts, its length without one.
func (c *commentFinder) comment(line string) int {
	indent := len(line) - len(strings.TrimLeft(line, " "))
	blank := strings.TrimSpace(line) == ""
	if c.inBlock {
		if blank || indent > c.block {
			return len(line)
		}
		c.inBlock = false
	}
	end := len(line)
	start := true // a quoted scalar may start here
scan:
	for i := 0; i < len(line); i++ {
		b := line[i]
		switch {
		case c.quote == '"' && b == '\\':
			i++
		case c.quote != 0:
			if b == c.quote {
				c.quote = 0
			}
		case b == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			end = i
			break scan
		case (b == '\'' || b == '"') && (start || i > 0 && line[i-1] == b):
			c.quote = b
		case b != ' ' && b != '\t':
			start = strings.IndexByte("[{,:-?", b) >= 0
		}
	}
	if c.quote == 0 {
		if f := strings.Fields(line[:end]); len(f) > 1 || len(f) == 1 && indent == 0 {
			last := f[len(f)-1]
			if (last[0] == '|' || last[0] == '>') && strings.Trim(last[1:], "+-0123456789") == "" {
				c.inBlock, c.block = true, indent
			}
		}
	}
	return end
}

// unknownKeys lists the keys of the document that the configuration type t
// does not have, as "a.b (line n)".
func unknownKeys(n *yaml.Node, t reflect.Type, path string) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	var out []string
	switch {
	case n.Kind == yaml.DocumentNode && len(n.Content) == 1:
		return unknownKeys(n.Content[0], t, path)
	case n.Kind == yaml.AliasNode:
		return nil // reported where the anchor is, if it has unknown keys
	case n.Kind == yaml.SequenceNode && t.Kind() == reflect.Slice:
		for i, e := range n.Content {
			out = append(out, unknownKeys(e, t.Elem(), path+"["+strconv.Itoa(i)+"]")...)
		}
	case n.Kind == yaml.MappingNode && t.Kind() == reflect.Struct:
		fields := map[string]reflect.Type{}
		for f := range t.Fields() {
			fields[strings.Split(f.Tag.Get("yaml"), ",")[0]] = f.Type
		}
		delete(fields, "-")
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			name := k.Value
			if path != "" {
				name = path + "." + name
			}
			if k.Tag == "!!merge" {
				continue
			}
			ft, ok := fields[k.Value]
			if !ok {
				out = append(out, fmt.Sprintf("%s (line %d)", name, k.Line))
				continue
			}
			out = append(out, unknownKeys(n.Content[i+1], ft, name)...)
		}
	}
	return out
}

// negativeDurations lists the durations below v that are negative: none has
// a meaning (a timeout or lifetime that is over before it starts).
func negativeDurations(v reflect.Value, path string) []string {
	var out []string
	t := v.Type()
	for i := range t.NumField() {
		name := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]
		if path != "" {
			name = path + "." + name
		}
		switch f := v.Field(i); {
		case f.Type() == reflect.TypeFor[time.Duration]():
			if f.Int() < 0 {
				out = append(out, name)
			}
		case f.Kind() == reflect.Struct:
			out = append(out, negativeDurations(f, name)...)
		}
	}
	return out
}
