package pgdb

import (
	"strconv"
	"strings"
)

// Rebind rewrites SQLite placeholders to PostgreSQL's: "?" is the next
// number after the highest used so far (SQLite's rule), "?NNN" is $NNN.
// Question marks are left alone inside what PostgreSQL's lexer treats as
// one token: string literals ('…', with E'…' backslash escapes),
// quoted identifiers ("…"), comments (-- and nested /* */) and
// dollar-quoted strings ($$…$$, $tag$…$tag$). A "?NNN" out of range
// (0, or above SQLite's 32766) is left as it is, so PostgreSQL rejects it.
//
// PostgreSQL's jsonb operators ?, ?| and ?& cannot be written outside a
// literal: relnet's queries are shared with SQLite and never use them.
func Rebind(q string) string {
	if !strings.Contains(q, "?") {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 8)
	hi := 0
	for i := 0; i < len(q); {
		c := q[i]
		end := i + 1
		switch {
		case c == '\'':
			end = quoted(q, i, '\'', i > 0 && (q[i-1] == 'E' || q[i-1] == 'e') && (i == 1 || !identChar(q[i-2])))
		case c == '"':
			end = quoted(q, i, '"', false)
		case c == '-' && i+1 < len(q) && q[i+1] == '-':
			end = len(q)
			if j := strings.IndexByte(q[i:], '\n'); j >= 0 {
				end = i + j
			}
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			end = blockComment(q, i)
		case c == '$' && (i == 0 || !identChar(q[i-1])):
			end = dollarQuoted(q, i)
		case c == '?':
			j := i + 1
			for j < len(q) && q[j] >= '0' && q[j] <= '9' {
				j++
			}
			n := hi + 1
			if j > i+1 {
				var err error
				if n, err = strconv.Atoi(q[i+1 : j]); err != nil || n < 1 || n > 32766 {
					b.WriteString(q[i:j])
					i = j
					continue
				}
			}
			hi = max(hi, n)
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			i = j
			continue
		}
		b.WriteString(q[i:end])
		i = end
	}
	return b.String()
}

// identChar: c may continue an identifier (or a number) in PostgreSQL.
func identChar(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// quoted is the end of the quoted token at q[i] (a doubled quote stays
// inside; with backslash, \x escapes any byte); len(q) if unterminated.
func quoted(q string, i int, quote byte, backslash bool) int {
	for j := i + 1; j < len(q); j++ {
		switch {
		case backslash && q[j] == '\\':
			j++
		case q[j] == quote:
			if j+1 < len(q) && q[j+1] == quote {
				j++
				continue
			}
			return j + 1
		}
	}
	return len(q)
}

// blockComment is the end of the comment at q[i] ("/*"); PostgreSQL's
// block comments nest.
func blockComment(q string, i int) int {
	depth := 0
	for j := i; j+1 < len(q); {
		switch {
		case q[j] == '/' && q[j+1] == '*':
			depth++
			j += 2
		case q[j] == '*' && q[j+1] == '/':
			depth--
			j += 2
			if depth == 0 {
				return j
			}
		default:
			j++
		}
	}
	return len(q)
}

// dollarQuoted is the end of the dollar-quoted string at q[i] ("$tag$",
// tag empty or an identifier not starting with a digit), or i+1 when q[i]
// does not open one ($1, a lone $).
func dollarQuoted(q string, i int) int {
	j := i + 1
	for j < len(q) && (q[j] == '_' || q[j] >= 'a' && q[j] <= 'z' || q[j] >= 'A' && q[j] <= 'Z' || q[j] >= 0x80 ||
		j > i+1 && q[j] >= '0' && q[j] <= '9') {
		j++
	}
	if j >= len(q) || q[j] != '$' {
		return i + 1
	}
	tag := q[i : j+1]
	if k := strings.Index(q[j+1:], tag); k >= 0 {
		return j + 1 + k + len(tag)
	}
	return len(q)
}
