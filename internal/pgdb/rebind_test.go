package pgdb

import (
	"strconv"
	"strings"
	"testing"
)

func TestPG_Rebind(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`SELECT 1`, `SELECT 1`},
		{`SELECT ? , ?`, `SELECT $1 , $2`},
		{`x = ?1 AND y = ?2 OR z = ?1`, `x = $1 AND y = $2 OR z = $1`},
		{`a = ?2, b = ?`, `a = $2, b = $3`},
		{`a = ?, b = ?1, c = ?`, `a = $1, b = $1, c = $2`},
		{`'what?' = ?`, `'what?' = $1`},
		{`'it''s?' || ?`, `'it''s?' || $1`},
		{`E'it\'s?' || ?`, `E'it\'s?' || $1`},
		{`e'\\' || ?`, `e'\\' || $1`},
		{`name'x\' || ?`, `name'x\' || $1`}, // not an E-string: the \ is plain
		{`"col?" = ?`, `"col?" = $1`},
		{`"a""?" = ?`, `"a""?" = $1`},
		{"-- why?\nSELECT ?", "-- why?\nSELECT $1"},
		{"SELECT ? -- trailing ?", "SELECT $1 -- trailing ?"},
		{`/* a ? b */ SELECT ?`, `/* a ? b */ SELECT $1`},
		{`/* a /* ? */ ? */ SELECT ?`, `/* a /* ? */ ? */ SELECT $1`},
		{`$$ a ? $$ || ?`, `$$ a ? $$ || $1`},
		{`$fn$ ? $$ ? $fn$ || ?`, `$fn$ ? $$ ? $fn$ || $1`},
		{`a$b$ = ? $b$`, `a$b$ = $1 $b$`}, // a$b$ is an identifier
		{`SELECT $1`, `SELECT $1`},
		{`?0, ?99999, ?`, `?0, ?99999, $1`},
		{`'unterminated ?`, `'unterminated ?`},
		{`/* unterminated ?`, `/* unterminated ?`},
		{`$x$ unterminated ?`, `$x$ unterminated ?`},
		{`a - ? / ?`, `a - $1 / $2`},
		{`?`, `$1`},
	} {
		if got := Rebind(c.in); got != c.want {
			t.Errorf("Rebind(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// gen builds a query from data token by token and the Rebind output it
// must give: the oracle of FuzzPG_Rebind.
type gen struct {
	data []byte
	hi   int
}

func (g *gen) byte() byte {
	if len(g.data) == 0 {
		return 0
	}
	b := g.data[0]
	g.data = g.data[1:]
	return b
}

// text is up to 8 bytes from alphabet.
func (g *gen) text(alphabet string) string {
	n := int(g.byte() % 9)
	var b strings.Builder
	for range n {
		b.WriteByte(alphabet[int(g.byte())%len(alphabet)])
	}
	return b.String()
}

// token returns one token and its expected rewrite.
func (g *gen) token() (in, want string) {
	const inside = "ab?$\"'-/*\n ,"
	switch g.byte() % 11 {
	case 0: // plain words
		s := g.text("abcxyz_ ,=()0123456789")
		return s, s
	case 1: // ?
		g.hi++
		return "?", "$" + strconv.Itoa(g.hi)
	case 2: // ?NNN
		n := int(g.byte()%20) + 1
		g.hi = max(g.hi, n)
		return "?" + strconv.Itoa(n), "$" + strconv.Itoa(n)
	case 3: // '...' with doubled quotes
		s := "'" + strings.ReplaceAll(g.text(inside), "'", "''") + "'"
		return s, s
	case 4: // E'...' with backslash escapes
		body := g.text(inside + `\`)
		body = strings.ReplaceAll(body, `\`, `\\`)
		body = strings.ReplaceAll(body, "'", `\'`)
		s := "E'" + body + "'"
		return s, s
	case 5: // "identifier"
		s := `"` + strings.ReplaceAll(g.text(inside), `"`, `""`) + `"`
		return s, s
	case 6: // -- comment
		s := "--" + strings.ReplaceAll(g.text(inside), "\n", " ") + "\n"
		return s, s
	case 7: // /* comment */, possibly nested
		body := strings.NewReplacer("/", "", "*", "").Replace(g.text(inside))
		s := "/*" + body + "*/"
		if g.byte()%2 == 0 {
			s = "/*" + body + s + body + "*/"
		}
		return s, s
	case 8: // $$...$$
		s := "$$" + strings.ReplaceAll(g.text(inside), "$", "") + "$$"
		return s, s
	case 9: // $tag$...$tag$
		s := "$q1$" + g.text(inside) + "$q1$"
		if strings.Count(s, "$q1$") != 2 || strings.HasPrefix(s[4:], "$") {
			return "x", "x"
		}
		return s, s
	default: // positional parameter already in PostgreSQL form
		return "$1", "$1"
	}
}

func FuzzPG_Rebind(f *testing.F) {
	for _, s := range []string{"", "\x01\x03\x01", "\x07\x02\x03??", "\x09\x08abc$\x01", "\x04\x05\\'?"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// Raw input: never panics; without '?' nothing changes.
		out := Rebind(string(data))
		if !strings.Contains(string(data), "?") && out != string(data) {
			t.Fatalf("Rebind(%q) = %q without placeholders", data, out)
		}
		// Generated input: exactly the expected rewrite.
		g := &gen{data: data}
		var in, want []string
		for len(g.data) > 0 && len(in) < 64 {
			i, w := g.token()
			in = append(in, i)
			want = append(want, w)
		}
		q := strings.Join(in, " ")
		if got := Rebind(q); got != strings.Join(want, " ") {
			t.Fatalf("Rebind(%q)\n got %q\nwant %q", q, got, strings.Join(want, " "))
		}
	})
}
