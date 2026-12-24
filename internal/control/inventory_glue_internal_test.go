package control

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestINV_CleanReported(t *testing.T) {
	s := func(v string) *string { return &v }
	for _, c := range []struct {
		in   *string
		max  int
		want *string
	}{
		{nil, 64, nil},
		{s(""), 64, nil},
		{s(" \t\n"), 64, nil},
		{s("\x1b\x00"), 64, nil},
		{s("v0.7.0"), 64, s("v0.7.0")},
		{s("  v0.7.0\x1b[31m "), 64, s("v0.7.0[31m")},
		{s("linux/arm64\n · Debian 12"), 128, s("linux/arm64 · Debian 12")},
		{s("a​b‮c"), 64, s("abc")},       // format characters (zero width, RTL override)
		{s("ok\xffbad"), 64, s("okbad")}, // invalid UTF-8
		{s(strings.Repeat("x", 200)), 64, s(strings.Repeat("x", 64))},
		{s(strings.Repeat("é", 100)), 64, s(strings.Repeat("é", 32))},
		{s("x" + strings.Repeat("é", 100)), 64, s("x" + strings.Repeat("é", 31))},
	} {
		got := cleanReported(c.in, c.max)
		if !eqOpt(got, c.want) {
			t.Errorf("cleanReported(%q, %d) = %v, want %v", deref(c.in), c.max, deref(got), deref(c.want))
		}
		if got != nil && (len(*got) > c.max || !utf8.ValidString(*got)) {
			t.Errorf("cleanReported(%q) = %q: too long or invalid", deref(c.in), *got)
		}
	}
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}
