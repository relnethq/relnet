package buildinfo

import "testing"

func TestCompareTable(t *testing.T) {
	for _, c := range []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"v0.7.0", "v0.6.10", 1, true},
		{"v0.6.10", "v0.6.9", 1, true},
		{"v0.6.9", "v0.7.0", -1, true},
		{"v0.7.0", "v0.7.0", 0, true},
		{"v1.0.0", "v0.99.99", 1, true},
		{"v0.0.0", "v0.0.1", -1, true},
		{"v10.0.0", "v9.9.9", 1, true},
		{"v0.7.0-rc1", "v0.7.0", 0, false},
		{"v0.7.0", "v0.7.1-rc1", 0, false},
		{"m6", "v0.7.0", 0, false},
		{"dev", "v0.7.0", 0, false},
		{"dev+abc1234", "v0.7.0", 0, false},
		{"v0.7.0+abc", "v0.7.0", 0, false},
		{"0.7.0", "v0.7.0", 0, false},
		{"V0.7.0", "v0.7.0", 0, false},
		{"v0.7", "v0.7.0", 0, false},
		{"v0.7.0.1", "v0.7.0", 0, false},
		{"v0.07.0", "v0.7.0", 0, false},
		{"v0.7.0", "", 0, false},
		{"v-1.0.0", "v0.7.0", 0, false},
		{"v+1.0.0", "v0.7.0", 0, false},
		{"v0..0", "v0.7.0", 0, false},
		{"v0.7.0 ", "v0.7.0", 0, false},
		{"v99999999999999999999.0.0", "v0.7.0", 0, false},
		{"v٣.0.0", "v0.7.0", 0, false}, // non-ASCII digit
	} {
		cmp, ok := Compare(c.a, c.b)
		if cmp != c.cmp || ok != c.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
		if c.ok { // antisymmetric
			if r, _ := Compare(c.b, c.a); r != -c.cmp {
				t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, r, -c.cmp)
			}
		}
	}
}
