package probe

import "testing"

func TestIs(t *testing.T) {
	for _, tc := range []struct {
		b    string
		want bool
	}{
		{Magic, true},
		{Magic + "rest", true},
		{"RLNP\x02", false},
		{"RLNP", false},
		{"\x01\x00\x00\x00", false},
		{"", false},
	} {
		if got := Is([]byte(tc.b)); got != tc.want {
			t.Errorf("Is(%q) = %v", tc.b, got)
		}
	}
	if HeaderLen != 49 || Overhead != 65 {
		t.Fatalf("HeaderLen %d Overhead %d", HeaderLen, Overhead)
	}
}
