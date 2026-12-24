package buildinfo

import "testing"

// The F0 contract: Version is never empty and SetMain is what it starts
// from; incomparable versions are never ok.
func TestContract(t *testing.T) {
	if Version() == "" {
		t.Fatal("empty version")
	}
	for _, p := range [][2]string{{"dev", "v0.7.0"}, {"m6", "v0.7.0"}, {"v0.7.0-rc1", "v0.7.0"}, {"dev+abc", "dev+abc"}} {
		if _, ok := Compare(p[0], p[1]); ok {
			t.Errorf("Compare(%q, %q) ok", p[0], p[1])
		}
	}
}
