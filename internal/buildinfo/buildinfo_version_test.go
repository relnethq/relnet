package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestVersionFrom(t *testing.T) {
	bi := func(kv ...string) *debug.BuildInfo {
		b := &debug.BuildInfo{}
		for i := 0; i < len(kv); i += 2 {
			b.Settings = append(b.Settings, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return b
	}
	for _, c := range []struct {
		name, main string
		bi         *debug.BuildInfo
		ok         bool
		want       string
	}{
		{"release", "v0.7.0", bi("vcs.revision", "1a2b3c4d5e6f"), true, "v0.7.0"},
		{"dev with vcs", "dev", bi("vcs.revision", "1a2b3c4d5e6f7a8b"), true, "dev+1a2b3c4"},
		{"dev with short rev", "dev", bi("vcs.revision", "abc"), true, "dev+abc"},
		{"dev without vcs", "dev", bi(), true, "dev"},
		{"dev without build info", "dev", nil, false, "dev"},
		{"unset", "", bi("vcs.revision", "1a2b3c4d5e6f"), true, "dev+1a2b3c4"},
		{"other tag kept", "m6", bi("vcs.revision", "1a2b3c4d5e6f"), true, "m6"},
		{"weird revision dropped", "dev", bi("vcs.revision", "1a2\x1b3"), true, "dev"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := versionFrom(c.main, c.bi, c.ok); got != c.want {
				t.Fatalf("versionFrom = %q, want %q", got, c.want)
			}
		})
	}
}

func TestVersionUsesSetMain(t *testing.T) {
	old := mainVersion()
	t.Cleanup(func() { SetMain(old) })
	SetMain("v1.2.3")
	if v := Version(); v != "v1.2.3" {
		t.Fatalf("Version = %q", v)
	}
	SetMain("dev")
	if v := Version(); v != "dev" && v[:4] != "dev+" {
		t.Fatalf("Version = %q", v)
	}
}
