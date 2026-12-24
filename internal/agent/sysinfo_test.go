package agent

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestINV_FormatSysInfo(t *testing.T) {
	for _, c := range []struct{ distro, kernel, want string }{
		{"Ubuntu 24.04.5 LTS", "6.8.0-45-generic", "linux/amd64 · Ubuntu 24.04.5 LTS · 6.8.0-45-generic"},
		{"", "6.8.0", "linux/amd64 · 6.8.0"},
		{"", "", "linux/amd64"},
		{"Evil\x1b[31m\n", " 6.1\t", "linux/amd64 · Evil[31m · 6.1"},
		{"\x00\x01", "", "linux/amd64"},
	} {
		if got := formatSysInfo("linux", "amd64", c.distro, c.kernel); got != c.want {
			t.Errorf("formatSysInfo(%q, %q) = %q, want %q", c.distro, c.kernel, got, c.want)
		}
	}
	long := formatSysInfo("linux", "amd64", strings.Repeat("é", 100), "6.8")
	if len(long) > maxSysInfo || !utf8.ValidString(long) || !strings.HasPrefix(long, "linux/amd64 · é") {
		t.Fatalf("not capped on a rune boundary: %d B %q", len(long), long)
	}
}

func TestINV_OSReleaseName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\n", "Ubuntu 24.04.5 LTS"},
		{"NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.0\n", "Alpine Linux 3.21.0"},
		{"# comment\nPRETTY_NAME='Debian GNU/Linux 12 (bookworm)'\n", "Debian GNU/Linux 12 (bookworm)"},
		{"garbage\n=\nPRETTY_NAME=\n", ""},
		{"", ""},
	} {
		if got := osReleaseName(strings.NewReader(c.in)); got != c.want {
			t.Errorf("osReleaseName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestINV_OSReleaseFileFallback(t *testing.T) {
	dir := t.TempDir()
	if got := osReleaseFile(dir+"/missing", dir+"/also-missing"); got != "" {
		t.Fatalf("missing files: %q", got)
	}
	if err := os.WriteFile(dir+"/os-release", []byte("NAME=Arch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := osReleaseFile(dir+"/missing", dir+"/os-release"); got != "Arch" {
		t.Fatalf("fallback: %q", got)
	}
}

// sysInfo on this machine: the goos/goarch prefix, at most 128 bytes,
// something beyond the prefix on linux and darwin, and the same value
// every time (computed once).
func TestINV_SysInfoHere(t *testing.T) {
	s := sysInfo()
	if !strings.HasPrefix(s, runtime.GOOS+"/"+runtime.GOARCH) || len(s) > maxSysInfo {
		t.Fatalf("sysInfo = %q", s)
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !strings.Contains(s, " · ") {
		t.Errorf("nothing beyond goos/goarch: %q", s)
	}
	if runtime.GOOS == "darwin" && !strings.Contains(s, "macOS ") {
		t.Errorf("no macOS version: %q", s)
	}
	if again := sysInfo(); again != s {
		t.Fatalf("unstable: %q then %q", s, again)
	}
}
