package agent

// M7 SP6: a cheap, stable "os" string,
// "<goos>/<goarch> · <distro or macOS x.y> · <kernel>" (Q4), with the
// standard library only and no child process: Linux reads /etc/os-release
// (PRETTY_NAME, else NAME VERSION_ID) and uname(2); macOS reads the
// kern.osproductversion and kern.osrelease sysctls. The prototype lives
// here; stream I implements it in sysinfo_{linux,darwin,other}.go (I1).
//
// Run on the dev Mac and, cross-compiled (CGO_ENABLED=0 go test -c), in
// ubuntu:24.04, debian:12 and alpine containers (results in the plan).

import (
	"bufio"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"
)

const sp6MaxOS = 128

// sp6OSRelease is the distro from an os-release file ("" if unreadable).
func sp6OSRelease(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		kv[k] = strings.Trim(v, `"'`)
	}
	if s := kv["PRETTY_NAME"]; s != "" {
		return s
	}
	return strings.TrimSpace(kv["NAME"] + " " + kv["VERSION_ID"])
}

// sp6Clean drops control characters, trims and caps at max bytes (on a
// rune boundary), as the control does again on receipt (Q26).
func sp6Clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	for len(s) > max {
		_, n := lastRune(s)
		s = s[:len(s)-n]
	}
	return s
}

func lastRune(s string) (rune, int) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i]&0xc0 != 0x80 {
			return []rune(s[i:])[0], len(s) - i
		}
	}
	return 0, 1
}

func sp6OS() string {
	parts := []string{runtime.GOOS + "/" + runtime.GOARCH}
	distro, kernel := sp6Platform()
	if distro != "" {
		parts = append(parts, distro)
	}
	if kernel != "" {
		parts = append(parts, kernel)
	}
	return sp6Clean(strings.Join(parts, " · "), sp6MaxOS)
}

func TestSpikeSP6SysInfo(t *testing.T) {
	start := time.Now()
	first := sp6OS()
	took := time.Since(start)
	const n = 200
	start = time.Now()
	for range n {
		if s := sp6OS(); s != first {
			t.Fatalf("unstable: %q then %q", first, s)
		}
	}
	avg := time.Since(start) / n
	t.Logf("SP6: os = %q (%d B); first call %v, average %v", first, len(first), took, avg)
	if !strings.HasPrefix(first, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Fatalf("no goos/goarch prefix: %q", first)
	}
	if len(first) > sp6MaxOS {
		t.Fatalf("%d B > %d", len(first), sp6MaxOS)
	}
	if strings.Count(first, " · ") < 1 {
		t.Errorf("nothing beyond goos/goarch: %q", first)
	}
	if avg > time.Millisecond && !testing.Short() {
		t.Errorf("average %v ≥ 1 ms", avg)
	}
}

func TestSpikeSP6Clean(t *testing.T) {
	long := strings.Repeat("é", 100) // 200 B
	for _, c := range []struct{ in, want string }{
		{"Ubuntu 24.04\x1b[31m LTS\n", "Ubuntu 24.04[31m LTS"},
		{"  a\tb  ", "ab"},
		{long, strings.Repeat("é", 64)},
	} {
		if got := sp6Clean(c.in, sp6MaxOS); got != c.want {
			t.Errorf("clean(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	dir := t.TempDir()
	p := dir + "/os-release"
	if err := os.WriteFile(p, []byte("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := sp6OSRelease(p); got != "Alpine Linux 3.21.0" {
		t.Errorf("no PRETTY_NAME: %q", got)
	}
}
