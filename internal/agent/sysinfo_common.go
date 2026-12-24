package agent

// The parts of sysInfo (PROTOCOL-M7 "Inventario", Q4) that do not depend
// on the OS, so every platform tests them: the os-release parser and the
// "<goos>/<goarch> · <distro> · <kernel>" formatting.

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxSysInfo is the most the control stores for "os" (bytes).
const maxSysInfo = 128

// formatSysInfo is "<goos>/<goarch>[ · distro][ · kernel]", cleaned and
// capped at maxSysInfo bytes on a rune boundary; the goos/goarch prefix is
// always there (so it can be filtered on).
func formatSysInfo(goos, goarch, distro, kernel string) string {
	parts := []string{goos + "/" + goarch}
	for _, p := range []string{distro, kernel} {
		if p = cleanInfo(p); p != "" {
			parts = append(parts, p)
		}
	}
	return capBytes(strings.Join(parts, " · "), maxSysInfo)
}

// cleanInfo drops control and invalid characters and trims spaces.
func cleanInfo(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// capBytes cuts s to at most n bytes without splitting a rune.
func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimSpace(s[:n])
}

// osReleaseName is the distro from an os-release file: PRETTY_NAME, else
// "NAME VERSION_ID" ("" if none). Values may be quoted.
func osReleaseName(r io.Reader) string {
	kv := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		kv[strings.TrimSpace(k)] = strings.ReplaceAll(v, `\"`, `"`)
	}
	if s := strings.TrimSpace(kv["PRETTY_NAME"]); s != "" {
		return s
	}
	return strings.TrimSpace(kv["NAME"] + " " + kv["VERSION_ID"])
}

// osReleaseFile is osReleaseName of the first readable path ("" if none).
func osReleaseFile(paths ...string) string {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		s := osReleaseName(f)
		f.Close()
		if s != "" {
			return s
		}
	}
	return ""
}

// sysInfoOf formats this machine's goos/goarch with the platform's distro
// and kernel.
func sysInfoOf(distro, kernel string) string {
	return formatSysInfo(runtime.GOOS, runtime.GOARCH, distro, kernel)
}
