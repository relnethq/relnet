package agent

import (
	"sync"
	"syscall"
)

// sysInfo is this machine's "os" for the control (PROTOCOL-M7
// "Inventario"): on linux, "linux/<arch> · <PRETTY_NAME of os-release> ·
// <uname release>", from /etc/os-release (or /usr/lib/os-release) and
// uname(2): no child processes, at most 128 bytes, computed once (SP6).
var sysInfo = sync.OnceValue(func() string {
	distro := osReleaseFile("/etc/os-release", "/usr/lib/os-release")
	var kernel string
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		kernel = utsString(u.Release[:])
	}
	return sysInfoOf(distro, kernel)
})

// utsString converts a NUL-terminated utsname field ([65]int8 or
// [65]uint8 depending on GOARCH).
func utsString[T int8 | uint8](b []T) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
