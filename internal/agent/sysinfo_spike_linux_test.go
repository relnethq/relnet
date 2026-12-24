package agent

import "syscall"

func sp6Platform() (distro, kernel string) {
	distro = sp6OSRelease("/etc/os-release")
	if distro == "" {
		distro = sp6OSRelease("/usr/lib/os-release")
	}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		kernel = sp6Cstr(u.Release[:])
	}
	return distro, kernel
}

// sp6Cstr converts a NUL-terminated utsname field ([65]int8 or [65]uint8
// depending on GOARCH).
func sp6Cstr[T int8 | uint8](b []T) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}
