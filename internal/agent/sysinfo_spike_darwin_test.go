package agent

import "syscall"

func sp6Platform() (distro, kernel string) {
	if v, err := syscall.Sysctl("kern.osproductversion"); err == nil && v != "" {
		distro = "macOS " + v
	}
	kernel, _ = syscall.Sysctl("kern.osrelease")
	return distro, kernel
}
