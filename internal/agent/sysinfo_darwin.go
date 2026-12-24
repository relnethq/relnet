package agent

import (
	"sync"
	"syscall"
)

// sysInfo is this machine's "os" for the control (PROTOCOL-M7
// "Inventario"): on darwin, "darwin/<arch> · macOS <x.y.z> · <kernel
// release>", from the kern.osproductversion and kern.osrelease sysctls:
// no child processes, at most 128 bytes, computed once (SP6).
var sysInfo = sync.OnceValue(func() string {
	var distro string
	if v, err := syscall.Sysctl("kern.osproductversion"); err == nil && v != "" {
		distro = "macOS " + v
	}
	kernel, _ := syscall.Sysctl("kern.osrelease")
	return sysInfoOf(distro, kernel)
})
