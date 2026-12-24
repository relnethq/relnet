//go:build !linux && !darwin

package agent

import "runtime"

// sysInfo is this machine's "os" for the control (PROTOCOL-M7
// "Inventario"): elsewhere just "<goos>/<goarch>".
func sysInfo() string { return runtime.GOOS + "/" + runtime.GOARCH }
