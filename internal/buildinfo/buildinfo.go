// Package buildinfo is the version of this relnet binary (M7,
// docs/PROTOCOL-M7.md "Inventario"): what the agent reports as
// agent_version and the control as its own version.
//
// Frozen in M7 F0: SetMain, Version and Compare (semver.go) are the
// contract; the bodies are stream I's (I1, I2).
package buildinfo

import (
	"runtime/debug"
	"sync/atomic"
)

var main atomic.Value // string: main.version (-ldflags "-X main.version=...")

// SetMain records main.version; cmd/relnet calls it before anything else.
// Unset = "dev".
func SetMain(v string) { main.Store(v) }

// mainVersion is what SetMain recorded, "dev" if nothing.
func mainVersion() string {
	if v, ok := main.Load().(string); ok && v != "" {
		return v
	}
	return "dev"
}

// Version is the binary's version: main.version when it is a release
// (vX.Y.Z); for "dev", "dev+<short vcs.revision>" from
// debug.ReadBuildInfo ("dev" without VCS data). Never empty.
func Version() string {
	bi, ok := debug.ReadBuildInfo()
	return versionFrom(mainVersion(), bi, ok)
}

// shortRev is how many characters of vcs.revision "dev+…" keeps.
const shortRev = 7

// versionFrom is Version on explicit inputs: main ("" = "dev") as is
// unless it is "dev", which gains "+<vcs.revision[:7]>" when the build
// info has a plain hex-ish revision.
func versionFrom(main string, bi *debug.BuildInfo, ok bool) string {
	if main == "" {
		main = "dev"
	}
	if main != "dev" || !ok || bi == nil {
		return main
	}
	for _, s := range bi.Settings {
		if s.Key != "vcs.revision" {
			continue
		}
		rev := s.Value
		if len(rev) > shortRev {
			rev = rev[:shortRev]
		}
		if rev == "" || !alnum(rev) {
			return main
		}
		return main + "+" + rev
	}
	return main
}

func alnum(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}
