package buildinfo

// Release signing keys (M8, docs/PROTOCOL-M8.md "Claves"; frozen in F0).
//
// ReleaseKeys are the ed25519 public keys (base64, 32 bytes) this binary
// trusts for releases: the current one and the next, so the key can be
// rotated. An empty entry trusts nothing. The private halves are kept offline
// and never enter this repository.
var ReleaseKeys = [2]string{
	"2KUMseWWJuP8eu5hPUEutMDndgWwRz/xuwAg0+5x2vU=", // current
	"", // next
}

// devKey is the dev/test public key, only ever set with
//
//	-ldflags "-X relnet/internal/buildinfo.devKey=<base64>"
//
// A release binary (vX.Y.Z) ignores it even when set
// (releasesig.Keyring.Trusted), and scripts/build-release.sh never sets it.
var devKey string

// DevKey is the dev key of this build ("" = none).
func DevKey() string { return devKey }
