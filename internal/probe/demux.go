package probe

// Datagram demux and probe framing (docs/PROTOCOL-M3.md; frozen in M3 F0).
//
//	probe = Magic(5) | sender probe public key(32) | nonce(12) | AES-256-GCM ciphertext+tag
//
// The first byte 0x52 ('R') never starts a WireGuard message (types 1-4)
// nor a STUN message (top two bits 00).
const (
	Magic     = "RLNP\x01"
	HeaderLen = len(Magic) + 32 + 12 // bytes before the ciphertext; also the AEAD additional data is Magic+key (first 37 bytes)
	Overhead  = HeaderLen + 16       // header + GCM tag
)

// Is reports whether b is a relnet probe (starts with Magic).
func Is(b []byte) bool {
	return len(b) >= len(Magic) && string(b[:len(Magic)]) == Magic
}
