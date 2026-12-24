package control

import (
	"encoding/base64"
	"strings"

	"relnet/internal/relay"
)

// Relay rekey (M8, stream K; docs/PROTOCOL-M8.md "Relay sin cortes"): a key
// rotation
// moves the node's relay connection to its new WireGuard key instead of
// closing it.
//
// selfRotate notes {old, new} (ch.noteRekeyed); on commit the transaction
// publishes "rekey:<old>><new>" before its netmap topic, so every
// instance (s.busDeliver, in the order of the transaction's pg_notify)
// calls relay.Server.Rekey before the map change wakes the relay
// connections' authorization refresh, which would not find the old key
// any more (CloseDenied). The kick of the old key stays: after Rekey it
// finds nothing on an M8 instance, and an M7 instance (rolling upgrade)
// ignores the rekey topic and closes the connection as before.

const topicRekey = "rekey:"

// noteRekeyed records that this transaction replaced a node's WireGuard
// key old by new (base64).
func (ch *txState) noteRekeyed(old, new string) {
	o, err1 := base64.StdEncoding.DecodeString(old)
	n, err2 := base64.StdEncoding.DecodeString(new)
	if err1 == nil && err2 == nil && len(o) == 32 && len(n) == 32 {
		ch.rekeyed = append(ch.rekeyed, [2][32]byte{[32]byte(o), [32]byte(n)})
	}
}

// rekeyTopics is one topic per rotation ("rekey:<old>><new>", base64; ~95
// bytes, far below maxTopic).
func rekeyTopics(pairs [][2][32]byte) []string {
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, topicRekey+base64.StdEncoding.EncodeToString(p[0][:])+">"+base64.StdEncoding.EncodeToString(p[1][:]))
	}
	return out
}

// parseRekeyTopic is the argument of a rekey topic; nil if malformed.
func parseRekeyTopic(arg string) [][2][32]byte {
	o, n, ok := strings.Cut(arg, ">")
	if !ok {
		return nil
	}
	ob, err1 := base64.StdEncoding.DecodeString(o)
	nb, err2 := base64.StdEncoding.DecodeString(n)
	if err1 != nil || err2 != nil || len(ob) != 32 || len(nb) != 32 {
		return nil
	}
	return [][2][32]byte{{[32]byte(ob), [32]byte(nb)}}
}

// onNodesRekeyed moves the local relay connections of rotated nodes to
// their new keys (a no-op for nodes connected to another instance: that
// instance does it when the topic reaches it).
func (s *Server) onNodesRekeyed(pairs [][2][32]byte) {
	if s.relay == nil {
		return
	}
	rk, ok := s.relay.srv.(relay.Rekeyer)
	if !ok {
		return
	}
	for _, p := range pairs {
		rk.Rekey(p[0], p[1])
	}
}
