package pathbind

import (
	"sync"
	"time"
)

// sessionTTL bounds how long a WireGuard index we chose stays known: a
// keypair is rejected after 180 s and wireguard-go keeps the current,
// previous and next ones, so 10 min covers every live index.
const sessionTTL = 10 * time.Minute

// sessionTable remembers the sender indices of the handshake messages we
// send to probe-capable peers (initiation and response: the index the
// peer then puts as receiver in its responses, cookie replies and
// transport data). A packet from an unknown source whose receiver index is
// one of them belongs to a probe peer and must not reach WireGuard with a
// real endpoint (attribute). Indices are 32-bit random, so a legacy peer's
// packet matches one only by chance (then it is dropped, as before).
type sessionTable struct {
	mu        sync.Mutex
	idx       map[[4]byte]int64 // index → unix nanos when sent
	lastPrune int64
}

// note records the sender indices in bufs (to a probe-capable peer).
func (s *sessionTable) note(bufs [][]byte) {
	var now int64
	for _, buf := range bufs {
		if !isWG(buf) || (buf[0] != 1 && buf[0] != 2) || len(buf) < 8 {
			continue
		}
		if now == 0 {
			now = time.Now().UnixNano()
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.idx == nil {
				s.idx = map[[4]byte]int64{}
			}
			if now-s.lastPrune > int64(time.Minute) {
				for k, t := range s.idx {
					if now-t > int64(sessionTTL) {
						delete(s.idx, k)
					}
				}
				s.lastPrune = now
			}
		}
		s.idx[[4]byte(buf[4:8])] = now
	}
}

// probePeer reports whether pkt carries a receiver index of ours from a
// handshake with a probe-capable peer (response, cookie reply, data).
func (s *sessionTable) probePeer(pkt []byte) bool {
	var off int
	switch {
	case !isWG(pkt):
		return false
	case pkt[0] == 2 && len(pkt) >= 12:
		off = 8
	case (pkt[0] == 3 || pkt[0] == 4) && len(pkt) >= 8:
		off = 4
	default:
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.idx[[4]byte(pkt[off:off+4])]
	return ok && time.Now().UnixNano()-t <= int64(sessionTTL)
}
