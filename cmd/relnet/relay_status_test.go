package main

import (
	"bytes"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func TestMESH_PrintRelayStatus(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	since := now.Add(-90 * time.Second)
	rtt := 0.25
	st := &cc.RelayStatus{Mode: "mesh", Instances: []cc.RelayStatusInstance{
		{ID: "a", Conns: 3, Links: []cc.RelayLink{
			{Peer: "b", Up: true, Since: &since, RTTMs: &rtt, Tx: 10, Rx: 12, Drops: 1},
			{Peer: "c", Up: false},
		}},
		{ID: "b", Conns: 1, Links: []cc.RelayLink{}},
	}}
	var b bytes.Buffer
	printRelayStatus(&b, st, now)
	want := `mode: mesh
INSTANCE  CONNS  LINKS
a         3      1/2 up
b         1      -

links of a:
PEER  UP   SINCE   RTT     TX  RX  DROPS
b     yes  1m ago  0.25ms  10  12  1
c     no   -       -       0   0   0
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	b.Reset()
	printRelayStatus(&b, &cc.RelayStatus{Mode: "leader", Instances: []cc.RelayStatusInstance{{ID: "solo"}}}, now)
	if b.String() != "mode: leader\nINSTANCE  CONNS  LINKS\nsolo      0      -\n" {
		t.Fatalf("got:\n%s", b.String())
	}
}
