package main

import (
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func TestHA_PrintInstances(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var b strings.Builder
	printInstances(&b, []cc.Instance{
		{ID: "c1", URL: "http://10.0.0.1:7070", Version: "0.6.0", Schema: 6, StartedAt: now.Add(-50 * time.Hour), SeenAt: now.Add(-2 * time.Second), Leader: true},
		{ID: "c2", Version: "0.6.0", Schema: 6, StartedAt: now.Add(-90 * time.Second), SeenAt: now.Add(time.Second)},
	}, now)
	want := "ID  LEADER  VERSION  SCHEMA  URL                   UP  SEEN\n" +
		"c1  yes     0.6.0    v6      http://10.0.0.1:7070  2d  2s ago\n" +
		"c2          0.6.0    v6      -                     1m  0s ago\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestHA_Ago(t *testing.T) {
	now := time.Now()
	for d, want := range map[time.Duration]string{0: "0s", 59 * time.Second: "59s", time.Minute: "1m", 3 * time.Hour: "3h", 47 * time.Hour: "47h", 72 * time.Hour: "3d"} {
		if got := ago(now, now.Add(-d)); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
