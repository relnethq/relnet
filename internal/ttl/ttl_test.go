package ttl

import (
	"testing"
	"time"
)

func TestFormatParse(t *testing.T) {
	for d, want := range map[time.Duration]string{
		10 * time.Second: "10s", 90 * time.Second: "1m30s", 10 * time.Minute: "10m", 30 * time.Minute: "30m",
		time.Hour: "1h", 70 * time.Minute: "1h10m", 20 * time.Hour: "20h", 24 * time.Hour: "1d", 36 * time.Hour: "36h",
		time.Hour + 10*time.Second: "1h0m10s", 90 * 24 * time.Hour: "90d",
	} {
		if got := Format(d); got != want {
			t.Errorf("Format(%s) = %q, want %q", d, got, want)
		}
		if back, err := Parse(want); err != nil || back != d {
			t.Errorf("Parse(%q) = %s %v", want, back, err)
		}
	}
	for _, s := range []string{"", "1", "h", "0s", "-1h", "1.5h", "1h ", "1w", "200000d", "213504d", "99999999999999999999d", "2000000h"} {
		if d, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = %s, want an error", s, d)
		}
	}
}
