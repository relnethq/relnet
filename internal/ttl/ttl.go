// Package ttl reads and writes durations as the API spells them: "90s",
// "30m", "1h30m", "7d".
package ttl

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var format = regexp.MustCompile(`^([0-9]+d)?([0-9]+h)?([0-9]+m)?([0-9]+s)?$`)

// maxDays keeps the sum far from overflowing a time.Duration.
const maxDays = 36500

// Parse accepts "90s", "30m", "1h30m", "7d".
func Parse(s string) (time.Duration, error) {
	if len(s) < 2 || !format.MatchString(s) {
		return 0, errors.New("must be a duration like 90s, 30m, 1h or 7d")
	}
	var days int64
	if i := strings.IndexByte(s, 'd'); i >= 0 {
		var err error
		if days, err = strconv.ParseInt(s[:i], 10, 64); err != nil || days > maxDays {
			return 0, fmt.Errorf("at most %d days", maxDays)
		}
		s = s[i+1:]
	}
	d := time.Duration(days) * 24 * time.Hour
	if s != "" {
		rest, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		if rest > maxDays*24*time.Hour {
			return 0, fmt.Errorf("at most %d days", maxDays)
		}
		d += rest
	}
	if d <= 0 {
		return 0, errors.New("must be positive")
	}
	return d, nil
}

// Format is the short form of d, which Parse reads back.
func Format(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
