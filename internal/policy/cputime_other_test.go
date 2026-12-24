//go:build !unix

package policy

import "time"

var start = time.Now()

// cpuTime: without getrusage (Windows), wall time since the test binary
// started; the cost benchmarks then measure wall time.
func cpuTime() time.Duration { return time.Since(start) }

// CPUTime is cpuTime for the external tests (SP10).
var CPUTime = cpuTime
