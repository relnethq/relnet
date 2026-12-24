//go:build race

package e2e

// raceSlowdown scales the real-time bounds that time packet exchanges
// through netstack (see the comment on convergeTimeout).
const raceSlowdown = 10
