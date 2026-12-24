//go:build race

package relaymesh

// RaceOn: latency criteria mean nothing under the race detector.
const RaceOn = true
