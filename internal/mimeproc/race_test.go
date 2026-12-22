//go:build race

package mimeproc

// raceSlowdown scales the time limits of performance tests under the race
// detector, which slows code down many times over.
const raceSlowdown = 20
