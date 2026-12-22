//go:build !race

package mimeproc

// raceSlowdown scales the time limits of performance tests (see
// race_test.go); 1 without the race detector.
const raceSlowdown = 1
