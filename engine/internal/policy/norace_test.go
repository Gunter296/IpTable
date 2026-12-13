//go:build !race

package policy

// raceSlowdown là 1 khi không bật race detector.
const raceSlowdown = 1
