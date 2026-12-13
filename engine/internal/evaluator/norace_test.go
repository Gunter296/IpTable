//go:build !race

package evaluator

// raceSlowdown là 1 khi không bật race detector.
const raceSlowdown = 1
