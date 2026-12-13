//go:build race

package evaluator

// raceSlowdown nới ngưỡng thời gian của test hiệu năng khi chạy với race detector (chậm chừng 5-10 lần); ngưỡng gốc đo khi không race.
const raceSlowdown = 10
