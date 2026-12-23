package evaluator

import (
	"fmt"
	"runtime/debug"
)

// StagePanic là panic đã gắn bước (vd `policy:SHADOWED`, `reach`, `edges`) và stack tại chỗ panic,
// để lệnh `run` báo đúng chỗ lỗi trong nhật ký lỗi (D-281).
type StagePanic struct {
	Stage string
	Value any
	Stack []byte
}

// Error mô tả panic kèm bước.
func (p *StagePanic) Error() string { return fmt.Sprintf("panic ở %s: %v", p.Stage, p.Value) }

// StageError là lỗi trả về (không panic) của một bước đánh giá.
type StageError struct {
	Stage string
	Err   error
}

// Error mô tả lỗi kèm bước.
func (e *StageError) Error() string { return e.Stage + ": " + e.Err.Error() }

// Unwrap trả lỗi gốc cho errors.Is/As.
func (e *StageError) Unwrap() error { return e.Err }

// guard chạy fn; panic bên trong được bọc thành *StagePanic. Panic đã bọc ở bước trong hơn thì giữ nguyên.
func guard(stage string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			if sp, ok := r.(*StagePanic); ok {
				panic(sp)
			}
			panic(&StagePanic{Stage: stage, Value: r, Stack: debug.Stack()})
		}
	}()
	fn()
}
