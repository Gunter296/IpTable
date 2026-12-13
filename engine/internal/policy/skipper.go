package policy

import "itablev2/engine/internal/model"

// Skipper là interface tuỳ chọn cho policy cần bỏ qua theo điều kiện động mà Required() (so mã section) không diễn tả được,
// ví dụ "một trong hai section persistent" hoặc "thiếu bảng nat". Trả khác rỗng thì evaluator ghi skipped và không chạy Evaluate.
type Skipper interface {
	// SkipReason trả các section thiếu làm policy phải bỏ qua; rỗng nghĩa là chạy bình thường.
	SkipReason(ctx *Context) []model.MissingSection
}
