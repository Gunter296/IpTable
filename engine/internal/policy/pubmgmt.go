package policy

import (
	"itablev2/engine/internal/model"
)

// PubMgmt là policy PUB-MGMT: IP public ACCEPT vào port quản trị/nhạy cảm (D-038, D-133); dùng chung bộ phân loại nguồn và bảng chấm với 7 policy phơi lộ.
type PubMgmt struct{}

// Code trả mã policy.
func (*PubMgmt) Code() string { return "PUB-MGMT" }

// Required trả section bắt buộc: chỉ ruleset ip; ROUTES thiếu vẫn chạy và gắn partial (spec exposure 5.6, D-249).
func (*PubMgmt) Required() []string { return []string{SecRulesetIP} }

// OriginScope: PUB-MGMT áp cho mọi origin_tag (D-005).
func (*PubMgmt) OriginScope() []string { return nil }

// DependsOnReach: PUB-MGMT dùng nguồn hiệu lực (reach) nên partial khi bất kỳ table nào của family thiếu (D-152).
func (*PubMgmt) DependsOnReach(string) bool { return true }

// Evaluate trả finding PUB-MGMT từ bộ chấm phơi lộ chung (phần public của nguồn hiệu lực + port quản trị).
func (*PubMgmt) Evaluate(ctx *Context) []model.Finding {
	return append([]model.Finding{}, exposureOf(ctx).byCode["PUB-MGMT"]...)
}

// statusOK cho biết section dùng được (ok hoặc empty).
func statusOK(s string) bool { return s == "ok" || s == "empty" }

// acceptsNew cho biết rule ACCEPT nhận được kết nối mới.
func acceptsNew(r *model.Rule) bool {
	st := r.Match.State
	if st == nil || r.Match.StateNeg {
		return true
	}
	for _, s := range st {
		if s == "NEW" {
			return true
		}
	}
	return false
}

// join nối các chuỗi bằng ", ".
func join(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
