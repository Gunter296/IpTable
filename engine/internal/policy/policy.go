// Package policy chứa khung policy, registry và các policy mẫu (PUB-MGMT, DUPLICATE, NO-FINAL-DROP).
package policy

import (
	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// Context là dữ liệu một policy được phép đọc.
type Context struct {
	In      *model.EngineInput
	Cfg     *policyconfig.Config
	Walkers map[string]*walk.Walker
	// Reach là kết quả reach theo family (evaluator tính trước khi chạy policy).
	Reach map[string]*ReachData
	rel   *relations
	// fwd là cache kết quả reach của hook forward theo family (xem ForwardResults).
	fwd map[string][]reach.VisitResult
	// inAcc là cache các Visit ACCEPT tới được của hook input (xem inputAccepts); expo là kết quả chấm phơi lộ.
	inAcc map[string][]reach.VisitResult
	expo  *exposureSet
	// pub là cache đường publish theo family (xem PublishPaths).
	pub map[string][]PublishPath
	// RuleFindings là finding của các policy theo subject_key, do evaluator điền trước bước gộp ngang (AggregateExposure).
	RuleFindings map[string][]model.Finding
}

// Policy là một policy đánh giá; Required là các section bắt buộc (mục 8 spec).
type Policy interface {
	Code() string
	Required() []string
	OriginScope() []string
	Evaluate(ctx *Context) []model.Finding
}

// Registry trả các policy đã cài, theo thứ tự cấu hình mặc định.
func Registry() []Policy {
	return []Policy{&PubMgmt{}, newExposurePolicy("ANY-MGMT"), DockerExposed(), K8sNodePortExposed(), newExposurePolicy("ALL-PORTS"), newExposurePolicy("PUB-WIDE"),
		newExposurePolicy("PUB-SVC"), newExposurePolicy("BROAD-MGMT"), newExposurePolicy("BROAD"), &ManyPorts{}, newExposurePolicy("FAKE-PRIVATE"), &Tunnel{}, &BadRange{}, &NoFinalDrop{}, &Ipv6Bypass{}, &ForwardOpen{}, &ForwardLateral{}, &Duplicate{}, &CaptureIncomplete{}, &Drift{}, &Shadowed{}, &DeadAfterDrop{}, &Redundant{}}
}

// InScope cho biết origin_tag nằm trong phạm vi của policy (nil = mọi tag).
func InScope(p Policy, tag string) bool {
	scope := p.OriginScope()
	if scope == nil {
		return true
	}
	for _, s := range scope {
		if s == tag {
			return true
		}
	}
	return false
}

// TableIncomplete cho biết family/table bị CAPTURE-INCOMPLETE (D-047).
func (c *Context) TableIncomplete(family, table string) bool {
	for _, cp := range c.IncompleteTables() {
		if cp.Family == family && cp.Table == table {
			return true
		}
	}
	return false
}

// RuleFinding dựng finding scope rule với finding_key theo D-015.
func (c *Context) RuleFinding(code, severity, confidence string, ch *model.Chain, r *model.Rule, msg string, ev []model.Evidence) model.Finding {
	ref := model.RuleRefOf(ch, r)
	sk := canon.RuleSubject(ch.Family, ch.Table, ch.Name, r.Fingerprint, r.Occurrence)
	if ev == nil {
		ev = []model.Evidence{}
	}
	return model.Finding{
		FindingKey: canon.FindingKey(c.In.Server.IP, code, sk), PolicyCode: code,
		Severity: severity, Confidence: confidence, Subject: model.Subject{Scope: "rule", Rule: &ref},
		Message: msg, Evidence: ev, Primary: true, SubjectKey: sk,
	}
}

// ChainFinding dựng finding scope chain; subject_key = family|table|chain.
func (c *Context) ChainFinding(code, severity, confidence string, ch *model.Chain, msg string, ev []model.Evidence) model.Finding {
	sk := ch.Family + "|" + ch.Table + "|" + ch.Name
	if ev == nil {
		ev = []model.Evidence{}
	}
	f, t, n := ch.Family, ch.Table, ch.Name
	return model.Finding{
		FindingKey: canon.FindingKey(c.In.Server.IP, code, sk), PolicyCode: code,
		Severity: severity, Confidence: confidence,
		Subject: model.Subject{Scope: "chain", Family: &f, Table: &t, Chain: &n},
		Message: msg, Evidence: ev, Primary: true, SubjectKey: sk,
	}
}
