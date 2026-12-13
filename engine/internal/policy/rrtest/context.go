package rrtest

import "itablev2/engine/internal/model"

// CtxOpt là tuỳ chọn ghi dữ liệu context hoặc section vào EngineInput của fixture.
type CtxOpt func(in *model.EngineInput)

// With áp lần lượt các tuỳ chọn lên input.
func With(in *model.EngineInput, opts ...CtxOpt) {
	for _, o := range opts {
		o(in)
	}
}

// Routes thêm dòng route.
func Routes(rs ...model.Route) CtxOpt {
	return func(in *model.EngineInput) { in.Context.Routes = append(in.Context.Routes, rs...) }
}

// IPRules thêm dòng `ip rule`.
func IPRules(rs ...model.IPRule) CtxOpt {
	return func(in *model.EngineInput) { in.Context.IPRules = append(in.Context.IPRules, rs...) }
}

// Listens thêm socket đang nghe.
func Listens(ls ...model.Listen) CtxOpt {
	return func(in *model.EngineInput) { in.Context.Listens = append(in.Context.Listens, ls...) }
}

// Interfaces thêm interface mạng.
func Interfaces(is ...model.Interface) CtxOpt {
	return func(in *model.EngineInput) { in.Context.Interfaces = append(in.Context.Interfaces, is...) }
}

// Sysctl đặt các khoá sysctl.
func Sysctl(s model.Sysctl) CtxOpt { return func(in *model.EngineInput) { in.Context.Sysctl = s } }

// Processes thêm process theo đường dẫn exe.
func Processes(exes ...string) CtxOpt {
	return func(in *model.EngineInput) {
		for _, e := range exes {
			in.Context.Processes = append(in.Context.Processes, model.Process{Exe: e})
		}
	}
}

// Capture thêm kết quả completeness check của một family/table và đánh dấu section IPTABLES_COMPLETENESS là ok.
func Capture(family, table string, expected, captured int) CtxOpt {
	return func(in *model.EngineInput) {
		e, c := expected, captured
		in.Context.Capture = append(in.Context.Capture, model.Capture{Family: family, Table: table, ExpectedRules: &e, CapturedRules: &c})
		if in.SectionStatus["IPTABLES_COMPLETENESS"] == "" {
			in.SectionStatus["IPTABLES_COMPLETENESS"] = "ok"
		}
	}
}

// Persistent đặt trạng thái section PERSISTENT_IPTABLES và thêm ruleset persistent (family ip) từ các chain.
func Persistent(status string, chains ...ChainSpec) CtxOpt {
	return func(in *model.EngineInput) {
		in.SectionStatus["PERSISTENT_IPTABLES"] = status
		if len(chains) == 0 {
			return
		}
		rs := RS("ip", chains...)[0]
		rs.Source.Origin, rs.Source.SectionCode = "persistent", "PERSISTENT_IPTABLES"
		rs.ServerIP = in.Server.IP
		in.PersistentRulesets = append(in.PersistentRulesets, rs)
	}
}

// Status đặt trạng thái của một section.
func Status(section, status string) CtxOpt {
	return func(in *model.EngineInput) { in.SectionStatus[section] = status }
}

// Publish thêm cổng publish của container.
func Publish(ps ...model.DockerPublish) CtxOpt {
	return func(in *model.EngineInput) { in.Context.DockerPublish = append(in.Context.DockerPublish, ps...) }
}
