package trace

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/evaluator"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
)

const (
	fixtureGlob = "../../../testdata/engine-input/*.json"
	policyFile  = "../../../config/policy.v1.yaml"
	policySch   = "../../../schemas/policy-config.v1.schema.json"
)

// firstLocal trả địa chỉ interface đầu tiên (không phải loopback) của family.
func firstLocal(in model.EngineInput, fam string) (netip.Addr, bool) {
	for _, ifc := range in.Context.Interfaces {
		for _, a := range ifc.Addrs {
			pf, err := netip.ParsePrefix(a.Cidr)
			if err == nil && a.Family == fam && !pf.Addr().IsLoopback() && !pf.Addr().IsLinkLocalUnicast() {
				return pf.Addr(), true
			}
		}
	}
	return netip.Addr{}, false
}

// edgePacket dựng gói từ một cạnh với nguồn là prefix src; ok=false nếu không dựng được.
func edgePacket(in model.EngineInput, e model.Edge, src string) (Packet, bool) {
	pf, err := netip.ParsePrefix(src)
	dst, ok := firstLocal(in, e.Family)
	if err != nil || !ok || e.Proto == nil || len(e.Dport) == 0 {
		return Packet{}, false
	}
	port := e.Dport[0][0]
	p := Packet{Src: pf.Addr(), Dst: dst, Proto: *e.Proto, Dport: &port}
	if e.InIf != nil {
		p.InIf = strings.TrimSuffix(*e.InIf, "+") + "0"
	}
	return p, true
}

// loadAll nạp mọi fixture và chạy Evaluate để lấy cạnh.
func loadAll(t *testing.T) map[string]model.EngineInput {
	t.Helper()
	files, _ := filepath.Glob(fixtureGlob)
	out := map[string]model.EngineInput{}
	for _, f := range files {
		in, err := adapter.NewJsonInputAdapter(f, inSchema).Load()
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = in
	}
	return out
}

func TestTrace_AgreesWithEdges(t *testing.T) {
	cfg, err := policyconfig.Load(policyFile, policySch)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for name, in := range loadAll(t) {
		res, err := evaluator.Evaluate(in, cfg, evaluator.EngineVersion)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range res.Edges {
			if e.Kind != "input" || e.SrcNeg || len(e.Src) == 0 {
				continue // cạnh uncertain/không có nguồn cụ thể: bỏ khỏi so sánh (edges không chắc)
			}
			checked += compareEdge(t, name, in, e)
		}
	}
	if checked == 0 {
		t.Fatal("không cạnh nào được so sánh")
	}
}

// compareEdge so Trace với một cạnh; trả số phép so sánh đã làm.
func compareEdge(t *testing.T, name string, in model.EngineInput, e model.Edge) int {
	t.Helper()
	switch e.Effectiveness {
	case "effective":
		p, ok := edgePacket(in, e, e.Src[0])
		if !ok {
			return 0
		}
		res, err := Trace(context.Background(), in, p)
		if err != nil || res.Verdict != "accept" {
			t.Errorf("%s: cạnh effective %s mà Trace=%s (%v): %+v", name, e.Rule.Raw, res.Verdict, err, res.Steps)
		}
		return 1
	case "partial":
		if len(e.BlockedBy) == 0 {
			return 0
		}
		p, ok := edgePacket(in, e, e.BlockedBy[0].SrcCIDR)
		if !ok {
			return 0
		}
		res, err := Trace(context.Background(), in, p)
		if err != nil || (res.Verdict != "drop" && res.Verdict != "reject") {
			t.Errorf("%s: phần bị chặn của %s mà Trace=%s (%v)", name, e.Rule.Raw, res.Verdict, err)
		}
		return 1
	}
	return 0
}

func TestTrace_LargeRuleset(t *testing.T) {
	h, p, pol := "input", 0, "drop"
	rules := make([]model.Rule, 0, 5000)
	for i := 1; i <= 5000; i++ {
		kind := "accept"
		if i%7 == 0 {
			kind = "drop"
		}
		rules = append(rules, rule(i, kind, proto("tcp"), dport(1000+i%3000, 1000+i%3000),
			src(fmt.Sprintf("10.%d.%d.0/24", i/250%250, i%250))))
	}
	in := input(model.Chain{Family: "ip", Table: "filter", Name: "INPUT", Builtin: true, Hook: &h, Priority: &p,
		Policy: &pol, OriginTag: "user", Rules: rules})
	start := time.Now()
	for i := 0; i < 20; i++ {
		if _, err := Trace(context.Background(), in, pkt("203.0.113.9", "10.0.0.5", 80)); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start) / 20; d > 2*time.Second {
		t.Fatalf("Trace %v > 2s", d)
	}
}
