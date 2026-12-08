package adapter_test

import (
	"context"
	"errors"
	"testing"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/policyconfig"
)

const twoSnap = "../../../testdata/sql/two-snapshots.sql"

// testCfg dựng ConfigRef giả từ config tối thiểu (không cần DB).
func testCfg(t *testing.T) configrepo.ConfigRef {
	t.Helper()
	c, err := policyconfig.Validate([]byte(`{"version":"1.0"}`), "../../../schemas/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return configrepo.ConfigRef{ID: 1, Version: 1, Status: "active", Config: c}
}

// TestLoadAtCollectedAt: dòng tầng 3 lấy đúng tại collected_at của snapshot (Review Focus 1).
func TestLoadAtCollectedAt(t *testing.T) {
	pool := testdb.New(t)
	testdb.LoadSQL(t, pool, twoSnap)
	a := adapter.DbInputAdapter{Pool: pool}
	in1, err := a.Load(context.Background(), 1, testCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	in2, err := a.Load(context.Background(), 2, testCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(in1.Context.Listens) != 1 || in1.Context.Listens[0].Port != 22 {
		t.Fatalf("snapshot 1: %+v", in1.Context.Listens)
	}
	if len(in2.Context.Listens) != 1 || in2.Context.Listens[0].Port != 80 {
		t.Fatalf("snapshot 2: %+v", in2.Context.Listens)
	}
}

// TestSectionStatusRuntimeKey: có RULESET_RUNTIME_ip, không có ip6, không có section absent (Review Focus 5).
func TestSectionStatusRuntimeKey(t *testing.T) {
	pool := testdb.New(t)
	testdb.LoadSQL(t, pool, twoSnap)
	in, err := adapter.DbInputAdapter{Pool: pool}.Load(context.Background(), 1, testCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	if in.SectionStatus["RULESET_RUNTIME_ip"] != "ok" {
		t.Fatalf("status=%v", in.SectionStatus)
	}
	if _, ok := in.SectionStatus["RULESET_RUNTIME_ip6"]; ok {
		t.Fatal("không được có RULESET_RUNTIME_ip6")
	}
	if _, ok := in.SectionStatus["IP6TABLES_SAVE"]; ok {
		t.Fatal("section absent không vào section_status")
	}
}

// TestLoadFillsRulesetAndConfig: ruleset, sysctl, config được dựng đủ.
func TestLoadFillsRulesetAndConfig(t *testing.T) {
	pool := testdb.New(t)
	testdb.LoadSQL(t, pool, twoSnap)
	cfg := testCfg(t)
	in, err := adapter.DbInputAdapter{Pool: pool}.Load(context.Background(), 1, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Rulesets) != 1 || len(in.Rulesets[0].Chains) != 1 || len(in.Rulesets[0].Chains[0].Rules) != 1 {
		t.Fatalf("rulesets=%+v", in.Rulesets)
	}
	r := in.Rulesets[0].Chains[0].Rules[0]
	if r.Verdict.Kind != "accept" || r.Match.Dport[0] != [2]int{22, 22} {
		t.Fatalf("rule=%+v", r)
	}
	if in.Context.Sysctl.IPForward == nil || *in.Context.Sysctl.IPForward != 1 {
		t.Fatalf("sysctl=%+v", in.Context.Sysctl)
	}
	if in.PolicyConfig.SHA256 != cfg.Config.SHA256 || in.Server.IP != "10.9.0.50" || *in.Snapshot.SnapshotID != 1 {
		t.Fatalf("in=%+v", in)
	}
}

// TestCollectionFailed: snapshot collection_failed -> ErrCollectionFailed; id lạ -> ErrSnapshotNotFound.
func TestCollectionFailed(t *testing.T) {
	pool := testdb.New(t)
	testdb.LoadSQL(t, pool, twoSnap)
	a := adapter.DbInputAdapter{Pool: pool}
	if _, err := a.Load(context.Background(), 3, testCfg(t)); !errors.Is(err, adapter.ErrCollectionFailed) {
		t.Fatalf("err=%v", err)
	}
	if _, err := a.Load(context.Background(), 99, testCfg(t)); !errors.Is(err, adapter.ErrSnapshotNotFound) {
		t.Fatalf("err=%v", err)
	}
}
