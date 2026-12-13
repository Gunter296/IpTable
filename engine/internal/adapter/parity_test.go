package adapter_test

import (
	"context"
	"testing"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/evaluator"
	"itablev2/engine/internal/policyconfig"
)

const (
	samplesSQL = "../../../testdata/sql/samples.sql"
	schemasDir = "../../../schemas"
)

// TestParityWithJsonFixtures: DbInputAdapter (4 snapshot mẫu nạp bằng Loader) == JsonInputAdapter trên
// testdata/engine-input/<ip>.json, cùng Normalize và cùng input_hash (mốc M4).
func TestParityWithJsonFixtures(t *testing.T) {
	pool := testdb.New(t)
	testdb.LoadSQL(t, pool, samplesSQL)
	cfg, err := policyconfig.Load("../../../config/policy.v1.yaml", schemasDir+"/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	ref := configrepo.ConfigRef{ID: 1, Version: 1, Status: "active", Config: cfg}
	for _, ip := range []string{"10.9.0.11", "10.9.0.12", "10.9.0.13", "10.9.0.14"} {
		t.Run(ip, func(t *testing.T) {
			var snapID int64
			err := pool.QueryRow(context.Background(), `SELECT s.snapshot_id FROM snapshot s JOIN server v USING (server_id)
				WHERE host(v.ip) = $1`, ip).Scan(&snapID)
			if err != nil {
				t.Fatal(err)
			}
			dbIn, err := adapter.DbInputAdapter{Pool: pool}.Load(context.Background(), snapID, ref)
			if err != nil {
				t.Fatal(err)
			}
			jsIn, err := adapter.NewJsonInputAdapter("../../../testdata/engine-input/"+ip+".json",
				schemasDir+"/engine-input.v1.schema.json").Load()
			if err != nil {
				t.Fatal(err)
			}
			// policy_config không thuộc dữ liệu snapshot: nhánh DB lấy từ config đang active, JSON mang bản chụp
			// config lúc sinh fixture (đã cũ sau M7/M8). Kiểm nhánh DB gắn đúng sha của config nạp, rồi dùng
			// chung policy_config để phép so chỉ đo phần dữ liệu snapshot; nhờ vậy đổi policy không làm vỡ test.
			if dbIn.PolicyConfig.SHA256 != cfg.SHA256 || dbIn.PolicyConfig.Version != cfg.Version {
				t.Fatalf("DB adapter gắn sai policy_config: %+v, config nạp: %s/%s", dbIn.PolicyConfig, cfg.Version, cfg.SHA256)
			}
			jsIn.PolicyConfig = dbIn.PolicyConfig
			a, _ := canon.Marshal(canon.Normalize(dbIn, evaluator.EngineVersion))
			b, _ := canon.Marshal(canon.Normalize(jsIn, evaluator.EngineVersion))
			if string(a) != string(b) {
				t.Fatalf("Normalize lệch:\nDB : %s\nJSON: %s", a, b)
			}
			if h1, h2 := canon.InputHash(dbIn, evaluator.EngineVersion), canon.InputHash(jsIn, evaluator.EngineVersion); h1 != h2 {
				t.Fatalf("input_hash lệch: %s vs %s", h1, h2)
			}
		})
	}
}
