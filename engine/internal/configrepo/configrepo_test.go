package configrepo_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/policyconfig"
)

const schemaPath = "../../../schemas/policy-config.v1.schema.json"

// insertConfig chèn một phiên bản config; content_sha256 lấy từ Validate (như config import).
func insertConfig(t *testing.T, pool *pgxpool.Pool, version int, status, content string) {
	t.Helper()
	sha := "x"
	if c, err := policyconfig.Validate([]byte(content), schemaPath); err == nil {
		sha = c.SHA256
	}
	_, err := pool.Exec(context.Background(),
		`INSERT INTO risk_config_version(version, status, content, content_sha256) VALUES ($1,$2,$3::jsonb,$4)`,
		version, status, content, sha)
	if err != nil {
		t.Fatal(err)
	}
}

func intp(v int) *int { return &v }

func TestLoadActive(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 1, "archived", `{"version":"1.0"}`)
	insertConfig(t, pool, 2, "active", `{"version":"1.0","policies":{"PUB-MGMT":{"enabled":false}}}`)
	ref, err := configrepo.Load(context.Background(), pool, schemaPath, nil)
	if err != nil || ref.Version != 2 || ref.Status != "active" || ref.Config.Enabled("PUB-MGMT") {
		t.Fatalf("ref=%+v err=%v", ref, err)
	}
}

func TestLoadArchivedExplicit(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 1, "archived", `{"version":"1.0"}`)
	insertConfig(t, pool, 2, "active", `{"version":"1.0"}`)
	ref, err := configrepo.Load(context.Background(), pool, schemaPath, intp(1))
	if err != nil || ref.Version != 1 || ref.Status != "archived" {
		t.Fatalf("ref=%+v err=%v", ref, err)
	}
}

func TestDraftRejected(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 3, "draft", `{"version":"1.0"}`)
	_, err := configrepo.Load(context.Background(), pool, schemaPath, intp(3))
	if !errors.Is(err, configrepo.ErrConfigDraft) {
		t.Fatalf("err=%v", err)
	}
}

func TestNotFound(t *testing.T) {
	pool := testdb.New(t)
	_, err := configrepo.Load(context.Background(), pool, schemaPath, intp(9))
	if !errors.Is(err, configrepo.ErrConfigNotFound) {
		t.Fatalf("err=%v", err)
	}
}

func TestNoActive(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 1, "archived", `{"version":"1.0"}`)
	_, err := configrepo.Load(context.Background(), pool, schemaPath, nil)
	if !errors.Is(err, configrepo.ErrNoActiveConfig) {
		t.Fatalf("err=%v", err)
	}
}

func TestInvalidSchema(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 1, "active", `{"policies":{}}`)
	_, err := configrepo.Load(context.Background(), pool, schemaPath, nil)
	if !errors.Is(err, configrepo.ErrConfigInvalid) {
		t.Fatalf("err=%v", err)
	}
}

func TestSameContentSameHash(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 1, "archived", `{"version":"1.0","policies":{"PUB-MGMT":{"enabled":true}}}`)
	insertConfig(t, pool, 2, "active", `{"policies":{"PUB-MGMT":{"enabled":true}},"version":"1.0"}`)
	a, _ := configrepo.Load(context.Background(), pool, schemaPath, intp(1))
	b, _ := configrepo.Load(context.Background(), pool, schemaPath, intp(2))
	if a.Config == nil || b.Config == nil || a.Config.SHA256 != b.Config.SHA256 {
		t.Fatalf("hash khác: %+v %+v", a, b)
	}
}

func TestSHA256MatchesColumn(t *testing.T) {
	pool := testdb.New(t)
	insertConfig(t, pool, 1, "active", `{"version":"1.0","sensitive_ports":{"tcp":[[22,22]]}}`)
	ref, err := configrepo.Load(context.Background(), pool, schemaPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	var col string
	if err := pool.QueryRow(context.Background(), "SELECT content_sha256 FROM risk_config_version WHERE version = 1").Scan(&col); err != nil || col != ref.Config.SHA256 {
		t.Fatalf("col=%s cfg=%s err=%v", col, ref.Config.SHA256, err)
	}
}
