// Package adapter đưa dữ liệu vào lõi Engine qua interface InputAdapter.
package adapter

import (
	"encoding/json"
	"fmt"
	"os"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/schemas"
)

// InputAdapter dựng EngineInput từ một nguồn (file JSON, về sau là DB).
type InputAdapter interface {
	Load() (model.EngineInput, error)
}

// JsonInputAdapter đọc EngineInput từ một file JSON và validate theo schema.
type JsonInputAdapter struct {
	path       string
	schemaPath string
}

// NewJsonInputAdapter tạo adapter đọc file path, validate bằng schema ở schemaPath.
func NewJsonInputAdapter(path string, schemaPath string) *JsonInputAdapter {
	return &JsonInputAdapter{path: path, schemaPath: schemaPath}
}

// Load đọc file, validate schema rồi giải mã vào model.EngineInput.
func (a *JsonInputAdapter) Load() (model.EngineInput, error) {
	var in model.EngineInput
	raw, err := os.ReadFile(a.path)
	if err != nil {
		return in, fmt.Errorf("đọc input: %w", err)
	}
	sch, err := schemas.Compile(a.schemaPath)
	if err != nil {
		return in, fmt.Errorf("nạp schema: %w", err)
	}
	if err := schemas.ValidateBytes(sch, raw); err != nil {
		return in, fmt.Errorf("input sai schema: %w", err)
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return in, fmt.Errorf("giải mã input: %w", err)
	}
	normalize(&in)
	return in, nil
}

// normalize thay các map/slice nil bằng giá trị rỗng để mã sau không phải kiểm nil.
func normalize(in *model.EngineInput) {
	if in.SectionStatus == nil {
		in.SectionStatus = map[string]string{}
	}
	if in.Rulesets == nil {
		in.Rulesets = []model.Ruleset{}
	}
	if in.PersistentRulesets == nil {
		in.PersistentRulesets = []model.Ruleset{}
	}
}
