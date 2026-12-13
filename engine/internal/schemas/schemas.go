// Package schemas nạp và biên dịch JSON Schema từ thư mục schemas/ (chỉ đọc file local).
package schemas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// Compile biên dịch schema ở schemaPath; mọi *.schema.json cùng thư mục được đăng ký theo $id để $ref tương đối hoạt động.
func Compile(schemaPath string) (*jsonschema.Schema, error) {
	dir := filepath.Dir(schemaPath)
	c := jsonschema.NewCompiler()
	entries, err := filepath.Glob(filepath.Join(dir, "*.schema.json"))
	if err != nil {
		return nil, err
	}
	rootID := ""
	for _, p := range entries {
		id, err := register(c, p)
		if err != nil {
			return nil, err
		}
		if sameFile(p, schemaPath) {
			rootID = id
		}
	}
	if rootID == "" {
		return nil, fmt.Errorf("schema %s: không có $id hoặc không đọc được", schemaPath)
	}
	return c.Compile(rootID)
}

// register đọc một file schema và thêm vào compiler theo $id, trả $id.
func register(c *jsonschema.Compiler, path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var head struct {
		ID string `json:"$id"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return "", fmt.Errorf("schema %s: %w", path, err)
	}
	if head.ID == "" {
		return "", nil
	}
	if err := c.AddResource(head.ID, bytes.NewReader(b)); err != nil {
		return "", err
	}
	return head.ID, nil
}

// sameFile so sánh hai đường dẫn sau khi làm sạch.
func sameFile(a, b string) bool {
	aa, _ := filepath.Abs(a)
	bb, _ := filepath.Abs(b)
	return strings.EqualFold(aa, bb)
}

// ValidateBytes validate một tài liệu JSON thô theo schema đã biên dịch.
func ValidateBytes(s *jsonschema.Schema, doc []byte) error {
	var v any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("không phải JSON hợp lệ: %w", err)
	}
	return s.Validate(v)
}
