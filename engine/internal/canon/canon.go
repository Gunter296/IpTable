// Package canon cung cấp canonical JSON, chuẩn hoá EngineInput, input_hash và khoá finding/edge.
package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"itablev2/engine/internal/model"
)

// Marshal xuất canonical JSON: khoá sắp theo byte, không khoảng trắng, số nguyên không có ".0".
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := encode(&buf, generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encode ghi một giá trị JSON generic theo dạng canonical.
func encode(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		fmt.Fprintf(buf, "%t", x)
	case json.Number:
		buf.WriteString(x.String())
	case string:
		return encodeString(buf, x)
	case []any:
		return encodeArray(buf, x)
	case map[string]any:
		return encodeObject(buf, x)
	default:
		return fmt.Errorf("canon: kiểu không hỗ trợ %T", v)
	}
	return nil
}

// encodeString ghi chuỗi UTF-8 không escape HTML.
func encodeString(buf *bytes.Buffer, s string) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	buf.Write(bytes.TrimRight(tmp.Bytes(), "\n"))
	return nil
}

// encodeArray ghi mảng giữ nguyên thứ tự.
func encodeArray(buf *bytes.Buffer, a []any) error {
	buf.WriteByte('[')
	for i, e := range a {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encode(buf, e); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

// encodeObject ghi object với khoá sắp theo byte.
func encodeObject(buf *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeString(buf, k); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := encode(buf, m[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// sha256Hex trả hex SHA-256 của b.
func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// SHA256Hex là hàm xuất của sha256Hex cho các gói khác (policyconfig).
func SHA256Hex(b []byte) string { return sha256Hex(b) }

// InputHash tính input_hash của EngineInput theo spec mục 7.
func InputHash(in model.EngineInput, engineVersion string) string {
	b, err := Marshal(Normalize(in, engineVersion))
	if err != nil {
		panic("canon: không chuẩn hoá được input: " + err.Error())
	}
	return sha256Hex(b)
}

// FindingKey = sha256(server_ip | policy_code | subject_key)[:24] (D-015).
func FindingKey(serverIP, policyCode, subjectKey string) string {
	return sha256Hex([]byte(strings.Join([]string{serverIP, policyCode, subjectKey}, "|")))[:24]
}

// RuleSubject dựng subject_key của rule: family|table|chain|fingerprint|occurrence.
func RuleSubject(family, table, chain, fp string, occ int) string {
	return fmt.Sprintf("%s|%s|%s|%s|%d", family, table, chain, fp, occ)
}

// EdgeKey = sha256(server_ip | kind | family | table | chain | fingerprint | occurrence)[:24].
func EdgeKey(serverIP, kind, family, table, chain, fp string, occ int) string {
	return sha256Hex([]byte(strings.Join([]string{serverIP, kind, family, table, chain, fp, fmt.Sprint(occ)}, "|")))[:24]
}
