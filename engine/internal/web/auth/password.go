// Package auth xử lý người dùng Web: argon2id, đăng nhập/khoá, phiên, mật khẩu tạm, quản trị tài khoản (D-192…D-194).
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Tham số argon2id (OWASP: m=64MiB, t=3, p=2).
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
	// MinPasswordLen là độ dài tối thiểu của mật khẩu mới.
	MinPasswordLen = 12
)

// hashSem giới hạn số lần băm đồng thời để tránh cạn RAM (container 512 MB).
var hashSem = make(chan struct{}, 4)

// HashPassword băm mật khẩu bằng argon2id với salt ngẫu nhiên 16 byte, trả chuỗi PHC.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hashSem <- struct{}{}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	<-hashSem
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword so mật khẩu với chuỗi PHC theo thời gian hằng; chuỗi hỏng → false.
func VerifyPassword(pw, encoded string) bool {
	p := strings.Split(encoded, "$")
	if len(p) != 6 || p[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var th uint8
	if _, err := fmt.Sscanf(p[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil || m > 1<<20 || t > 10 || th == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[4])
	want, err2 := base64.RawStdEncoding.DecodeString(p[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	hashSem <- struct{}{}
	got := argon2.IDKey([]byte(pw), salt, t, m, th, uint32(len(want)))
	<-hashSem
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash dùng để cân bằng thời gian khi username không tồn tại.
var dummyHash, _ = HashPassword("dummy-password-for-timing")

// tempAlphabet bỏ ký tự dễ nhầm (0/O, 1/l/I).
const tempAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// GenerateTempPassword sinh mật khẩu tạm ngẫu nhiên n ký tự (n ≥ 12) bằng crypto/rand.
func GenerateTempPassword(n int) (string, error) {
	if n < MinPasswordLen {
		return "", errors.New("mật khẩu tạm quá ngắn")
	}
	out := make([]byte, n)
	max := big.NewInt(int64(len(tempAlphabet)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = tempAlphabet[v.Int64()]
	}
	return string(out), nil
}

// NewToken sinh token phiên ngẫu nhiên 32 byte (base64url).
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
