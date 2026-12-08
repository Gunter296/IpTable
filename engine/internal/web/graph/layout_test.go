package graph

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

// ring dựng đồ thị vòng n nút.
func ring(n int) ([]string, []Link) {
	ids := make([]string, n)
	var ls []Link
	for i := range ids {
		ids[i] = string(rune('a'+i%26)) + string(rune('A'+i/26))
		ls = append(ls, Link{i, (i + 1) % n})
	}
	return ids, ls
}

// TestLayoutDeterministic: cùng đầu vào + seed → cùng toạ độ; khác seed → khác; mọi toạ độ hữu hạn.
func TestLayoutDeterministic(t *testing.T) {
	ids, ls := ring(60)
	a := Compute(len(ids), ls, 42)
	b := Compute(len(ids), ls, 42)
	c := Compute(len(ids), ls, 7)
	same, diff := true, false
	for i := range a {
		if a[i] != b[i] {
			same = false
		}
		if a[i] != c[i] {
			diff = true
		}
		if math.IsNaN(a[i].X) || math.IsInf(a[i].Y, 0) {
			t.Fatalf("toạ độ không hữu hạn: %v", a[i])
		}
	}
	if !same || !diff {
		t.Fatalf("same=%v diff=%v", same, diff)
	}
}

// TestLayoutSeparatesNodes: không có hai nút trùng toạ độ.
func TestLayoutSeparatesNodes(t *testing.T) {
	ids, ls := ring(40)
	ps := Compute(len(ids), ls, 1)
	seen := map[Point]bool{}
	for _, p := range ps {
		if seen[p] {
			t.Fatalf("trùng %v", p)
		}
		seen[p] = true
	}
	if len(Compute(0, nil, 1)) != 0 || len(Compute(1, nil, 1)) != 1 {
		t.Fatal("trường hợp biên")
	}
}

// TestLayout20k: 20.000 nút, 60.000 cạnh ngẫu nhiên < 60 giây.
func TestLayout20k(t *testing.T) {
	if testing.Short() {
		t.Skip("bỏ qua với -short")
	}
	n := 20000
	rng := rand.New(rand.NewSource(3))
	ls := make([]Link, 0, 3*n)
	for i := 0; i < 3*n; i++ {
		ls = append(ls, Link{rng.Intn(n), rng.Intn(n)})
	}
	t0 := time.Now()
	ps := Compute(n, ls, 5)
	if d := time.Since(t0); d > 60*time.Second {
		t.Fatalf("quá chậm: %v", d)
	}
	if len(ps) != n {
		t.Fatal(len(ps))
	}
}
