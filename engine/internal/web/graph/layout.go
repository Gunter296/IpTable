// Package graph phục vụ Graph liên server: lân cận (Cytoscape) và toàn cảnh (WebGL) cùng bố cục ForceAtlas2 (Task 9, D-211).
package graph

import (
	"math"
	"math/rand"
)

// Point là toạ độ một nút.
type Point struct{ X, Y float64 }

// Link là cạnh vô hướng giữa hai chỉ số nút.
type Link struct{ A, B int }

// Tham số ForceAtlas2 (mặc định của Gephi, Barnes–Hut theta 1.2).
const (
	scaling   = 10.0
	gravity   = 1.0
	theta     = 1.2
	tolerance = 1.0
	maxIter   = 120
)

// fa2 giữ trạng thái một lần chạy ForceAtlas2.
type fa2 struct {
	n          int
	x, y       []float64
	fx, fy     []float64
	ox, oy     []float64
	mass       []float64
	links      []Link
	speed      float64
	speedEff   float64
	swingTotal float64
	tractTotal float64
}

// Compute tính bố cục ForceAtlas2 (Barnes–Hut) cho n nút và các cạnh; kết quả xác định theo seed.
func Compute(n int, links []Link, seed int64) []Point {
	out := make([]Point, n)
	if n == 0 {
		return out
	}
	f := newFA2(n, links, seed)
	if n > 1 {
		iters := maxIter
		for i := 0; i < iters; i++ {
			f.step()
		}
	}
	for i := range out {
		out[i] = Point{round(f.x[i]), round(f.y[i])}
	}
	return out
}

// round làm tròn toạ độ 3 chữ số và về độ chính xác float32 (cột real) để giá trị tính và giá trị đã lưu khớp nhau.
func round(v float64) float64 { return float64(float32(math.Round(v*1000) / 1000)) }

// newFA2 khởi tạo vị trí ngẫu nhiên (theo seed) trong đĩa bán kính tỷ lệ căn n.
func newFA2(n int, links []Link, seed int64) *fa2 {
	f := &fa2{n: n, links: links, speed: 1, speedEff: 1,
		x: make([]float64, n), y: make([]float64, n), fx: make([]float64, n), fy: make([]float64, n),
		ox: make([]float64, n), oy: make([]float64, n), mass: make([]float64, n)}
	for i := range f.mass {
		f.mass[i] = 1
	}
	for _, l := range links {
		f.mass[l.A]++
		f.mass[l.B]++
	}
	rng := rand.New(rand.NewSource(seed))
	rad := 10 * math.Sqrt(float64(n))
	for i := 0; i < n; i++ {
		r, a := rad*math.Sqrt(rng.Float64()), 2*math.Pi*rng.Float64()
		f.x[i], f.y[i] = r*math.Cos(a), r*math.Sin(a)
	}
	return f
}

// step chạy một vòng: lực đẩy, hấp dẫn, kéo theo cạnh, rồi cập nhật vị trí.
func (f *fa2) step() {
	for i := 0; i < f.n; i++ {
		f.ox[i], f.oy[i] = f.fx[i], f.fy[i]
		f.fx[i], f.fy[i] = 0, 0
	}
	t := buildTree(f.x, f.y, f.mass)
	for i := 0; i < f.n; i++ {
		t.repel(f, i)
		f.gravity(i)
	}
	f.attract()
	f.move()
}

// gravity kéo nút về gốc toạ độ.
func (f *fa2) gravity(i int) {
	d := math.Hypot(f.x[i], f.y[i])
	if d == 0 {
		return
	}
	g := gravity * f.mass[i] / d
	f.fx[i] -= f.x[i] * g
	f.fy[i] -= f.y[i] * g
}

// attract kéo hai đầu mỗi cạnh lại gần nhau (lực tuyến tính theo khoảng cách).
func (f *fa2) attract() {
	for _, l := range f.links {
		if l.A == l.B {
			continue
		}
		dx, dy := f.x[l.A]-f.x[l.B], f.y[l.A]-f.y[l.B]
		f.fx[l.A] -= dx
		f.fy[l.A] -= dy
		f.fx[l.B] += dx
		f.fy[l.B] += dy
	}
}

// move cập nhật tốc độ toàn cục theo swing/traction rồi dời từng nút.
func (f *fa2) move() {
	var swing, traction float64
	for i := 0; i < f.n; i++ {
		sx, sy := f.ox[i]-f.fx[i], f.oy[i]-f.fy[i]
		tx, ty := f.ox[i]+f.fx[i], f.oy[i]+f.fy[i]
		swing += f.mass[i] * math.Hypot(sx, sy)
		traction += f.mass[i] * math.Hypot(tx, ty) / 2
	}
	f.adaptSpeed(swing, traction)
	for i := 0; i < f.n; i++ {
		sw := f.mass[i] * math.Hypot(f.ox[i]-f.fx[i], f.oy[i]-f.fy[i])
		factor := f.speed / (1 + math.Sqrt(f.speed*sw))
		f.x[i] += f.fx[i] * factor
		f.y[i] += f.fy[i] * factor
	}
}

// adaptSpeed điều chỉnh tốc độ toàn cục như ForceAtlas2 (tăng tối đa 50% mỗi vòng).
func (f *fa2) adaptSpeed(swing, traction float64) {
	if swing <= 0 {
		return
	}
	target := tolerance * traction / swing
	if swing/float64(f.n) > 0 && target < f.speedEff {
		f.speedEff = target
	}
	if target > f.speedEff*1.5 {
		target = f.speedEff * 1.5
	}
	f.speed += math.Min(target-f.speed, f.speed*0.5)
	if f.speed < 1e-6 {
		f.speed = 1e-6
	}
}
