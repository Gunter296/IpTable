package graph

import "math"

// qnode là nút quadtree dạng mảng: lá chứa một điểm; nút trong tổng hợp khối lượng và trọng tâm.
type qnode struct {
	cx, cy, half float64 // tâm và nửa cạnh ô
	mass, mx, my float64 // tổng khối lượng, tổng (khối lượng * toạ độ)
	child        [4]int32
	point        int32 // chỉ số điểm nếu là lá (-1 nếu không)
}

// quadtree là cây Barnes–Hut.
type quadtree struct {
	nodes []qnode
	x, y  []float64
	m     []float64
}

// maxDepth giới hạn độ sâu để tránh lặp vô hạn với điểm trùng.
const maxDepth = 40

// buildTree dựng quadtree cho các điểm (x,y) với khối lượng m.
func buildTree(x, y, m []float64) *quadtree {
	minX, minY, maxX, maxY := x[0], y[0], x[0], y[0]
	for i := range x {
		minX, maxX = math.Min(minX, x[i]), math.Max(maxX, x[i])
		minY, maxY = math.Min(minY, y[i]), math.Max(maxY, y[i])
	}
	half := math.Max(maxX-minX, maxY-minY)/2 + 1
	t := &quadtree{x: x, y: y, m: m, nodes: make([]qnode, 0, 2*len(x)+1)}
	t.nodes = append(t.nodes, newQ((minX+maxX)/2, (minY+maxY)/2, half))
	for i := range x {
		t.insert(0, int32(i), 0)
	}
	return t
}

// newQ tạo ô rỗng.
func newQ(cx, cy, half float64) qnode {
	return qnode{cx: cx, cy: cy, half: half, point: -1, child: [4]int32{-1, -1, -1, -1}}
}

// quad chọn góc phần tư của ô chứa (px,py).
func quad(n *qnode, px, py float64) int {
	q := 0
	if px >= n.cx {
		q |= 1
	}
	if py >= n.cy {
		q |= 2
	}
	return q
}

// insert thêm điểm i vào ô idx.
func (t *quadtree) insert(idx int32, i int32, depth int) {
	n := &t.nodes[idx]
	w := t.m[i]
	n.mass += w
	n.mx += w * t.x[i]
	n.my += w * t.y[i]
	empty := n.point < 0 && n.child == [4]int32{-1, -1, -1, -1}
	if empty {
		n.point = i
		return
	}
	if depth >= maxDepth {
		return // điểm trùng: gộp khối lượng vào ô
	}
	if n.point >= 0 {
		old := n.point
		n.point = -1
		t.descend(idx, old, depth)
	}
	t.descend(idx, i, depth)
}

// descend đưa điểm i xuống ô con thích hợp của ô idx (tạo ô con nếu cần), không cộng lại khối lượng ô cha.
func (t *quadtree) descend(idx int32, i int32, depth int) {
	n := &t.nodes[idx]
	q := quad(n, t.x[i], t.y[i])
	if n.child[q] < 0 {
		h := n.half / 2
		cx, cy := n.cx-h, n.cy-h
		if q&1 != 0 {
			cx = n.cx + h
		}
		if q&2 != 0 {
			cy = n.cy + h
		}
		t.nodes = append(t.nodes, newQ(cx, cy, h))
		t.nodes[idx].child[q] = int32(len(t.nodes) - 1)
	}
	t.insert(t.nodes[idx].child[q], i, depth+1)
}

// repel cộng lực đẩy lên nút i từ toàn bộ cây (xấp xỉ Barnes–Hut).
func (t *quadtree) repel(f *fa2, i int) {
	stack := make([]int32, 1, 64)
	stack[0] = 0
	for len(stack) > 0 {
		idx := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := &t.nodes[idx]
		if n.mass == 0 {
			continue
		}
		dx, dy := f.x[i]-n.mx/n.mass, f.y[i]-n.my/n.mass
		d2 := dx*dx + dy*dy
		leaf := n.point >= 0
		if leaf && int(n.point) == i {
			continue
		}
		if leaf || (2*n.half)*(2*n.half) < theta*theta*d2 {
			f.addRepulsion(i, n.mass, dx, dy, d2)
			continue
		}
		for _, c := range n.child {
			if c >= 0 {
				stack = append(stack, c)
			}
		}
	}
}

// addRepulsion cộng lực đẩy kr*m_i*m/d theo hướng (dx,dy).
func (f *fa2) addRepulsion(i int, mass, dx, dy, d2 float64) {
	if d2 == 0 {
		dx, dy, d2 = 0.01*float64(i%7+1), 0.01*float64(i%5+1), 0.0001
	}
	k := scaling * f.mass[i] * mass / d2
	f.fx[i] += dx * k
	f.fy[i] += dy * k
}
