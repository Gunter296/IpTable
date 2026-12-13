package graph

import (
	"context"

	"itablev2/engine/internal/web/webcore"
)

// Neighborhood là phản hồi GET /api/graph/neighborhood.
type Neighborhood struct {
	Nodes     []Node `json:"nodes"`
	Edges     []Edge `json:"edges"`
	Truncated bool   `json:"truncated"`
}

// walker duyệt BFS từ host trung tâm theo từng mức độ sâu.
type walker struct {
	s                *Store
	b                webcore.Batch
	onlyHigh, onlyNA bool
	nodes            map[string]bool
	out              Neighborhood
	edgeSeen         map[string]bool
	expanded         map[int64]bool
	hosts            map[int64]webcore.HostObj
}

// Neighborhood trả đồ thị lân cận độ sâu depth quanh host center (đã kẹp 1…6).
func (s *Store) Neighborhood(ctx context.Context, b webcore.Batch, center webcore.HostObj, depth int, onlyHigh, onlyNAT bool) (*Neighborhood, error) {
	depth = max(1, min(depth, 6))
	w := &walker{s: s, b: b, onlyHigh: onlyHigh, onlyNA: onlyNAT, nodes: map[string]bool{}, edgeSeen: map[string]bool{},
		expanded: map[int64]bool{}, hosts: map[int64]webcore.HostObj{center.ServerID: center},
		out: Neighborhood{Nodes: []Node{}, Edges: []Edge{}}}
	w.addNode(hostNode(center))
	frontier := []webcore.HostObj{center}
	for d := 0; d < depth && len(frontier) > 0 && !w.out.Truncated; d++ {
		next, err := w.level(ctx, frontier)
		if err != nil {
			return nil, err
		}
		frontier = next
	}
	return &w.out, nil
}

// addNode thêm nút nếu chưa có; trả false khi vượt trần (đặt truncated).
func (w *walker) addNode(n Node) bool {
	if w.nodes[n.ID] {
		return true
	}
	if len(w.out.Nodes) >= maxNodes {
		w.out.Truncated = true
		return false
	}
	w.nodes[n.ID] = true
	w.out.Nodes = append(w.out.Nodes, n)
	return true
}

// level xử lý một mức: lấy cạnh chạm khung, thêm nút/cạnh mới, trả các host mới cần mở rộng.
func (w *walker) level(ctx context.Context, frontier []webcore.HostObj) ([]webcore.HostObj, error) {
	ids, ips := make([]int64, len(frontier)), make([]string, len(frontier))
	for i, h := range frontier {
		ids[i], ips[i] = h.ServerID, h.IP
		w.expanded[h.ServerID] = true
	}
	rows, err := w.s.EdgesTouching(ctx, w.b.ID, ids, ips)
	if err != nil {
		return nil, err
	}
	res, err := w.resolve(ctx, rows)
	if err != nil {
		return nil, err
	}
	return w.absorb(rows, res), nil
}

// resolution gom dữ liệu tra cứu cho một lô cạnh.
type resolution struct {
	ipID map[string]int64
	sev  map[string]int
}

// resolve tra host-nguồn, severity và nạp HostObj còn thiếu cho lô cạnh.
func (w *walker) resolve(ctx context.Context, rows []edgeRow) (resolution, error) {
	var r resolution
	var err error
	if r.ipID, err = w.s.HostsByIP(ctx, w.b.ID, srcIPs(rows)); err != nil {
		return r, err
	}
	need := map[int64]bool{}
	var tgt []int64
	for _, e := range rows {
		need[e.ServerID] = true
		tgt = append(tgt, e.ServerID)
	}
	for _, id := range r.ipID {
		need[id] = true
	}
	var missing []int64
	for id := range need {
		if _, ok := w.hosts[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		hs, _, err := w.s.Core.ListHosts(ctx, w.b, webcore.HostFilter{ServerIDs: missing})
		if err != nil {
			return r, err
		}
		for _, h := range hs {
			w.hosts[h.ServerID] = h
		}
	}
	r.sev, err = w.s.RuleSeverity(ctx, w.b, tgt)
	return r, err
}

// absorb thêm các cạnh (đã lọc) và nút hai đầu; trả host mới chưa mở rộng.
func (w *walker) absorb(rows []edgeRow, res resolution) []webcore.HostObj {
	var next []webcore.HostObj
	isHost := func(ip string) int64 { return res.ipID[ip] }
	for _, r := range rows {
		if w.out.Truncated {
			break
		}
		src := classify(r.Srcs, r.SrcNeg, isHost)
		tgt, ok := w.hosts[r.ServerID]
		e := edgeObj(r, src, tgt.IP, res.sev)
		if !ok || w.edgeSeen[e.ID] || (w.onlyHigh && !isHighEdge(e)) || (w.onlyNA && !e.NAT) {
			continue
		}
		if !w.addEnd(src, &next) || !w.addNode(hostNode(tgt)) {
			continue
		}
		w.edgeSeen[e.ID] = true
		w.out.Edges = append(w.out.Edges, e)
		if !w.expanded[tgt.ServerID] {
			w.expanded[tgt.ServerID] = true
			next = append(next, tgt)
		}
	}
	return next
}

// addEnd thêm nút của đầu cạnh nguồn; host mới được đưa vào danh sách mở rộng.
func (w *walker) addEnd(e endpoint, next *[]webcore.HostObj) bool {
	if e.ServerID == 0 {
		return w.addNode(rangeNode(e))
	}
	h := w.hosts[e.ServerID]
	if !w.addNode(hostNode(h)) {
		return false
	}
	if !w.expanded[e.ServerID] {
		w.expanded[e.ServerID] = true
		*next = append(*next, h)
	}
	return true
}
