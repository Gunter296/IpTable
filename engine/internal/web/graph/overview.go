package graph

import (
	"context"
	"hash/fnv"
	"math"
	"sort"

	"itablev2/engine/internal/web/webcore"
)

// OvNode là nút của toàn cảnh.
type OvNode struct {
	ID      string   `json:"id"`
	IP      string   `json:"ip"`
	Cluster string   `json:"cluster"`
	X       float64  `json:"x"`
	Y       float64  `json:"y"`
	High    int      `json:"high"`
	Med     int      `json:"med"`
	Rules   int      `json:"rules"`
	Data    string   `json:"data"`
	Labels  []string `json:"labels"`
	Named   bool     `json:"named"`
}

// OvEdge là cạnh của toàn cảnh (đã gộp theo cặp nguồn–đích–nat).
type OvEdge struct {
	Source   string  `json:"source"`
	Target   string  `json:"target"`
	Severity *string `json:"severity"`
	NAT      bool    `json:"nat"`
}

// Cluster là một cụm (vòng tròn nền) của toàn cảnh.
type Cluster struct {
	Name       string  `json:"name"`
	CX         float64 `json:"cx"`
	CY         float64 `json:"cy"`
	R          float64 `json:"r"`
	Count      int     `json:"count"`
	HighCount  int     `json:"highCount"`
	TotalNodes int     `json:"totalNodes"`
}

// Overview là phản hồi toàn cảnh.
type Overview struct {
	TotalNodes int       `json:"total_nodes"`
	Clusters   []Cluster `json:"clusters"`
	Nodes      []OvNode  `json:"nodes"`
	Edges      []OvEdge  `json:"edges"`
}

// graphData là đồ thị đầy đủ của một đợt (chưa có toạ độ).
type graphData struct {
	nodes []Node
	edges []OvEdge
	links []Link
}

// Build dựng đồ thị đầy đủ của đợt: host có mặt + nút dải mạng + cạnh gộp.
func (s *Store) build(ctx context.Context, b webcore.Batch) (*graphData, error) {
	hosts, _, err := s.Core.ListHosts(ctx, b, webcore.HostFilter{PresentOnly: true})
	if err != nil {
		return nil, err
	}
	rows, err := s.AllEdges(ctx, b.ID)
	if err != nil {
		return nil, err
	}
	sev, err := s.RuleSeverity(ctx, b, nil)
	if err != nil {
		return nil, err
	}
	g := &graphData{}
	byIP := map[string]int64{}
	idx := map[string]int{}
	add := func(n Node) {
		if _, ok := idx[n.ID]; !ok {
			idx[n.ID] = len(g.nodes)
			g.nodes = append(g.nodes, n)
		}
	}
	for _, h := range hosts {
		byIP[h.IP] = h.ServerID
		add(hostNode(h))
	}
	g.collect(rows, hosts, byIP, sev, add, idx)
	return g, nil
}

// collect gộp cạnh theo (nguồn, đích, nat) lấy severity cao nhất và tạo nút dải mạng.
func (g *graphData) collect(rows []edgeRow, hosts []webcore.HostObj, byIP map[string]int64, sev map[string]int, add func(Node), idx map[string]int) {
	ipOf := map[int64]string{}
	for _, h := range hosts {
		ipOf[h.ServerID] = h.IP
	}
	type key struct {
		s, t string
		nat  bool
	}
	best := map[key]int{}
	var order []key
	for _, r := range rows {
		src := classify(r.Srcs, r.SrcNeg, func(ip string) int64 { return byIP[ip] })
		if src.ServerID == 0 {
			add(rangeNode(src))
		}
		tgt, ok := ipOf[r.ServerID]
		if !ok {
			continue
		}
		k := key{src.ID, tgt, r.Kind == "publish"}
		rank := sev[idKey(r)]
		if cur, seen := best[k]; !seen {
			order = append(order, k)
			best[k] = rank
		} else if rank > cur {
			best[k] = rank
		}
	}
	for _, k := range order {
		e := OvEdge{Source: k.s, Target: k.t, NAT: k.nat}
		if rk := best[k]; rk > 0 {
			t := webcore.Title(rankName(rk))
			e.Severity = &t
		}
		g.edges = append(g.edges, e)
		g.links = append(g.links, Link{idx[k.s], idx[k.t]})
	}
}

// idKey là khoá tra severity của cạnh.
func idKey(r edgeRow) string { return sevKey(r.ServerID, r.RuleFP) }

// seedFor sinh seed cố định từ id đợt để bố cục lặp lại được.
func seedFor(batch string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(batch))
	return int64(h.Sum64() >> 1)
}

// assemble ghép nút + toạ độ thành Overview, tính các cụm.
func assemble(g *graphData, pts []Point) *Overview {
	ov := &Overview{TotalNodes: len(g.nodes), Nodes: make([]OvNode, len(g.nodes)), Edges: g.edges}
	if ov.Edges == nil {
		ov.Edges = []OvEdge{}
	}
	acc := map[string]*clusterAcc{}
	for i, n := range g.nodes {
		c := clusterOf(n)
		ov.Nodes[i] = OvNode{ID: n.ID, IP: n.IP, Cluster: c, X: pts[i].X, Y: pts[i].Y, High: n.High, Med: n.Med, Rules: n.Rules,
			Data: n.Data, Labels: n.Labels, Named: n.Kind == "host" && n.Label != n.IP+"\n"+n.IP}
		a := acc[c]
		if a == nil {
			a = &clusterAcc{}
			acc[c] = a
		}
		a.add(pts[i], n.High > 0)
	}
	ov.Clusters = clusters(acc, len(g.nodes))
	return ov
}

// clusterAcc cộng dồn toạ độ một cụm.
type clusterAcc struct {
	pts   []Point
	high  int
	sumX  float64
	sumY  float64
	count int
}

// add thêm một điểm vào cụm.
func (a *clusterAcc) add(p Point, high bool) {
	a.pts = append(a.pts, p)
	a.sumX += p.X
	a.sumY += p.Y
	a.count++
	if high {
		a.high++
	}
}

// clusters tính tâm và bán kính từng cụm, sắp theo tên.
func clusters(acc map[string]*clusterAcc, total int) []Cluster {
	names := make([]string, 0, len(acc))
	for n := range acc {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Cluster, 0, len(names))
	for _, n := range names {
		a := acc[n]
		cx, cy := a.sumX/float64(a.count), a.sumY/float64(a.count)
		var r float64
		for _, p := range a.pts {
			r = math.Max(r, math.Hypot(p.X-cx, p.Y-cy))
		}
		out = append(out, Cluster{Name: n, CX: round(cx), CY: round(cy), R: round(r + 1), Count: a.count, HighCount: a.high, TotalNodes: total})
	}
	return out
}
