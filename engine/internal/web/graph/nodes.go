package graph

import (
	"fmt"
	"sort"
	"strings"

	"itablev2/engine/internal/web/webcore"
)

// maxNodes là trần số nút một lần vẽ (D-211).
const maxNodes = 2000

// Node là nút trả cho frontend (lân cận).
type Node struct {
	ID     string   `json:"id"`
	Label  string   `json:"label"`
	Kind   string   `json:"kind"`
	IP     string   `json:"ip"`
	High   int      `json:"high"`
	Med    int      `json:"med"`
	Rules  int      `json:"rules"`
	Data   string   `json:"data"`
	Labels []string `json:"labels"`
}

// Edge là cạnh trả cho frontend (lân cận).
type Edge struct {
	ID            string  `json:"id"`
	Source        string  `json:"source"`
	Target        string  `json:"target"`
	Label         string  `json:"label"`
	NAT           bool    `json:"nat"`
	RuleFP        *string `json:"rule_fp"`
	Effectiveness string  `json:"effectiveness"`
	Severity      *string `json:"severity"`
}

// endpoint là một đầu cạnh: nút host (ServerID>0) hoặc nút dải mạng.
type endpoint struct {
	ID       string
	Label    string // chỉ cho nút dải
	ServerID int64
}

// classify đổi danh sách CIDR nguồn thành một đầu cạnh; isHost tra IP đơn → server_id (0 nếu không phải host trong đợt).
func classify(srcs []string, neg bool, isHost func(ip string) int64) endpoint {
	if len(srcs) == 1 && !neg {
		if ip, single := splitCIDR(srcs[0]); single {
			if id := isHost(ip); id > 0 {
				return endpoint{ID: ip, ServerID: id}
			}
		}
	}
	id := "ANY"
	if len(srcs) > 0 {
		id = srcs[0]
	}
	if len(srcs) > 1 {
		id = fmt.Sprintf("%s+%d", srcs[0], len(srcs)-1)
	}
	if neg {
		id = "!" + id
	}
	return endpoint{ID: id, Label: "Dải mạng\n" + id}
}

// rangeNode dựng nút dải mạng.
func rangeNode(e endpoint) Node {
	return Node{ID: e.ID, Label: e.Label, Kind: "range", IP: e.ID, Data: "full", Labels: []string{"CIDR"}}
}

// hostNode dựng nút host từ HostObj.
func hostNode(h webcore.HostObj) Node {
	labels := h.Labels
	if labels == nil {
		labels = []string{}
	}
	return Node{ID: h.IP, Label: h.Host + "\n" + h.IP, Kind: "host", IP: h.IP, High: h.Critical + h.High, Med: h.Med,
		Rules: h.Rules, Data: h.Data, Labels: labels}
}

// edgeObj dựng cạnh từ dòng engine, đầu nguồn/đích và bảng severity.
func edgeObj(r edgeRow, src endpoint, tgtID string, sev map[string]int) Edge {
	proto := r.Proto
	if proto == "" {
		proto = "any"
	}
	e := Edge{ID: fmt.Sprintf("%s:%d", r.Key, r.ServerID), Source: src.ID, Target: tgtID,
		Label: proto + "/" + portLabel(r.Dport), NAT: r.Kind == "publish", Effectiveness: "ALLOW"}
	if r.Eff != "effective" {
		e.Effectiveness = "PARTIAL"
	}
	if r.RuleFP != "" {
		fp := r.RuleFP
		e.RuleFP = &fp
		if rank := sev[sevKey(r.ServerID, r.RuleFP)]; rank > 0 {
			t := webcore.Title(rankName(rank))
			e.Severity = &t
		}
	}
	return e
}

// rankName đổi rank về tên severity thường.
func rankName(rank int) string {
	for k, v := range webcore.SeverityRank {
		if v == rank {
			return k
		}
	}
	return ""
}

// isHighEdge cho biết cạnh có severity High trở lên.
func isHighEdge(e Edge) bool {
	return e.Severity != nil && (*e.Severity == "High" || *e.Severity == "Critical")
}

// srcIPs trả các IP đơn trong nguồn của các cạnh (đã sắp xếp, không trùng) để tra host.
func srcIPs(rows []edgeRow) []string {
	set := map[string]bool{}
	for _, r := range rows {
		if len(r.Srcs) == 1 && !r.SrcNeg {
			if ip, single := splitCIDR(r.Srcs[0]); single {
				set[ip] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for ip := range set {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// clusterOf trả cụm (nhãn vùng chính) của nút.
func clusterOf(n Node) string {
	if n.Kind == "range" {
		return "Dải mạng"
	}
	if len(n.Labels) > 0 && strings.TrimSpace(n.Labels[0]) != "" {
		return n.Labels[0]
	}
	return "Khác"
}
