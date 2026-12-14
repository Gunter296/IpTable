package host

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// saigonLoc trả múi giờ hiển thị.
func saigonLoc() *time.Location { return server.Saigon() }

// Handler là nhóm API host.
type Handler struct {
	Core *webcore.Store
}

// Register đăng ký các endpoint host.
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core}
	v := server.Route{MinRole: server.RoleViewer}
	s.Handle("GET /api/hosts", v, h.list)
	s.Handle("GET /api/hosts/{h}", v, h.get)
	s.Handle("GET /api/hosts/{h}/tab/{tab}", v, h.tab)
	s.Handle("GET /api/hosts/{h}/diff", v, h.diff)
	s.Handle("POST /api/hosts/{h}/reveal", server.Route{MinRole: server.RoleOperator, Action: "reveal_secret"}, h.reveal)
}

// list xử lý GET /api/hosts.
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	pg := server.ParsePage(r, 10)
	q := r.URL.Query()
	f := webcore.HostFilter{Band: q.Get("band"), Group: q.Get("group"), Data: q.Get("data"), Q: strings.TrimSpace(q.Get("q")),
		Limit: pg.Size, Offset: pg.Offset(), OrderTop: true}
	items, total, err := h.Core.ListHosts(r.Context(), b, f)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, server.NewPaged(items, total, pg))
}

// hostOrNotFound tìm host theo path; ghi 404 nếu không có.
func (h *Handler) hostOrNotFound(w http.ResponseWriter, r *http.Request) (webcore.Batch, webcore.HostObj, bool) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return b, webcore.HostObj{}, false
	}
	ho, err := h.Core.GetHost(r.Context(), b, r.PathValue("h"))
	if errors.Is(err, webcore.ErrNotFound) {
		server.WriteError(w, 404, "not_found", "Không tìm thấy host.")
		return b, ho, false
	}
	if err != nil {
		webcore.Internal(w, err)
		return b, ho, false
	}
	return b, ho, true
}

// get xử lý GET /api/hosts/{h}.
func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	if _, ho, ok := h.hostOrNotFound(w, r); ok {
		server.WriteJSON(w, 200, ho)
	}
}

// tab xử lý GET /api/hosts/{h}/tab/{tab}.
func (h *Handler) tab(w http.ResponseWriter, r *http.Request) {
	b, ho, ok := h.hostOrNotFound(w, r)
	if !ok {
		return
	}
	tab := r.PathValue("tab")
	if !ValidTab(tab) {
		server.WriteError(w, 404, "not_found", "Không có tab: "+tab)
		return
	}
	snaps, err := Snapshots(r.Context(), h.Core, ho.ServerID)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	if tab == "snapshots" {
		server.WriteJSON(w, 200, map[string]any{"blocks": []Block{snapshotBlock(snaps)}})
		return
	}
	si, found := ForBatch(snaps, b)
	if !found {
		server.WriteJSON(w, 200, emptyTab(tab))
		return
	}
	h.writeTab(w, r, tab, b, ho, si)
}

// emptyTab là phản hồi khi host không có snapshot nào tới đợt.
func emptyTab(tab string) map[string]any {
	if tab == "rules" {
		return map[string]any{"rules": []any{}}
	}
	return map[string]any{"blocks": []Block{}}
}

// writeTab ghi nội dung tab rules hoặc các block.
func (h *Handler) writeTab(w http.ResponseWriter, r *http.Request, tab string, b webcore.Batch, ho webcore.HostObj, si SnapInfo) {
	if tab == "rules" {
		rules, err := h.Core.SnapshotRules(r.Context(), ho.Host, ho.ServerID, si.SnapshotID, si.CollectedAt)
		if err != nil {
			webcore.Internal(w, err)
			return
		}
		out := make([]map[string]any, 0, len(rules))
		for _, ru := range rules {
			out = append(out, ruleWithGroup(ru))
		}
		server.WriteJSON(w, 200, map[string]any{"rules": out})
		return
	}
	var blocks []Block
	var err error
	if tab == "overview" {
		blocks, err = overviewBlocks(r.Context(), h.Core, b, ho, si)
	} else {
		blocks, err = TabBlocks(r.Context(), h.Core, tab, ho.ServerID, si)
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	if blocks == nil {
		blocks = []Block{}
	}
	server.WriteJSON(w, 200, map[string]any{"blocks": blocks})
}

// diff xử lý GET /api/hosts/{h}/diff?from&to.
func (h *Handler) diff(w http.ResponseWriter, r *http.Request) {
	b, ho, ok := h.hostOrNotFound(w, r)
	if !ok {
		return
	}
	snaps, err := Snapshots(r.Context(), h.Core, ho.ServerID)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	from, to, okp := pickPair(snaps, b, r.URL.Query().Get("from"), r.URL.Query().Get("to"))
	if !okp {
		server.WriteError(w, 404, "not_found", "Không tìm thấy snapshot để so sánh.")
		return
	}
	res, err := Diff(r.Context(), h.Core, ho.Host, ho.ServerID, from, to)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, res)
}

// pickPair chọn cặp snapshot: tham số rõ ràng, hoặc mặc định (snapshot của đợt và snapshot liền trước).
func pickPair(snaps []SnapInfo, b webcore.Batch, fromID, toID string) (SnapInfo, SnapInfo, bool) {
	var to, from SnapInfo
	var ok bool
	if toID != "" {
		to, ok = find(snaps, toID)
	} else {
		to, ok = ForBatch(snaps, b)
	}
	if !ok {
		return from, to, false
	}
	if fromID != "" {
		from, ok = find(snaps, fromID)
		return from, to, ok
	}
	for _, s := range snaps { // mới nhất trước: lấy snapshot đầu tiên cũ hơn `to`
		if s.CollectedAt.Before(to.CollectedAt) {
			return s, to, true
		}
	}
	return to, to, true
}

// reveal xử lý POST /api/hosts/{h}/reveal {table,key}; kiểm tra khoá thuộc đúng host.
func (h *Handler) reveal(w http.ResponseWriter, r *http.Request) {
	var body struct{ Table, Key string }
	if !server.DecodeJSON(w, r, &body) {
		return
	}
	b, ho, ok := h.hostOrNotFound(w, r)
	_ = b
	if !ok {
		return
	}
	server.AuditFrom(r.Context()).Object = "host:" + ho.Host + "/" + body.Key
	id, okk := strings.CutPrefix(body.Key, "ssh_key:")
	rowID, perr := strconv.ParseInt(id, 10, 64)
	if body.Table != "access_secrets" || !okk || perr != nil {
		server.WriteError(w, 400, "validation_error", "Khoá secret không hợp lệ.", server.WithField("key"))
		return
	}
	var v string
	err := webcore.OneRow(r.Context(), h.Core.Pool, `SELECT fingerprint FROM ssh_key WHERE row_id=$1 AND server_id=$2`, []any{rowID, ho.ServerID}, &v)
	if errors.Is(err, webcore.ErrNotFound) {
		server.WriteError(w, 404, "not_found", "Không tìm thấy secret.")
		return
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]string{"value": v})
}

// ruleWithGroup đổi RuleObj thành map JSON kèm "group".
func ruleWithGroup(r *webcore.RuleObj) map[string]any {
	return map[string]any{"fp": r.FP, "host": r.Host, "table": r.Table, "chain": r.Chain, "pos": r.Pos, "raw": r.Raw,
		"understood": r.Understood, "action": r.Action, "severity": r.Severity, "policy": r.Policy, "packets": r.Packets,
		"bytes": r.Bytes, "ports": r.Ports, "src": r.Src, "dst": r.Dst, "proto": r.Proto, "origin": r.Origin,
		"disables_count": r.DisablesCount, "shadowed_by": r.ShadowedBy, "jump_path": r.JumpPath, "group": r.Group}
}
