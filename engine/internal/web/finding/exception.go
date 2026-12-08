package finding

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// exceptionItem là một ngoại lệ (gồm nhiều finding tạo cùng lúc).
type exceptionItem struct {
	ID             string   `json:"id"`
	FindingKeys    []string `json:"finding_keys"`
	Host           string   `json:"host"`
	Policy         string   `json:"policy"`
	Reason         string   `json:"reason"`
	CreatedBy      string   `json:"created_by"`
	ValidFromBatch string   `json:"valid_from_batch"`
	ExpiresAt      string   `json:"expires_at"`
	RevokedAt      *string  `json:"revoked_at"`
	RevokedBy      *string  `json:"revoked_by"`
}

// listExceptions xử lý GET /api/exceptions: gộp các dòng tạo cùng lúc (created_at, người, lý do, hạn) thành một ngoại lệ.
func (h *Handler) listExceptions(w http.ResponseWriter, r *http.Request) {
	pg := server.ParsePage(r, 20)
	var total int
	base := `FROM finding_exception e GROUP BY e.created_at, e.created_by, e.reason, e.expires_at`
	if err := h.Core.Pool.QueryRow(r.Context(), `SELECT count(*) FROM (SELECT 1 `+base+`) x`).Scan(&total); err != nil {
		webcore.Internal(w, err)
		return
	}
	rows, err := h.Core.Pool.Query(r.Context(), `SELECT min(e.exception_id), array_agg(e.finding_key ORDER BY e.exception_id),
		string_agg(DISTINCT coalesce(nullif(s.dcim_name,''), host(s.ip)), ', '), string_agg(DISTINCT coalesce(e.policy_code,''), ', '),
		e.reason, coalesce(u.username,''), coalesce(min(e.valid_from_batch),''), e.expires_at, max(e.revoked_at), max(ru.username)
		FROM finding_exception e JOIN server s USING (server_id) LEFT JOIN web_user u ON u.user_id=e.created_by
		LEFT JOIN web_user ru ON ru.user_id=e.revoked_by
		GROUP BY e.created_at, e.created_by, u.username, e.reason, e.expires_at ORDER BY min(e.exception_id) DESC LIMIT $1 OFFSET $2`, pg.Size, pg.Offset())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	defer rows.Close()
	items := []exceptionItem{}
	for rows.Next() {
		var it exceptionItem
		var id int64
		var exp time.Time
		var rev *time.Time
		if err := rows.Scan(&id, &it.FindingKeys, &it.Host, &it.Policy, &it.Reason, &it.CreatedBy, &it.ValidFromBatch, &exp, &rev, &it.RevokedBy); err != nil {
			webcore.Internal(w, err)
			return
		}
		it.ID, it.ExpiresAt, it.RevokedAt = fmt.Sprintf("EX-%d", id), exp.Format("2006-01-02"), server.DisplayTimePtr(rev)
		items = append(items, it)
	}
	server.WriteJSON(w, 200, server.NewPaged(items, total, pg))
}

// createBody là thân POST /api/exceptions.
type createBody struct {
	FindingKeys []string `json:"finding_keys"`
	Reason      string   `json:"reason"`
	ExpiresAt   string   `json:"expires_at"`
}

// createException xử lý POST /api/exceptions (admin).
func (h *Handler) createException(w http.ResponseWriter, r *http.Request) {
	var b createBody
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	now := h.now(r)
	exp, ok := validateException(w, b, now)
	if !ok {
		return
	}
	latest, err := h.Core.Resolve(r.Context(), "")
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	servers, bad, err := h.resolveKeys(r, latest, b.FindingKeys)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	if bad != "" {
		server.WriteError(w, 400, "validation_error", "Không tìm thấy finding: "+bad, server.WithField("finding_keys"))
		return
	}
	id, err := h.insertException(r, b, exp, servers, latest.ID, now)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.AuditFrom(r.Context()).Object = fmt.Sprintf("EX-%d (%s)", id, strings.Join(b.FindingKeys, ","))
	server.WriteJSON(w, 200, map[string]string{"id": fmt.Sprintf("EX-%d", id)})
}

// now trả thời điểm hiện tại theo đồng hồ của server.
func (h *Handler) now(r *http.Request) time.Time {
	if h.Clock != nil {
		return h.Clock()
	}
	return time.Now()
}

// validateException kiểm tra trường bắt buộc, định dạng ngày, quá khứ và trần 2 năm (D-109).
func validateException(w http.ResponseWriter, b createBody, now time.Time) (time.Time, bool) {
	if len(b.FindingKeys) == 0 || strings.TrimSpace(b.Reason) == "" || strings.TrimSpace(b.ExpiresAt) == "" {
		server.WriteError(w, 400, "validation_error", "Vui lòng nhập đầy đủ finding, lý do và ngày hết hạn.")
		return time.Time{}, false
	}
	exp, err := time.Parse("2006-01-02", b.ExpiresAt)
	today := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	switch {
	case err != nil:
		server.WriteError(w, 400, "validation_error", "Ngày hết hạn phải có dạng YYYY-MM-DD.", server.WithField("expires_at"))
	case exp.Before(today):
		server.WriteError(w, 400, "validation_error", "Ngày hết hạn không được ở quá khứ.", server.WithField("expires_at"))
	case exp.After(today.AddDate(2, 0, 0)):
		server.WriteError(w, 400, "max_2_years", "Ngoại lệ chỉ có hiệu lực tối đa 2 năm.", server.WithField("expires_at"))
	default:
		return exp, true
	}
	return time.Time{}, false
}

// resolveKeys ánh xạ từng finding_key sang server_id (trong đợt mới nhất); trả key không tìm thấy.
func (h *Handler) resolveKeys(r *http.Request, b webcore.Batch, keys []string) (map[string]int64, string, error) {
	out := map[string]int64{}
	for _, k := range keys {
		var sid int64
		err := webcore.OneRow(r.Context(), h.Core.Pool, `SELECT server_id FROM batch_open_finding WHERE batch_id=$1 AND finding_key=$2 LIMIT 1`, []any{b.ID, k}, &sid)
		if errors.Is(err, webcore.ErrNotFound) {
			return nil, k, nil
		}
		if err != nil {
			return nil, "", err
		}
		out[k] = sid
	}
	return out, "", nil
}

// insertException ghi một dòng cho mỗi finding trong một giao dịch (cùng created_at) và trả id nhỏ nhất.
func (h *Handler) insertException(r *http.Request, b createBody, exp time.Time, servers map[string]int64, batch string, now time.Time) (int64, error) {
	tx, err := h.Core.Pool.Begin(r.Context())
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(r.Context())
	uid := server.CurrentUser(r.Context()).ID
	var first int64
	for _, k := range b.FindingKeys {
		var id int64
		err := tx.QueryRow(r.Context(), `INSERT INTO finding_exception(server_id,finding_key,policy_code,reason,created_by,created_at,valid_from_batch,expires_at)
			VALUES ($1,$2,(SELECT policy_code FROM finding_state WHERE server_id=$1 AND finding_key=$2),$3,$4,$5,$6,$7) RETURNING exception_id`,
			servers[k], k, strings.TrimSpace(b.Reason), uid, now, batch, exp).Scan(&id)
		if err != nil {
			return 0, err
		}
		if first == 0 {
			first = id
		}
	}
	return first, tx.Commit(r.Context())
}

// revokeException xử lý POST /api/exceptions/{id}/revoke: thu hồi cả nhóm cùng lúc tạo.
func (h *Handler) revokeException(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(strings.TrimPrefix(r.PathValue("id"), "EX-"), 10, 64)
	if err != nil || !strings.HasPrefix(r.PathValue("id"), "EX-") {
		server.WriteError(w, 404, "not_found", "Không tìm thấy ngoại lệ.")
		return
	}
	var revoked *time.Time
	err = webcore.OneRow(r.Context(), h.Core.Pool, `SELECT revoked_at FROM finding_exception WHERE exception_id=$1`, []any{n}, &revoked)
	if errors.Is(err, webcore.ErrNotFound) {
		server.WriteError(w, 404, "not_found", "Không tìm thấy ngoại lệ.")
		return
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	if revoked != nil {
		server.WriteError(w, 409, "already_revoked", "Ngoại lệ đã được thu hồi trước đó.")
		return
	}
	_, err = h.Core.Pool.Exec(r.Context(), `UPDATE finding_exception SET revoked_at=$2, revoked_by=$3
		WHERE revoked_at IS NULL AND (created_at, created_by, reason, expires_at) = (SELECT created_at, created_by, reason, expires_at FROM finding_exception WHERE exception_id=$1)`,
		n, h.now(r), server.CurrentUser(r.Context()).ID)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]bool{"ok": true})
}
