package graph

import (
	"context"

	"itablev2/engine/internal/web/webcore"
)

// loadLayout đọc toạ độ đã lưu của đợt (node_id → Point).
func (s *Store) loadLayout(ctx context.Context, batch string) (map[string]Point, error) {
	rows, err := s.Core.Pool.Query(ctx, `SELECT node_id, x, y FROM graph_layout WHERE batch_id=$1`, batch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Point{}
	for rows.Next() {
		var id string
		var x, y float32
		if err := rows.Scan(&id, &x, &y); err != nil {
			return nil, err
		}
		out[id] = Point{float64(x), float64(y)}
	}
	return out, rows.Err()
}

// saveLayout thay toàn bộ toạ độ của đợt trong một giao dịch.
func (s *Store) saveLayout(ctx context.Context, batch string, g *graphData, pts []Point) error {
	ids, xs, ys, cl := make([]string, len(g.nodes)), make([]float64, len(g.nodes)), make([]float64, len(g.nodes)), make([]string, len(g.nodes))
	for i, n := range g.nodes {
		ids[i], xs[i], ys[i], cl[i] = n.ID, pts[i].X, pts[i].Y, clusterOf(n)
	}
	tx, err := s.Core.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM graph_layout WHERE batch_id=$1`, batch); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO graph_layout(batch_id,node_id,x,y,cluster)
		SELECT $1, n, x, y, c FROM unnest($2::text[], $3::float8[], $4::float8[], $5::text[]) AS t(n,x,y,c)`, batch, ids, xs, ys, cl); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Overview trả toàn cảnh của đợt; tính và lưu bố cục nếu chưa có hoặc không còn khớp tập nút.
func (s *Store) Overview(ctx context.Context, b webcore.Batch) (*Overview, error) {
	g, err := s.build(ctx, b)
	if err != nil {
		return nil, err
	}
	saved, err := s.loadLayout(ctx, b.ID)
	if err != nil {
		return nil, err
	}
	pts, ok := fromSaved(g, saved)
	if !ok {
		return s.relayout(ctx, b, g)
	}
	return assemble(g, pts), nil
}

// fromSaved ghép toạ độ đã lưu theo thứ tự nút; ok=false nếu thiếu nút nào.
func fromSaved(g *graphData, saved map[string]Point) ([]Point, bool) {
	pts := make([]Point, len(g.nodes))
	for i, n := range g.nodes {
		p, found := saved[n.ID]
		if !found {
			return nil, false
		}
		pts[i] = p
	}
	return pts, len(saved) == len(g.nodes)
}

// Relayout tính lại bố cục của đợt và lưu.
func (s *Store) Relayout(ctx context.Context, b webcore.Batch) (*Overview, error) {
	g, err := s.build(ctx, b)
	if err != nil {
		return nil, err
	}
	return s.relayout(ctx, b, g)
}

// relayout chạy ForceAtlas2 trên g, lưu rồi trả Overview.
func (s *Store) relayout(ctx context.Context, b webcore.Batch, g *graphData) (*Overview, error) {
	pts := Compute(len(g.nodes), g.links, seedFor(b.ID))
	if err := s.saveLayout(ctx, b.ID, g, pts); err != nil {
		return nil, err
	}
	return assemble(g, pts), nil
}
