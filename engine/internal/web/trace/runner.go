package trace

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"itablev2/engine/internal/model"
	engtrace "itablev2/engine/internal/trace"
)

// run là kết quả trace của một target.
type run struct {
	T        target
	SnapID   int64
	SnapAt   time.Time
	Have     bool // có snapshot dùng được
	In       model.EngineInput
	Res      engtrace.Result
	Err      error
	IfaceIn  string
	IfaceOut string
	Local    bool // dst là địa chỉ của chính host
}

// snapshotFor chọn snapshot ok gần nhất không muộn hơn at cho từng server.
func (h *Handler) snapshotFor(ctx context.Context, ids []int64, at time.Time) (map[int64]run, error) {
	rows, err := h.Core.Pool.Query(ctx, `SELECT DISTINCT ON (server_id) server_id, snapshot_id, collected_at
		FROM snapshot WHERE server_id = ANY($1) AND status='ok' AND manifest_id IS NOT NULL AND collected_at <= $2
		ORDER BY server_id, collected_at DESC, snapshot_id DESC`, ids, at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]run{}
	for rows.Next() {
		var sid int64
		var r run
		if err := rows.Scan(&sid, &r.SnapID, &r.SnapAt); err != nil {
			return nil, err
		}
		r.Have = true
		out[sid] = r
	}
	return out, rows.Err()
}

// runAll trace mọi target (song song tối đa 8), giữ thứ tự đầu vào.
func (h *Handler) runAll(ctx context.Context, ts []target, p *params) []run {
	ids := make([]int64, len(ts))
	for i, t := range ts {
		ids[i] = t.ServerID
	}
	snaps, err := h.snapshotFor(ctx, ids, p.At)
	out := make([]run, len(ts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, t := range ts {
		r := snaps[t.ServerID]
		r.T = t
		if err != nil {
			r.Err = err
		}
		out[i] = r
		if !r.Have || err != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer func() { <-sem; wg.Done() }()
			out[i] = h.runOne(ctx, out[i], p)
		}(i)
	}
	wg.Wait()
	return out
}

// runOne nạp input và chạy trace cho một snapshot.
func (h *Handler) runOne(ctx context.Context, r run, p *params) run {
	in, err := h.Loader.Load(ctx, r.SnapID, emptyConfig())
	if err != nil {
		r.Err = err
		return r
	}
	r.In = in
	r.Local, r.IfaceIn, r.IfaceOut = ifaces(in, p)
	pkt := engtrace.Packet{Src: p.Src, Dst: p.Dst, Proto: p.Proto, Dport: &p.Dport, InIf: r.IfaceIn}
	r.Res, r.Err = h.Tracer(ctx, in, pkt)
	return r
}

// ifaces xác định dst có thuộc host không và interface vào/ra theo bảng route.
func ifaces(in model.EngineInput, p *params) (local bool, ifIn, ifOut string) {
	own := ownAddrs(in)
	srcLocal, dstLocal := own[p.Src], own[p.Dst]
	if !srcLocal {
		ifIn = devFor(in, p.Src)
	}
	if !dstLocal {
		ifOut = devFor(in, p.Dst)
	}
	return dstLocal, ifIn, ifOut
}

// ownAddrs liệt kê địa chỉ gắn trên các interface của host.
func ownAddrs(in model.EngineInput) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, ifc := range in.Context.Interfaces {
		for _, a := range ifc.Addrs {
			if pf, err := netip.ParsePrefix(a.Cidr); err == nil {
				m[pf.Addr().Unmap()] = true
			}
		}
	}
	return m
}

// devFor trả interface của route khớp dài nhất trong bảng main cho địa chỉ a ("" nếu không có).
func devFor(in model.EngineInput, a netip.Addr) string {
	best, bestBits := "", -1
	for _, r := range in.Context.Routes {
		if r.Table != "main" || r.Dev == nil {
			continue
		}
		bits, ok := routeBits(r, a)
		if ok && bits > bestBits {
			best, bestBits = *r.Dev, bits
		}
	}
	if best == "" {
		best = devByAddr(in, a)
	}
	return best
}

// routeBits trả độ dài tiền tố nếu route chứa a (default = 0).
func routeBits(r model.Route, a netip.Addr) (int, bool) {
	if r.Dst == nil || *r.Dst == "default" {
		return 0, a.Is4() == (r.Family == "ip")
	}
	pf, err := netip.ParsePrefix(*r.Dst)
	if err != nil || !pf.Contains(a) {
		return 0, false
	}
	return pf.Bits(), true
}

// devByAddr tìm interface có subnet chứa a.
func devByAddr(in model.EngineInput, a netip.Addr) string {
	for _, ifc := range in.Context.Interfaces {
		for _, ad := range ifc.Addrs {
			if pf, err := netip.ParsePrefix(ad.Cidr); err == nil && pf.Contains(a) {
				return ifc.Name
			}
		}
	}
	return ""
}

// errNoData là lý do khi không có snapshot.
var errNoData = errors.New("không còn dữ liệu")
