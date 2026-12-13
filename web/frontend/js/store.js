/* ==========================================================================
   store.js — lớp dữ liệu của frontend (D-253): gọi API qua window.FWA_API và
   đổi phản hồi sang hình dạng mà giao diện prototype test3.1 đang dùng.
   Mapper: hàm thuần, không gọi mạng (test bằng Node). DataService: gọi API.
   ========================================================================== */
(function (root) {
  'use strict';

  const SEV_LIST = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const BAND_COLORS = { Critical: '#9F1239', High: '#E11D48', Medium: '#D97706', Low: '#2563EB' };
  const MAX_ROWS = 1000; // trần số dòng tải về một danh sách (hosts, findings...)

  // toList ép giá trị bất kỳ về mảng (null/undefined → []).
  const toList = (v) => (Array.isArray(v) ? v : []);

  // fmtNum định dạng số theo kiểu Việt Nam (1.234.567).
  const fmtNum = (n) => (typeof n === 'number' ? n.toLocaleString('vi-VN') : String(n == null ? 0 : n));

  /* Mapper: đổi object của API sang hình dạng giao diện. */
  class Mapper {
    // coverage đổi mức đầy đủ dữ liệu (full/partial/absent) sang nhãn OK/PARTIAL/ERROR của StatusPill.
    static coverage(data) {
      if (data === 'full') return 'OK';
      if (data === 'partial') return 'PARTIAL';
      return 'ERROR';
    }

    // host đổi HostObj sang dòng host; "high" gồm cả Critical (D-207), nhãn đầu tiên làm cluster.
    static host(h) {
      const labels = toList(h.labels);
      return {
        name: h.host, ip: h.ip, cluster: labels[0] || '—', role: labels.slice(1).join(', ') || '—', labels,
        critical: h.critical, high: h.critical + h.high, med: h.med, rules: h.rules,
        score: h.score, band: h.band, status: Mapper.coverage(h.data), data: h.data,
        age: h.snapshot_at || '—', reanalyzedAt: h.reanalyzed_at, reanalyzing: !!h.reanalyzing
      };
    }

    // finding đổi FindingObj sang dòng finding của Split View.
    static finding(f) {
      const ev = toList(f.evidence);
      return {
        id: f.key, sev: f.severity, code: f.policy, group: f.group, host: f.ip, hostName: f.host,
        subjId: f.subject, why: f.title, lifecycle: f.lifecycle, openBatches: f.open_batches,
        nat: ev.some((e) => /nat/i.test(String(e.role) + String(e.label))),
        rule: f.rule_fp || '', shadower: f.shadower_fp || '', whitelisted: !!f.whitelisted, pastNote: f.past_note || '',
        evidence: ev, secondary: toList(f.secondary), history: f.history || { cells: [], events: [] }
      };
    }

    // anomalies đổi phản hồi by-shadower sang danh sách phẳng (finding che rule + chain không tới được).
    static anomalies(resp) {
      const out = [];
      toList(resp && resp.groups).forEach((g) => toList(g.findings).forEach((f) => out.push({
        id: f.key, kind: f.policy, sev: f.severity, host: g.host, rule: f.subject, rel: g.chain + ': ' + g.raw,
        hook: g.chain, sug: f.title, shadowerFp: g.shadower_fp
      })));
      toList(resp && resp.unreachable_chains).forEach((c, i) => out.push({
        id: 'UC-' + i, kind: 'UNREACHABLE', sev: 'Low', host: c.host, rule: c.table_chain, rel: c.rules_count + ' rule',
        hook: '—', sug: c.note, shadowerFp: ''
      }));
      return out;
    }

    // exception đổi ngoại lệ (whitelist) sang dòng bảng; "on" = chưa thu hồi.
    static exception(e) {
      return {
        id: e.id, scope: e.host || 'Toàn hệ thống', code: e.policy, range: e.reason, by: e.created_by,
        at: e.expires_at, on: !e.revoked_at, revokedBy: e.revoked_by, keys: toList(e.finding_keys)
      };
    }

    // rule đổi RuleObj sang dòng rule (cả bảng Rules, Tìm rule và Chi tiết rule).
    static rule(r) {
      const keys = toList(r.findings).map((x) => (typeof x === 'string' ? x : x && x.key)).filter(Boolean);
      return {
        id: r.fp, fp: r.fp, host: r.host, table: r.table, chain: r.chain, pos: r.pos, raw: r.raw, understood: r.understood,
        act: r.action, risk: r.severity || null, code: r.policy || null, packets: r.packets, bytes: r.bytes,
        pk: fmtNum(r.packets), ports: toList(r.ports), src: r.src, dst: r.dst, proto: r.proto, origin: r.origin,
        group: r.group || '', shadowedBy: toList(r.shadowed_by), jumpPath: toList(r.jump_path),
        disablesCount: r.disables_count || 0, disablesRules: toList(r.disables_rules), findingKeys: keys,
        history: toList(r.history), snapshot: r.snapshot || '', title: r.title || (r.table + ':' + r.chain + '#' + r.pos),
        anom: toList(r.shadowed_by).length ? 'SHADOWED' : null
      };
    }

    // searchRow đổi một dòng rules/search sang dòng bảng Tìm rule.
    static searchRow(r) {
      const parts = String(r.table_chain || ':').split(':');
      return {
        id: r.fingerprint, fp: r.fingerprint, host: r.host, table: parts[0], chain: parts.slice(1).join(':'), raw: r.raw,
        act: r.action, risk: r.severity || null, code: r.policy || null, pk: fmtNum(r.packets)
      };
    }

    // user đổi UserObj sang dòng bảng người dùng.
    static user(u) {
      return {
        id: u.id, u: u.username, n: u.full_name || u.username, role: u.role, last: u.last_login || 'Chưa đăng nhập',
        lock: u.locked_minutes > 0 || u.status === 'locked', disabled: !!u.disabled, status: u.status, mustChange: !!u.must_change
      };
    }

    // batchFile đổi file của đợt sang dòng job nạp dữ liệu.
    static batchFile(f) {
      return {
        id: f.id, source: f.server, status: String(f.status || '').toUpperCase(), attempts: f.attempts,
        errorType: f.error_type || '', lastError: f.last_error || '', requeueable: !!f.requeueable
      };
    }

    // alert đổi sự kiện vận hành sang dòng cảnh báo.
    static alert(e) {
      return { id: e.id, sev: e.level, msg: e.message, time: e.at, ack: !!e.ack_at, ackBy: e.ack_by || '' };
    }

    // graph đổi phản hồi neighborhood sang nút (hình dạng host) và cạnh cho CytoGraph.
    static graph(resp) {
      const nodes = toList(resp && resp.nodes).map((n) => {
        const labels = toList(n.labels);
        return {
          name: String(n.label || n.id).split('\n')[0], ip: n.id, kind: n.kind, role: n.kind === 'range' ? 'dải mạng' : labels.join(', ') || '—',
          high: n.high || 0, med: n.med || 0, rules: n.rules || 0, status: Mapper.coverage(n.data)
        };
      });
      const edges = toList(resp && resp.edges).map((e) => ({
        id: e.id, source: e.source, target: e.target, label: e.label, risk: e.severity || 'Info', nat: !!e.nat,
        ruleFp: e.rule_fp || '', effectiveness: e.effectiveness
      }));
      return { nodes, edges, truncated: !!(resp && resp.truncated) };
    }

    // trace đổi phản hồi /api/trace sang cấu trúc hiển thị (single: steps; multi: rows).
    static trace(resp) {
      return {
        mode: resp.mode, host: resp.host || '', ip: resp.ip || '', verdict: resp.verdict || '', nat: resp.nat || null,
        cert: resp.confidence || '', reasons: toList(resp.reasons),
        path: toList(resp.steps).map((s) => [s.chain, s.action, s.raw, s.fingerprint]),
        onHost: resp.on_host || null, rows: toList(resp.rows), params: resp.query_params || {}
      };
    }

    // dashboard dựng thẻ KPI, phân bổ hạng điểm và xu hướng từ summary của đợt.
    static dashboard(s) {
      const trend = toList(s.trend);
      const spark = (k) => trend.map((t) => t[k]);
      const n = s.notices || {};
      const hostCount = s.batch ? s.batch.host_count : 0;
      const highHosts = (s.cards.critical || 0) + (s.cards.high || 0);
      const bands = s.score_bands || {};
      return {
        batch: s.batch, notices: n,
        cards: [
          { id: 'hosts', label: 'Host trong đợt', value: hostCount, delta: n.absent ? n.absent + ' host vắng snapshot' : 'đủ snapshot', hint: 'Mở danh sách host', tone: n.absent ? 'med' : 'ok', spark: [hostCount], route: 'hosts' },
          { id: 'high', label: 'Host hạng High/Critical', value: highHosts, delta: (s.cards.critical || 0) + ' Critical', hint: 'Lọc finding mức cao', tone: 'high', spark: spark('high_hosts'), route: 'findings' },
          { id: 'wl', label: 'Finding đã whitelist', value: s.cards.whitelisted || 0, delta: (n.exceptions_expiring_14d || 0) + ' sắp hết hạn (14 ngày)', hint: 'Mở danh sách whitelist', tone: 'low', spark: [s.cards.whitelisted || 0], route: 'whitelist' },
          { id: 'partial', label: 'Snapshot PARTIAL / lỗi', value: (n.partial || 0) + (n.collection_failed || 0), delta: (n.collection_failed || 0) + ' lỗi thu thập', hint: 'Kiểm tra pipeline nạp snapshot', tone: 'med', spark: [n.partial || 0], route: 'ingest' }
        ],
        segments: ['Critical', 'High', 'Medium', 'Low'].map((b) => ({
          label: b, value: bands[b.toLowerCase()] || 0, color: BAND_COLORS[b], desc: 'Số host hạng ' + b + ' trong đợt'
        })),
        trend: { dates: trend.map((t) => t.batch), high: spark('high_hosts'), critical: spark('critical_hosts') },
        topHosts: toList(s.top_hosts).map(Mapper.host)
      };
    }

    // chainTree gom rule của host thành cây bảng → chain (kèm số rule) cho cột "Cây Chain".
    static chainTree(rules, unreachable) {
      const bad = new Set(toList(unreachable));
      const tables = {};
      rules.forEach((r) => {
        tables[r.table] = tables[r.table] || {};
        tables[r.table][r.chain] = (tables[r.table][r.chain] || 0) + 1;
      });
      const tbs = Object.keys(tables).sort().map((t) => ({
        name: t, chains: Object.keys(tables[t]).sort().map((c) => ({ name: c, count: tables[t][c], reachable: !bad.has(t + ':' + c) }))
      }));
      return [{ fam: 'ipv4', tables: tbs }];
    }

    // codeBreakdown đếm finding theo policy, giảm dần, lấy tối đa "limit" dòng.
    static codeBreakdown(findings, limit) {
      const m = {};
      findings.forEach((f) => { m[f.code] = (m[f.code] || 0) + 1; });
      const total = findings.length || 1;
      return Object.keys(m).map((k) => ({ code: k, count: m[k], pct: Math.round((m[k] * 100) / total) }))
        .sort((a, b) => b.count - a.count).slice(0, limit || 8);
    }

    // cloneContent sao chép sâu nội dung cấu hình rủi ro để sửa trong form.
    static cloneContent(c) { return JSON.parse(JSON.stringify(c || {})); }
  }

  /* DataService: gọi API (qua FWA_API.request) và trả dữ liệu đã đổi hình. */
  class DataService {
    // constructor nhận đối tượng api có request(method, path, opts).
    constructor(api) { this.api = api; }

    // get/post/put là lối tắt cho request.
    get(path, query) { return this.api.request('GET', path, { query }); }
    post(path, body) { return this.api.request('POST', path, { body }); }
    put(path, body) { return this.api.request('PUT', path, { body }); }
    patch(path, body) { return this.api.request('PATCH', path, { body }); }

    // fetchAll tải mọi trang (page_size 200) tới trần MAX_ROWS; trả {items, total, truncated}.
    async fetchAll(path, query) {
      const items = [];
      let total = 0;
      for (let page = 1; ; page++) {
        const r = await this.get(path, Object.assign({}, query, { page, page_size: 200 }));
        total = r.total;
        items.push(...toList(r.items));
        if (!toList(r.items).length || items.length >= total || items.length >= MAX_ROWS) break;
      }
      return { items, total, truncated: total > items.length };
    }

    // ---- Phiên ----
    async login(username, password) { return this.post('/api/login', { username, password }); }
    async logout() { return this.post('/api/logout'); }
    async me() { return this.get('/api/me'); }
    async changePassword(oldPassword, newPassword) { return this.post('/api/me/password', { old_password: oldPassword, new_password: newPassword }); }

    // ---- Đợt, tổng quan, host ----
    batches() { return this.get('/api/batches'); }
    async dashboard(batchId) { return Mapper.dashboard(await this.get('/api/batches/' + encodeURIComponent(batchId) + '/summary')); }
    async hosts(batch) {
      const r = await this.fetchAll('/api/hosts', { batch });
      return { items: r.items.map(Mapper.host), total: r.total, truncated: r.truncated };
    }
    async host(name, batch) { return Mapper.host(await this.get('/api/hosts/' + encodeURIComponent(name), { batch })); }
    async hostBlocks(name, tab, batch) { return toList((await this.get('/api/hosts/' + encodeURIComponent(name) + '/tab/' + tab, { batch })).blocks); }
    async hostRules(name, batch) { return toList((await this.get('/api/hosts/' + encodeURIComponent(name) + '/tab/rules', { batch })).rules).map(Mapper.rule); }
    async rule(name, fp, batch) { return Mapper.rule(await this.get('/api/hosts/' + encodeURIComponent(name) + '/rules/' + encodeURIComponent(fp), { batch })); }
    hostDiff(name, from, to, batch) { return this.get('/api/hosts/' + encodeURIComponent(name) + '/diff', { from, to, batch }); }
    async reveal(name, table, key, batch) { return (await this.api.request('POST', '/api/hosts/' + encodeURIComponent(name) + '/reveal', { body: { table, key }, query: { batch } })).value; }
    reanalyze(hosts, batch) { return this.post('/api/hosts/reanalyze', { hosts, batch }); }

    // ---- Finding, anomaly, whitelist ----
    async findings(batch) {
      const r = await this.fetchAll('/api/findings', { batch });
      return { items: r.items.map(Mapper.finding), total: r.total, truncated: r.truncated };
    }
    async anomalies(batch) { return Mapper.anomalies(await this.get('/api/anomalies/by-shadower', { batch })); }
    async exceptions() { return (await this.fetchAll('/api/exceptions', {})).items.map(Mapper.exception); }
    createException(keys, reason, expiresAt) { return this.post('/api/exceptions', { finding_keys: keys, reason, expires_at: expiresAt }); }
    revokeException(id) { return this.post('/api/exceptions/' + encodeURIComponent(id) + '/revoke'); }

    // ---- Tìm rule, trace, graph ----
    async searchRules(q, page, batch) {
      const r = await this.get('/api/rules/search', { q, page, batch });
      return { items: toList(r.items).map(Mapper.searchRow), total: r.total, page: r.page, pageSize: r.page_size, chart: toList(r.chart) };
    }
    async trace(q) { return Mapper.trace(await this.post('/api/trace', { q })); }
    async neighborhood(host, depth, onlyHigh, onlyNat, batch) {
      return Mapper.graph(await this.get('/api/graph/neighborhood', { host, depth, only_high: onlyHigh ? 'true' : '', only_nat: onlyNat ? 'true' : '', batch }));
    }

    // ---- Nạp dữ liệu ----
    upload(files) {
      const form = new FormData();
      Array.from(files).forEach((f) => form.append('files', f, f.name));
      return this.api.request('POST', '/api/uploads', { form });
    }
    async batchFiles(batchId) {
      const r = await this.fetchAll('/api/batches/' + encodeURIComponent(batchId) + '/files', {});
      return r.items.map(Mapper.batchFile);
    }
    requeue(batchId, fileIds) { return this.post('/api/batches/' + encodeURIComponent(batchId) + '/requeue', { file_ids: fileIds }); }
    forceClose(batchId) { return this.post('/api/batches/' + encodeURIComponent(batchId) + '/force-close'); }
    async collectScript(ips) { return (await this.post('/api/collect-script', { ips })).script; }

    // ---- Vận hành, cấu hình rủi ro ----
    async opsEvents() { return (await this.fetchAll('/api/ops/events', {})).items.map(Mapper.alert); }
    opsStatus() { return this.get('/api/ops/status'); }
    async ackEvent(id) { return Mapper.alert((await this.post('/api/ops/events/' + encodeURIComponent(id) + '/ack')).event); }
    cleanupToggle(enabled) { return this.post('/api/ops/cleanup-toggle', { enabled }); }
    riskConfig() { return this.get('/api/risk-config'); }
    saveRiskDraft(content) { return this.put('/api/risk-config/draft', { content }); }
    applyRiskConfig() { return this.post('/api/risk-config/apply'); }

    // ---- Người dùng, audit ----
    async users() { return toList(await this.get('/api/users')).map(Mapper.user); }
    createUser(username, fullName, role) { return this.post('/api/users', { username, full_name: fullName, role }); }
    updateUser(id, patch) { return this.patch('/api/users/' + encodeURIComponent(id), patch); }
    resetPassword(id) { return this.post('/api/users/' + encodeURIComponent(id) + '/reset-password'); }
    unlockUser(id) { return this.post('/api/users/' + encodeURIComponent(id) + '/unlock'); }
    audit(filter, page) { return this.get('/api/audit', Object.assign({ page, page_size: 15 }, filter)); }
    exportAudit(filter) { return this.post('/api/audit/export', filter); }
  }

  const api = { Mapper, DataService, SEV_LIST, MAX_ROWS, toList };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.FWA_STORE = api;
})(typeof window !== 'undefined' ? window : globalThis);
