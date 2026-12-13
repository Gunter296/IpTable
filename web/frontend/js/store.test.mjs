// Test Mapper và DataService của store.js bằng fixture hợp đồng: node --test web/frontend/js/store.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// Khoá có hậu tố "?" trong fixture là khoá tuỳ chọn; test dùng bản đã bỏ dấu "?".
const contract = JSON.parse(readFileSync(new URL('../../../engine/internal/web/contract/fixtures/contract.json', import.meta.url), 'utf8').replace(/"([a-z_]+)\?":/g, '"$1":'));
// plain đưa giá trị từ sandbox vm về object thường để so sánh sâu (khác realm).
const plain = (v) => JSON.parse(JSON.stringify(v));
// FakeFormData thay FormData của trình duyệt (Node trong sandbox không có sẵn).
class FakeFormData { constructor() { this.parts = []; } append(k, v, n) { this.parts.push([k, n]); } }
const win = {};
vm.runInContext(readFileSync(new URL('./store.js', import.meta.url), 'utf8'), vm.createContext({ window: win, console, FormData: FakeFormData }));
const { Mapper, DataService } = win.FWA_STORE;

test('host: high gồm Critical, nhãn đầu là cluster, data → status', () => {
  const h = Mapper.host(contract['GET /api/hosts'].items[0]);
  assert.equal(h.name, 'web-a');
  assert.equal(h.high, 2); // critical 1 + high 1
  assert.equal(h.cluster, 'prod');
  assert.equal(h.status, 'OK');
  assert.equal(Mapper.coverage('partial'), 'PARTIAL');
  assert.equal(Mapper.coverage('absent'), 'ERROR');
});

test('finding: khoá, policy, host tên/IP, rule_fp', () => {
  const f = Mapper.finding(contract['GET /api/findings'].items[0]);
  assert.equal(f.id, 'k1'); assert.equal(f.code, 'PUB-MGMT'); assert.equal(f.hostName, 'web-a'); assert.equal(f.host, '10.9.0.11');
  assert.equal(f.rule, '79ab'); assert.equal(f.nat, false);
});

test('anomalies: gộp finding che rule và chain không tới được', () => {
  const a = Mapper.anomalies(contract['GET /api/anomalies/by-shadower']);
  assert.equal(a.length, 2);
  assert.equal(a[0].kind, 'SHADOWED'); assert.equal(a[1].kind, 'UNREACHABLE'); assert.equal(a[1].rule, 'filter:old');
});

test('exception: on = chưa thu hồi', () => {
  const e = Mapper.exception(contract['GET /api/exceptions'].items[0]);
  assert.equal(e.on, true); assert.deepEqual(plain(e.keys), ['k1']);
});

test('rule: severity rỗng → risk null; shadowed_by → anom', () => {
  const r = Mapper.rule(contract['GET /api/hosts/{h}/rules/{fp}']);
  assert.equal(r.risk, 'High'); assert.equal(r.anom, 'SHADOWED'); assert.equal(r.title, 'filter:INPUT#2');
  assert.equal(Mapper.rule(Object.assign({}, contract['GET /api/hosts/{h}/rules/{fp}'], { severity: null, shadowed_by: [] })).risk, null);
});

test('dashboard: thẻ KPI, phân bổ hạng, xu hướng', () => {
  const d = Mapper.dashboard(contract['GET /api/batches/{id}/summary']);
  assert.equal(d.cards.length, 4);
  assert.equal(d.cards[1].value, 3); // critical 1 + high 2
  assert.deepEqual(plain(d.segments.map((s) => s.label)), ['Critical', 'High', 'Medium', 'Low']);
  assert.deepEqual(plain(d.trend.dates), ['08/12']);
  assert.equal(d.topHosts[0].name, 'web-a');
});

test('graph: nút dải mạng và cạnh; severity → risk', () => {
  const g = Mapper.graph(contract['GET /api/graph/neighborhood']);
  assert.equal(g.nodes[0].ip, '10.9.0.11'); assert.equal(g.nodes[0].name, 'web-a');
  assert.equal(g.edges[0].risk, 'High');
});

test('trace: steps → path [chain, action, raw, fp]', () => {
  const t = Mapper.trace(contract['POST /api/trace']);
  assert.equal(t.verdict, 'ALLOW'); assert.deepEqual(plain(t.path[0]), ['filter:INPUT', 'ACCEPT', 'x', '79ab']); assert.equal(t.rows.length, 1);
});

test('chainTree gom bảng → chain và đánh dấu unreachable', () => {
  const tree = Mapper.chainTree([{ table: 'filter', chain: 'INPUT' }, { table: 'filter', chain: 'old' }], ['filter:old']);
  assert.equal(tree[0].tables[0].chains.find((c) => c.name === 'old').reachable, false);
  assert.equal(tree[0].tables[0].chains.find((c) => c.name === 'INPUT').count, 1);
});

test('DataService.fetchAll dừng khi đủ total và gọi page_size 200', async () => {
  const calls = [];
  const api = { request: async (m, p, o) => { calls.push(o.query); return { items: [1, 2], total: 2, page: 1, page_size: 200 }; } };
  const r = await new DataService(api).fetchAll('/api/hosts', { batch: '' });
  assert.equal(r.items.length, 2); assert.equal(calls.length, 1); assert.equal(calls[0].page_size, 200);
});

test('DataService.upload gửi FormData tới /api/uploads', async () => {
  let seen;
  const api = { request: async (m, p, o) => { seen = { m, p, o }; return { batch_id: 'B', files: 1 }; } };
  await new DataService(api).upload([{ name: 'a.txt' }]);
  assert.equal(seen.p, '/api/uploads'); assert.deepEqual(plain(seen.o.form.parts), [['files', 'a.txt']]);
});
