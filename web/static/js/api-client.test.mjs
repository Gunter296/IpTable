// Test api-client.js bằng fetch giả: node --test web/static/js/api-client.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// load nạp api-client.js vào một sandbox với fetch giả và trả window.FWA_API.
function load(fetchImpl, doc) {
  const win = {};
  const ctx = vm.createContext({ window: win, fetch: fetchImpl, URLSearchParams, console, document: doc });
  vm.runInContext(readFileSync(new URL('./api-client.js', import.meta.url), 'utf8'), ctx);
  return win.FWA_API;
}

// reply tạo Response giả.
function reply(status, body, type = 'application/json') {
  return { status, ok: status < 400, headers: { get: () => type },
    json: async () => JSON.parse(body), text: async () => body };
}

test('400 có pos -> err.pos', async () => {
  const api = load(async () => reply(400, JSON.stringify({ error: { code: 'query_syntax', message: 'sai', field: 'q', pos: 7 } })));
  await assert.rejects(api.request('POST', '/api/trace', { body: { q: 'x' } }), (e) => {
    assert.ok(e instanceof api.ApiError);
    assert.equal(e.status, 400); assert.equal(e.code, 'query_syntax'); assert.equal(e.pos, 7); assert.equal(e.field, 'q');
    return true;
  });
});

test('POST gửi X-CSRF-Token và credentials include; GET không bắt buộc', async () => {
  const calls = [];
  const api = load(async (url, init) => { calls.push({ url, init }); return reply(200, JSON.stringify({ user: { role: 'admin' }, csrf: 'tok1' })); });
  await api.request('POST', '/api/login', { body: { username: 'a', password: 'b' } });
  assert.equal(api.state.csrf, 'tok1');
  await api.request('POST', '/api/logout', {});
  assert.equal(calls[1].init.headers['X-CSRF-Token'], 'tok1');
  assert.equal(calls[1].init.credentials, 'include');
  await api.request('GET', '/api/hosts', { query: { page: 2, q: 'a b', skip: undefined } });
  assert.equal(calls[2].url, '/api/hosts?page=2&q=a+b');
});

test('401 -> ApiError.status=401', async () => {
  const api = load(async () => reply(401, JSON.stringify({ error: { code: 'unauthorized', message: 'chưa đăng nhập' } })));
  await assert.rejects(api.request('GET', '/api/me', {}), (e) => e.status === 401 && e.code === 'unauthorized');
});

test('giao diện giống mock-api: ROLE_RANK, quickSwitchRole, writeAudit rỗng; CSV trả text', async () => {
  const api = load(async () => reply(200, 'a,b\n', 'text/csv; charset=utf-8'));
  assert.deepEqual(Object.keys(api.ROLE_RANK), ['viewer', 'operator', 'admin']);
  assert.equal(api.quickSwitchRole('admin'), undefined);
  assert.equal(api.writeAudit({}), undefined);
  assert.equal(await api.request('POST', '/api/audit/export', { body: {} }), 'a,b\n');
});

test('lỗi mạng/không phải JSON -> ApiError status 0 hoặc mã HTTP', async () => {
  const api = load(async () => { throw new Error('offline'); });
  await assert.rejects(api.request('GET', '/api/me', {}), (e) => e.status === 0 && e.code === 'network_error');
  const api2 = load(async () => reply(502, '<html>', 'text/html'));
  await assert.rejects(api2.request('GET', '/api/me', {}), (e) => e.status === 502);
});

test('base path suy ra từ URL của script api-client.js', async () => {
  const calls = [];
  const doc = { currentScript: { src: 'https://h.example/itable/js/api-client.js?v=1' } };
  const api = load(async (url) => { calls.push(url); return reply(200, '{}'); }, doc);
  await api.request('GET', '/api/hosts', { query: { page: 1 } });
  assert.equal(calls[0], '/itable/api/hosts?page=1');
});

test('script ở gốc thì không thêm tiền tố', async () => {
  const calls = [];
  const doc = { currentScript: { src: 'http://h/js/api-client.js' } };
  const api = load(async (url) => { calls.push(url); return reply(200, '{}'); }, doc);
  await api.request('GET', '/api/hosts');
  assert.equal(calls[0], '/api/hosts');
});

test('form (upload) gửi nguyên FormData, không đặt Content-Type JSON', async () => {
  const calls = [];
  const api = load(async (url, init) => { calls.push({ url, init }); return reply(200, JSON.stringify({ batch_id: 'B-1', files: 2 })); });
  const form = { marker: 'formdata' };
  await api.request('POST', '/api/uploads', { form });
  assert.equal(calls[0].init.body, form);
  assert.equal(calls[0].init.headers['Content-Type'], undefined);
});
