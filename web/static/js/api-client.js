// api-client.js: thay mock-api.js trong bản build; cùng giao diện window.FWA_API (D-214).
(function () {
  'use strict';

  // ApiError là lỗi API có mã HTTP, mã lỗi, thông điệp và field/pos tuỳ chọn.
  class ApiError extends Error {
    constructor(status, code, message, extra) {
      super(message);
      this.name = 'ApiError';
      this.status = status;
      this.code = code;
      this.field = extra && extra.field;
      this.pos = extra && extra.pos;
    }
  }

  // detectBase suy ra tiền tố đường dẫn (base path) từ URL của chính script này (…/<base>/js/api-client.js); rỗng khi ở gốc.
  function detectBase() {
    const el = typeof document !== 'undefined' ? document.currentScript : null;
    const m = el && el.src ? /^(?:[a-z]+:\/\/[^/]*)?(\/.*?)\/js\/api-client\.js(?:[?#].*)?$/i.exec(el.src) : null;
    return m ? m[1].replace(/\/+$/, '') : '';
  }
  const BASE = detectBase();

  const ROLE_RANK = { viewer: 1, operator: 2, admin: 3 };
  const state = { csrf: '', user: null, simulate500: false };

  // buildURL ghép query, bỏ giá trị undefined/null/rỗng.
  function buildURL(path, query) {
    const p = new URLSearchParams();
    Object.keys(query || {}).forEach((k) => {
      const v = query[k];
      if (v !== undefined && v !== null && v !== '') p.append(k, String(v));
    });
    const s = p.toString();
    return s ? path + '?' + s : path;
  }

  // readError chuyển phản hồi lỗi thành ApiError (JSON chuẩn hoặc chỉ có mã HTTP).
  async function readError(res) {
    try {
      const j = await res.json();
      const e = (j && j.error) || {};
      return new ApiError(res.status, e.code || 'http_' + res.status, e.message || 'Lỗi ' + res.status, { field: e.field, pos: e.pos });
    } catch (_) {
      return new ApiError(res.status, 'http_' + res.status, 'Lỗi ' + res.status);
    }
  }

  // remember lưu csrf và user khi login/me trả về.
  function remember(data) {
    if (data && typeof data === 'object' && typeof data.csrf === 'string') state.csrf = data.csrf;
    if (data && typeof data === 'object' && data.user) state.user = data.user;
  }

  // request gọi API: fetch có cookie, header CSRF cho mọi method khác GET; CSV trả về dạng text.
  async function request(method, path, opts) {
    const o = opts || {};
    const headers = { Accept: 'application/json' };
    const init = { method, credentials: 'include', headers };
    const csrf = o.csrf !== undefined ? o.csrf : state.csrf;
    if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
    if (o.form !== undefined) {
      init.body = o.form; // FormData: trình duyệt tự đặt Content-Type multipart kèm boundary
    } else if (o.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(o.body);
    }
    let res;
    try {
      res = await fetch(BASE + buildURL(path, o.query), init);
    } catch (_) {
      throw new ApiError(0, 'network_error', 'Không kết nối được máy chủ.');
    }
    if (!res.ok) throw await readError(res);
    if ((res.headers.get('Content-Type') || '').startsWith('text/csv')) return res.text();
    const data = await res.json();
    remember(data);
    return data;
  }

  window.FWA_API = {
    ApiError, state, ROLE_RANK, request,
    quickSwitchRole() {},
    writeAudit() {},
  };
})();
