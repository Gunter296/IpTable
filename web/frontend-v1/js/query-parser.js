/* ==========================================================================
   ItableV2 (007-web) — WHERE Query Lexer, AST Parser, Highlighter & Evaluator
   Matches Backend Task 6 & Frontend Task 7/8 (D-202, D-203)
   Rejects SQL injection (';', '--', unknown fields, unterminated quotes)
   with exact character position `pos`!
   ========================================================================== */
window.FWA_QUERY = (function () {
  const RULE_FIELDS = new Set(['host', 'chain', 'table', 'port', 'src', 'dst', 'proto', 'action', 'severity', 'policy', 'origin']);
  const TRACE_FIELDS = new Set(['src', 'dst', 'proto', 'dport', 'host', 'time']);

  class QuerySyntaxError extends Error {
    constructor(pos, msg) {
      super(msg);
      this.pos = pos;
      this.code = 'query_syntax';
    }
  }

  /* Tokenize WHERE expression with character offsets */
  function tokenize(src) {
    const tokens = [];
    let i = 0;
    const n = src.length;

    while (i < n) {
      const ch = src[i];
      if (/\s/.test(ch)) { i++; continue; }

      // Forbidden characters (SQL injection attempts like ; or -- or /*)
      if (ch === ';' || (ch === '-' && src[i + 1] === '-') || (ch === '/' && src[i + 1] === '*')) {
        throw new QuerySyntaxError(i, `Ký tự không hợp lệ '${ch}' tại vị trí ${i + 1} (chặn truy vấn nguy hiểm)`);
      }

      if (ch === '(' || ch === ')' || ch === ',') {
        tokens.push({ type: ch, val: ch, pos: i, end: i + 1 });
        i++;
        continue;
      }

      if (ch === '!' && src[i + 1] === '=') {
        tokens.push({ type: 'OP', val: '!=', pos: i, end: i + 2 });
        i += 2;
        continue;
      }
      if (ch === '=' || ch === '>' || ch === '<') {
        tokens.push({ type: 'OP', val: ch, pos: i, end: i + 1 });
        i++;
        continue;
      }

      // Single-quoted string '...'
      if (ch === "'" || ch === '"') {
        const quote = ch;
        const start = i++;
        let s = '';
        let closed = false;
        while (i < n) {
          if (src[i] === quote) { closed = true; i++; break; }
          s += src[i++];
        }
        if (!closed) {
          throw new QuerySyntaxError(start, `Chuỗi chưa đóng dấu nháy ${quote} tại vị trí ${start + 1}`);
        }
        tokens.push({ type: 'STR', val: s, pos: start, end: i });
        continue;
      }

      // Number
      if (/\d/.test(ch)) {
        const start = i;
        while (i < n && /[\d.]/.test(src[i])) i++;
        // If followed by / or : (like IP/CIDR without quotes), give clear hint
        if (src[i] === '/') {
          throw new QuerySyntaxError(start, `Dải IP/CIDR phải đặt trong dấu nháy đơn, ví dụ '10.0.0.0/8' (vị trí ${start + 1})`);
        }
        tokens.push({ type: 'NUM', val: Number(src.slice(start, i)), raw: src.slice(start, i), pos: start, end: i });
        continue;
      }

      // Identifier or Keyword (AND, OR, IN, LIKE)
      if (/[a-zA-Z_]/.test(ch)) {
        const start = i;
        while (i < n && /[a-zA-Z0-9_.-]/.test(src[i])) i++;
        const word = src.slice(start, i);
        const up = word.toUpperCase();
        if (up === 'AND' || up === 'OR') {
          tokens.push({ type: 'LOGIC', val: up, pos: start, end: i });
        } else if (up === 'LIKE') {
          tokens.push({ type: 'OP', val: up, pos: start, end: i });
        } else if (up === 'IN') {
          throw new QuerySyntaxError(start, `Không dùng toán tử IN — hãy dùng '=' kết hợp OR (ví dụ: severity = 'High' OR severity = 'Critical')`);
        } else {
          tokens.push({ type: 'IDENT', val: word, pos: start, end: i });
        }
        continue;
      }

      throw new QuerySyntaxError(i, `Ký tự lạ '${ch}' tại vị trí ${i + 1}`);
    }
    return tokens;
  }

  /* Recursive-descent parser -> AST */
  function parse(src, mode = 'rule') {
    const trimmed = (src || '').trim();
    if (!trimmed) return { ast: null, tokens: [] };

    const allowed = mode === 'trace' ? TRACE_FIELDS : RULE_FIELDS;
    const tokens = tokenize(src);
    let idx = 0;

    const peek = () => tokens[idx] || null;
    const consume = () => tokens[idx++];

    function parseExpr() {
      let left = parseAnd();
      while (peek() && peek().type === 'LOGIC' && peek().val === 'OR') {
        consume();
        const right = parseAnd();
        left = { kind: 'OR', left, right };
      }
      return left;
    }

    function parseAnd() {
      let left = parsePrimary();
      while (peek() && peek().type === 'LOGIC' && peek().val === 'AND') {
        consume();
        const right = parsePrimary();
        left = { kind: 'AND', left, right };
      }
      return left;
    }

    function parsePrimary() {
      const tok = peek();
      if (!tok) {
        const endPos = Math.max(0, src.length - 1);
        throw new QuerySyntaxError(endPos, 'Biểu thức chưa hoàn chỉnh ở cuối câu truy vấn');
      }

      if (tok.type === '(') {
        const open = consume();
        const inner = parseExpr();
        if (!peek() || peek().type !== ')') {
          throw new QuerySyntaxError(open.pos, `Thiếu dấu đóng ngoặc ')' cho ngoặc tại vị trí ${open.pos + 1}`);
        }
        consume();
        return inner;
      }

      if (tok.type !== 'IDENT') {
        throw new QuerySyntaxError(tok.pos, `Cần tên trường hợp lệ tại vị trí ${tok.pos + 1}, gặp '${tok.val}'`);
      }

      const fieldTok = consume();
      const field = fieldTok.val.toLowerCase();
      if (!allowed.has(field)) {
        throw new QuerySyntaxError(
          fieldTok.pos,
          `Trường '${fieldTok.val}' không tồn tại (chỉ hỗ trợ: ${[...allowed].join(', ')})`
        );
      }

      const opTok = peek();
      if (!opTok || opTok.type !== 'OP') {
        const errPos = opTok ? opTok.pos : Math.min(src.length - 1, fieldTok.end);
        throw new QuerySyntaxError(errPos, `Thiếu toán tử (=, !=, >, <, LIKE) sau trường '${field}'`);
      }
      consume();

      const valTok = peek();
      if (!valTok || (valTok.type !== 'STR' && valTok.type !== 'NUM')) {
        const p = valTok ? valTok.pos : Math.max(0, src.length - 1);
        throw new QuerySyntaxError(p, `Thiếu giá trị hợp lệ (chuỗi '...' hoặc số) sau '${field} ${opTok.val}'`);
      }
      consume();
      return { kind: 'CMP', field, op: opTok.val, val: valTok.val };
    }

    const ast = parseExpr();
    if (peek()) {
      const extra = peek();
      throw new QuerySyntaxError(extra.pos, `Dư thành phần '${extra.val}' tại vị trí ${extra.pos + 1} (thiếu AND/OR?)`);
    }
    return { ast, tokens };
  }

  /* Evaluate AST against a Rule item */
  function evalRule(ast, rule) {
    if (!ast) return true;
    if (ast.kind === 'AND') return evalRule(ast.left, rule) && evalRule(ast.right, rule);
    if (ast.kind === 'OR') return evalRule(ast.left, rule) || evalRule(ast.right, rule);

    const { field, op, val } = ast;
    let target = '';
    if (field === 'host') target = rule.host;
    else if (field === 'chain') target = rule.chain;
    else if (field === 'table') target = rule.table;
    else if (field === 'port') target = rule.ports || [];
    else if (field === 'src') target = rule.src;
    else if (field === 'dst') target = rule.dst;
    else if (field === 'proto') target = rule.proto;
    else if (field === 'action') target = rule.action;
    else if (field === 'severity') target = rule.severity || '';
    else if (field === 'policy') target = rule.policy || '';
    else if (field === 'origin') target = rule.origin || 'host';

    if (field === 'port' && Array.isArray(target)) {
      const num = Number(val);
      if (op === '=') return target.includes(num) || target.includes('all');
      if (op === '!=') return !target.includes(num);
      if (op === 'IN') return val.some(x => target.includes(Number(x)));
      if (op === '>') return target.some(p => typeof p === 'number' && p > num);
      if (op === '<') return target.some(p => typeof p === 'number' && p < num);
    }

    const tStr = String(target ?? '').toLowerCase();
    if (op === 'IN') return val.map(x => String(x).toLowerCase()).includes(tStr);
    const vStr = String(val).toLowerCase();
    if (op === '=') {
      if ((field === 'src' || field === 'dst') && (tStr === '0.0.0.0/0' || tStr === 'any')) return true;
      return tStr === vStr;
    }
    if (op === '!=') return tStr !== vStr;
    if (op === 'LIKE') {
      const regex = new RegExp('^' + vStr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/%/g, '.*').replace(/_/g, '.') + '$', 'i');
      return regex.test(String(target ?? ''));
    }
    if (op === '>') return Number(target) > Number(val);
    if (op === '<') return Number(target) < Number(val);
    return false;
  }

  /* Extract required & optional fields from Forensic WHERE AST */
  function extractTraceParams(src) {
    const { ast } = parse(src, 'trace');
    if (!ast) {
      throw new QuerySyntaxError(0, 'Vui lòng nhập điều kiện truy vấn: src, dst, proto, dport là bắt buộc.');
    }
    const map = {};
    function walk(node) {
      if (!node) return;
      if (node.kind === 'AND' || node.kind === 'OR') { walk(node.left); walk(node.right); return; }
      if (node.kind === 'CMP') map[node.field] = { op: node.op, val: node.val };
    }
    walk(ast);
    const missing = ['src', 'dst', 'proto', 'dport'].filter(f => !map[f]);
    if (missing.length) {
      const err = new QuerySyntaxError(0, `Thiếu trường bắt buộc cho Forensic: ${missing.join(', ')}`);
      err.missingFields = missing;
      throw err;
    }
    return { ast, params: map };
  }

  /* Escape HTML & Highlight Tokens or Underline Error Position */
  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function highlightHTML(src, errorPos = null) {
    if (!src) return '';
    if (errorPos !== null && errorPos >= 0 && errorPos < src.length) {
      const before = esc(src.slice(0, errorPos));
      // Highlight offending token/character span
      let end = errorPos + 1;
      while (end < src.length && !/\s/.test(src[end])) end++;
      const bad = esc(src.slice(errorPos, end));
      const after = esc(src.slice(end));
      return `${before}<span class="q-err-char">${bad}</span>${after}`;
    }
    try {
      const toks = tokenize(src);
      let out = '';
      let cursor = 0;
      for (const t of toks) {
        if (t.pos > cursor) out += esc(src.slice(cursor, t.pos));
        const raw = esc(src.slice(t.pos, t.end));
        if (t.type === 'IDENT') out += `<span class="q-tok-field">${raw}</span>`;
        else if (t.type === 'OP') out += `<span class="q-tok-op">${raw}</span>`;
        else if (t.type === 'LOGIC') out += `<span class="q-tok-kw">${raw}</span>`;
        else if (t.type === 'STR' || t.type === 'NUM') out += `<span class="q-tok-str">${raw}</span>`;
        else out += raw;
        cursor = t.end;
      }
      if (cursor < src.length) out += esc(src.slice(cursor));
      return out;
    } catch {
      return esc(src);
    }
  }

  return { QuerySyntaxError, parse, evalRule, extractTraceParams, highlightHTML };
})();
