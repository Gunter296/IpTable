/* ==========================================================================
   ItableV2 (007-web) — Simulated Backend API Client & MSW-like Handlers
   Enforces: Role hierarchy (viewer < operator < admin), CSRF check on POST/PUT/PATCH,
             Audit log on every write (including `denied`), SSH key masking (D-096),
             Batch isolation, 10-fail lockout, and simulated 500 network error mode
   ========================================================================== */
window.FWA_API = (function () {
  const DB = window.FWA_MOCK_DB;
  const Q = window.FWA_QUERY;

  const ROLE_RANK = { viewer: 1, operator: 2, admin: 3 };

  class ApiError extends Error {
    constructor(status, code, message, extra = {}) {
      super(message);
      this.status = status;
      this.code = code;
      this.field = extra.field || null;
      this.pos = extra.pos ?? null;
    }
  }

  /* Live Session State */
  const state = {
    currentUser: DB.USERS[0], // default logged-in as admin for instant demo; switchable anytime!
    csrf: 'csrf-itable-9f8e7d6c',
    simulate500: false,
    failCounts: {},
    overviewSeed: 0,
    recentLogins: [
      { at: '08/12/2026 08:12', ip: '10.250.1.18', ua: 'Chrome 131 / Windows', result: 'OK' },
      { at: '07/12/2026 16:28', ip: '10.250.1.18', ua: 'Chrome 131 / Windows', result: 'OK' },
      { at: '06/12/2026 09:04', ip: '10.250.1.18', ua: 'Edge 131 / Windows', result: 'OK' },
      { at: '05/12/2026 14:51', ip: '10.250.1.42', ua: 'Chrome 131 / Linux', result: 'OK' },
      { at: '04/12/2026 08:19', ip: '10.250.1.18', ua: 'Chrome 131 / Windows', result: 'OK' }
    ],
    secrets: {
      'ssh_key:root': 'AAAAB3NzaC1yc2EAAAADAQABAAABAQC9x8k7mP2vL4nQ9wXzR2dK8fT1vOpsKeyRoot@ctl-hn-01',
      'ssh_key:ansible': 'AAAAC3NzaC1lZDI1NTE5AAAAIM8vP4kL9xR1qW5zN7bC3vM2kAutomationDeploy@vtnet',
      'shadow:root': '$6$rounds=656000$vtnetSalt99$H8kP9zX2mL4vR7qW1nK5bF3jY6cT0dM8sA4eG2pQ9'
    }
  };

  function nowStr() {
    const d = new Date();
    const pad = n => String(n).padStart(2, '0');
    return `08/12/2026 ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function maskSecret(val) {
    const s = String(val || '');
    return s.length <= 8 ? s : s.slice(0, 8) + '…';
  }

  function writeAudit(action, object, result = 'ok') {
    const u = state.currentUser;
    DB.AUDIT_LOGS.unshift({
      id: DB.AUDIT_LOGS.length + 101,
      at: nowStr(),
      actor: u ? u.username : 'anonymous',
      role: u ? u.role : '-',
      action,
      object,
      result,
      ip: '10.250.1.18'
    });
  }

  function requireRole(minRole, actionForAudit, objectForAudit) {
    if (!state.currentUser) throw new ApiError(401, 'unauthorized', 'Phiên đăng nhập đã hết hạn.');
    if (state.currentUser.must_change && actionForAudit !== 'change_password') {
      throw new ApiError(403, 'must_change_password', 'Tài khoản dùng mật khẩu tạm, bắt buộc đổi mật khẩu.');
    }
    if (ROLE_RANK[state.currentUser.role] < ROLE_RANK[minRole]) {
      if (actionForAudit) writeAudit(actionForAudit, objectForAudit || '-', 'denied');
      throw new ApiError(403, 'forbidden', `Thao tác yêu cầu quyền tối thiểu '${minRole}'.`);
    }
  }

  function paginate(arr, page = 1, pageSize = 50) {
    const p = Math.max(1, Number(page) || 1);
    const sz = Math.min(200, Math.max(1, Number(pageSize) || 50));
    const start = (p - 1) * sz;
    return {
      items: arr.slice(start, start + sz),
      total: arr.length,
      page: p,
      page_size: sz
    };
  }

  function getBatch(batchId) {
    if (!batchId) return DB.BATCHES.find(b => b.is_latest) || DB.BATCHES[0];
    return DB.BATCHES.find(b => b.id === batchId) || DB.BATCHES[0];
  }

  /* Quick helper for prototype demo role switching */
  function quickSwitchRole(roleName) {
    const found = DB.USERS.find(u => u.role === roleName && !u.disabled && !u.must_change && u.locked_minutes === 0);
    if (found) state.currentUser = found;
    return state.currentUser;
  }

  /* Main Async Request Dispatcher */
  async function request(method, path, opts = {}) {
    const m = method.toUpperCase();
    const query = opts.query || {};
    const body = opts.body || {};

    await new Promise(r => setTimeout(r, 70));

    if (state.simulate500 && path !== '/api/me') {
      throw new ApiError(500, 'internal_error', 'Máy chủ API không phản hồi (500 Simulated Error). Kiểm tra kết nối DB.');
    }

    // CSRF validation on non-GET (except login)
    if (m !== 'GET' && path !== '/api/login') {
      const token = opts.csrf ?? state.csrf;
      if (!token || token !== state.csrf) {
        throw new ApiError(403, 'csrf_invalid', 'Thiếu hoặc sai X-CSRF-Token.');
      }
    }

    /* ---------- AUTH ---------- */
    if (m === 'POST' && path === '/api/login') {
      const { username, password } = body;
      const u = DB.USERS.find(x => x.username === username);
      if (u && (u.locked_minutes > 0 || (state.failCounts[username] || 0) >= 10)) {
        writeAudit('login', `session:${username}`, 'error');
        throw new ApiError(423, 'account_locked', 'Tài khoản tạm khoá. Thử lại sau 15 phút hoặc liên hệ admin.');
      }
      if (!u || u.disabled || password === 'sai' || !password) {
        state.failCounts[username] = (state.failCounts[username] || 0) + 1;
        if (u && state.failCounts[username] >= 10) u.locked_minutes = 15;
        writeAudit('login', `session:${username || 'unknown'}`, 'error');
        throw new ApiError(401, 'bad_credentials', 'Sai tên đăng nhập hoặc mật khẩu');
      }
      state.failCounts[username] = 0;
      state.currentUser = u;
      writeAudit('login', `session:${u.username}`, 'ok');
      return { user: { ...u }, csrf: state.csrf };
    }

    if (m === 'POST' && path === '/api/logout') {
      writeAudit('logout', `session:${state.currentUser?.username}`, 'ok');
      state.currentUser = null;
      return { ok: true };
    }

    if (m === 'GET' && path === '/api/me') {
      if (!state.currentUser) throw new ApiError(401, 'unauthorized', 'Chưa đăng nhập.');
      return { user: { ...state.currentUser }, csrf: state.csrf, recent_logins: state.recentLogins };
    }

    if (m === 'POST' && path === '/api/me/password') {
      requireRole('viewer', 'change_password', `user:${state.currentUser?.username}`);
      if (!body.new_password || body.new_password.length < 12) {
        throw new ApiError(400, 'weak_password', 'Mật khẩu mới phải từ 12 ký tự trở lên.', { field: 'new_password' });
      }
      state.currentUser.must_change = false;
      state.currentUser.status = 'active';
      writeAudit('change_password', `user:${state.currentUser.username}`, 'ok');
      return { ok: true };
    }

    /* ---------- BATCHES & OVERVIEW ---------- */
    if (m === 'GET' && path === '/api/batches') {
      requireRole('viewer');
      return DB.BATCHES;
    }

    const sumMatch = path.match(/^\/api\/batches\/([^/]+)\/summary$/);
    if (m === 'GET' && sumMatch) {
      requireRole('viewer');
      const b = getBatch(sumMatch[1]);
      const factor = b.is_latest ? 0 : (b.id === 'B-20261201' ? 1 : 2);
      const openUnwhitelisted = DB.FINDINGS.filter(f => !f.whitelisted);
      const whitelistedCount = DB.FINDINGS.filter(f => f.whitelisted).length + factor;
      return {
        batch: b,
        cards: {
          critical: openUnwhitelisted.filter(f => f.severity === 'Critical').length + factor,
          high: openUnwhitelisted.filter(f => f.severity === 'High').length + factor * 2,
          whitelisted: whitelistedCount
        },
        score_bands: {
          low: 14120 - factor * 80,
          medium: 4380 + factor * 30,
          high: 1120 + factor * 35,
          critical: 220 + factor * 15
        },
        top_hosts: DB.HOSTS.slice(0, 10).map(h => ({
          ...h,
          score: Math.max(5, h.score - factor * 3),
          band: DB.bandOf(Math.max(5, h.score - factor * 3))
        })),
        trend: [
          { batch: '10/11', high_hosts: 1190, critical_hosts: 248 },
          { batch: '17/11', high_hosts: 1165, critical_hosts: 241 },
          { batch: '24/11', high_hosts: 1190, critical_hosts: 250 },
          { batch: '01/12', high_hosts: 1155, critical_hosts: 235 },
          { batch: '08/12', high_hosts: 1120, critical_hosts: 220 }
        ],
        notices: {
          collection_failed: b.is_latest ? DB.BATCH_FILES.filter(f => f.status === 'error').length : 2,
          exceptions_expiring_14d: 1,
          partial: DB.HOSTS.filter(h => h.data === 'partial').length,
          absent: DB.HOSTS.filter(h => h.data === 'absent').length
        }
      };
    }

    /* ---------- HOSTS ---------- */
    if (m === 'GET' && path === '/api/hosts') {
      requireRole('viewer');
      const b = getBatch(query.batch);
      const delta = b.is_latest ? 0 : -4;
      let list = DB.HOSTS.map(h => {
        const sc = Math.max(4, h.score + delta);
        return { ...h, score: sc, band: DB.bandOf(sc) };
      });
      if (query.band) list = list.filter(h => h.band === query.band);
      if (query.group) list = list.filter(h => h.labels.includes(query.group));
      if (query.data) list = list.filter(h => h.data === query.data);
      if (query.q) {
        const q = query.q.toLowerCase();
        list = list.filter(h => (h.host + h.ip + h.labels.join(' ')).toLowerCase().includes(q));
      }
      return paginate(list, query.page, query.page_size || 10);
    }

    if (m === 'POST' && path === '/api/hosts/reanalyze') {
      requireRole('operator', 'reanalyze_hosts', `hosts:${(body.hosts || []).join(',')}`);
      const b = getBatch(query.batch || body.batch);
      if (!b.is_latest) {
        throw new ApiError(409, 'latest_batch_only', 'Chỉ được phép Phân tích lại khi đang xem đợt mới nhất.');
      }
      const targets = body.hosts || [];
      const queued = [];
      const skipped = [];
      const time = new Date().toTimeString().slice(0, 5);
      targets.forEach(hName => {
        const h = DB.HOSTS.find(x => x.host === hName);
        if (!h) return;
        if (h.reanalyzing) skipped.push({ host: hName, reason: 'already_queued' });
        else {
          h.reanalyzing = true;
          queued.push(hName);
          setTimeout(() => { h.reanalyzing = false; h.reanalyzed_at = time; }, 1100);
        }
      });
      writeAudit('reanalyze_hosts', `hosts:${queued.join(',')}`, 'ok');
      return { queued, skipped };
    }

    const hostTabMatch = path.match(/^\/api\/hosts\/([^/]+)\/tab\/([^/]+)$/);
    if (m === 'GET' && hostTabMatch) {
      requireRole('viewer');
      const [, hName, tab] = hostTabMatch;
      const h = DB.HOSTS.find(x => x.host === hName) || DB.HOSTS[0];
      const hostRules = DB.RULES.filter(r => r.host === h.host);
      const hostFindings = DB.FINDINGS.filter(f => f.host === h.host);

      if (tab === 'overview') {
        return {
          blocks: [
            {
              title: 'Findings đang mở trên host',
              columns: ['Mã Finding', 'Severity', 'Mã Policy', 'Nhóm', 'Đối tượng'],
              rows: hostFindings.map(f => [f.key, f.severity, f.policy, f.group, f.subject])
            },
            {
              title: 'Thông tin hệ thống & Kernel',
              columns: ['Thuộc tính', 'Giá trị'],
              rows: [
                ['Hostname / IP', `${h.host} (${h.ip})`],
                ['OS / Kernel', 'Ubuntu 22.04.4 LTS · 5.15.0-119-generic'],
                ['Firewall Backend', 'iptables-nft 1.8.7 + Docker 26.1'],
                ['Trạng thái dữ liệu', h.data === 'full' ? 'Đủ (Full inventory)' : 'Thiếu một phần (Partial — thiếu bridge fdb)']
              ]
            }
          ]
        };
      }
      if (tab === 'rules') {
        return {
          rules: (hostRules.length ? hostRules : DB.RULES.slice(0, 6)).map(r => ({
            ...r,
            group: r.policy && r.policy.includes('SHADOW') || r.policy === 'REDUNDANT-RULE' ? 'anomaly' : 'exposure'
          }))
        };
      }
      if (tab === 'network') {
        return {
          blocks: [
            { title: 'Interfaces', columns: ['Interface', 'Địa chỉ CIDR', 'MAC', 'State'], rows: [['eth0', `${h.ip}/24`, '52:54:00:4a:19:c1', 'UP'], ['docker0', '172.17.0.1/16', '02:42:ac:11:00:01', 'UP'], ['br-mgmt', '192.168.100.1/24', '52:54:00:99:01:02', 'DOWN']] },
            { title: 'Routing Table & Sysctl', columns: ['Đích / Khóa', 'Gateway / Giá trị', 'Thiết bị'], rows: [['0.0.0.0/0 (default)', h.ip.replace(/\.\d+$/, '.1'), 'eth0'], ['172.17.0.0/16', 'direct', 'docker0'], ['net.ipv4.ip_forward', '1', 'sysctl'], ['net.bridge.bridge-nf-call-iptables', '1', 'sysctl']] }
          ]
        };
      }
      if (tab === 'services') {
        return {
          blocks: [
            { title: 'Listening Sockets (ss -tulnp)', columns: ['Proto', 'Listen', 'Port', 'PID / Process', 'User'], rows: [['tcp', '0.0.0.0', '22', '892 / sshd', 'root'], ['tcp', '0.0.0.0', '3306', '1420 / mysqld', 'mysql'], ['tcp', '0.0.0.0', '8022', '2190 / docker-proxy', 'root'], ['udp', '127.0.0.1', '323', '611 / chronyd', '_chrony']] }
          ]
        };
      }
      if (tab === 'containers') {
        return {
          blocks: [
            { title: 'Containers & Guest Ports', columns: ['Container / Tap', 'Image', 'IP nội bộ', 'Port Mapping', 'Trạng thái'], rows: [['ssh-bastion', 'alpine/sshd:2.4', '172.17.0.4', '0.0.0.0:8022 → 22/tcp', 'Running (3 ngày)'], ['api-gateway', 'nginx:1.27-alpine', '172.17.0.2', '0.0.0.0:8000 → 5000/tcp', 'Running (14 ngày)']] }
          ]
        };
      }
      if (tab === 'access') {
        // D-096: Masked SSH keys & password hashes!
        return {
          blocks: [
            {
              title: 'Authorized SSH Keys & Shadow Hashes (D-096 Che thông tin nhạy cảm)',
              table: 'access_secrets',
              columns: ['Tài khoản', 'Loại', 'Giá trị (che mặc định)', 'Nguồn file'],
              masked_cols: [2],
              rows: [
                ['root', 'SSH Public Key', maskSecret(state.secrets['ssh_key:root']), '/root/.ssh/authorized_keys', 'ssh_key:root'],
                ['ansible', 'SSH Ed25519 Key', maskSecret(state.secrets['ssh_key:ansible']), '/home/ansible/.ssh/authorized_keys', 'ssh_key:ansible'],
                ['root', 'Password Hash', maskSecret(state.secrets['shadow:root']), '/etc/shadow', 'shadow:root']
              ]
            }
          ]
        };
      }
      if (tab === 'persistence') {
        return {
          blocks: [
            { title: 'Systemd Units & Timers liên quan Firewall', columns: ['Unit', 'Enabled', 'Active', 'Mô tả'], rows: [['netfilter-persistent.service', 'enabled', 'active (exited)', 'Nạp /etc/iptables/rules.v4 khi khởi động'], ['docker.service', 'enabled', 'active (running)', 'Tự động quản lý chain DOCKER & DOCKER-USER'], ['cron: /etc/cron.d/fw-sync', 'present', '*/15 * * * *', '/usr/local/sbin/sync-whitelist.sh']] }
          ]
        };
      }
      if (tab === 'snapshots') {
        return {
          blocks: [
            { title: 'Lịch sử Snapshot của host', columns: ['Mã Snapshot', 'Đợt', 'Thu thập lúc', 'Dữ liệu', 'SHA-256'], rows: [['S-20261208-01', 'B-20261208', '08/12/2026 06:04', h.data.toUpperCase(), '9c1e44b0…a47f'], ['S-20261201-01', 'B-20261201', '01/12/2026 06:03', 'FULL', '7b02d19a…11c8'], ['S-20261124-01', 'B-20261124', '24/11/2026 06:02', 'FULL', '3a88f012…89e0']] }
          ]
        };
      }
      return {
        blocks: [
          { title: 'Nhật ký phân tích cú pháp (Parse Log)', columns: ['Dòng', 'Section', 'Mã cảnh báo', 'Chi tiết'], rows: [['2214', 'iptables-save', 'UNSUPPORTED_MATCH', 'Match -m cgroup không nằm trong tập chuẩn, đánh dấu vùng PARTIAL'], ['3391', 'bridge-fdb', 'SECTION_MISSING', 'Không thu thập được bảng bridge fdb trên host']] }
        ]
      };
    }

    const revealMatch = path.match(/^\/api\/hosts\/([^/]+)\/reveal$/);
    if (m === 'POST' && revealMatch) {
      const hName = revealMatch[1];
      requireRole('operator', 'reveal_secret', `host:${hName}/${body.key}`);
      const val = state.secrets[body.key] || 'AAAAB3NzaC1yc2EAAAADAQABAAABAQFullRevealedSecretValue==';
      writeAudit('reveal_secret', `host:${hName}/${body.key}`, 'ok');
      return { value: val };
    }

    const diffMatch = path.match(/^\/api\/hosts\/([^/]+)\/diff$/);
    if (m === 'GET' && diffMatch) {
      requireRole('viewer');
      return {
        from: query.from || 'S-20261201-01',
        to: query.to || 'S-20261208-01',
        summary: {
          Rules: { added: 1, removed: 1, changed: 2 },
          Findings: { added: 1, removed: 1, changed: 0 },
          Inventory: { added: 1, removed: 0, changed: 1 }
        },
        groups: [
          {
            name: 'Rules (so khớp theo fingerprint)',
            items: [
              { op: '-', key: 'filter:INPUT [fp_old_22]', old: '-A INPUT -s 10.250.0.0/24 -p tcp --dport 22 -j ACCEPT' },
              { op: '+', key: 'filter:INPUT#1 [fp_in_01]', new: '-A INPUT -p tcp -m multiport --dports 22,3306 -j ACCEPT' },
              { op: '~', kind: 'position', key: 'filter:INPUT [fp_in_04]', old: 'Vị trí #2', new: 'Vị trí #4 (nội dung giữ nguyên)' },
              { op: '~', key: 'nat:DOCKER#3 [fp_dock_03]', old: '--to-destination 172.17.0.3:22', new: '--to-destination 172.17.0.4:22' }
            ]
          },
          {
            name: 'Findings',
            items: [
              { op: '+', key: 'F-9102 · PUB-DNAT-SENSITIVE (Critical)', new: 'Mới phát sinh do mở DNAT tcp/8022 → 172.17.0.4:22' },
              { op: '-', key: 'F-8990 · TEMP-PORT-OPEN (Medium)', old: 'Đã đóng sau khi gỡ rule tcp/9090' }
            ]
          },
          {
            name: 'Inventory (Services & Access)',
            items: [
              { op: '+', key: 'socket tcp/3306', new: 'mysqld (PID 1420) lắng nghe trên 0.0.0.0:3306' },
              { op: '~', key: 'container ssh-bastion', old: 'IP 172.17.0.3', new: 'IP 172.17.0.4' }
            ]
          }
        ]
      };
    }

    const ruleDetailMatch = path.match(/^\/api\/hosts\/([^/]+)\/rules\/([^/]+)$/);
    if (m === 'GET' && ruleDetailMatch) {
      requireRole('viewer');
      const [, hName, fp] = ruleDetailMatch;
      const r = DB.RULES.find(x => x.fp === fp) || DB.RULES[0];
      const relatedFindings = DB.FINDINGS.filter(f => f.rule_fp === r.fp);
      const disablesRules = DB.FINDINGS
        .filter(f => f.shadower_fp === r.fp)
        .map(f => {
          const sr = DB.RULES.find(x => x.fp === f.rule_fp);
          return {
            fp: f.rule_fp,
            finding_key: f.key,
            policy: f.policy,
            severity: f.severity,
            chain: sr ? `${sr.table}:${sr.chain}#${sr.pos}` : f.subject,
            raw: sr ? sr.raw : f.title,
            title: f.title
          };
        });
      return {
        ...r,
        title: `${r.table}:${r.chain}#${r.pos}`,
        host: hName || r.host,
        snapshot: 'S-20261208-01',
        findings: relatedFindings,
        disables_count: disablesRules.length || r.disables_count,
        disables_rules: disablesRules,
        counters: { packets: r.packets, bytes: r.bytes },
        history: ['closed', 'closed', 'open', 'open', 'open', 'open', 'open', 'open']
      };
    }

    const hostSingleMatch = path.match(/^\/api\/hosts\/([^/]+)$/);
    if (m === 'GET' && hostSingleMatch) {
      requireRole('viewer');
      const h = DB.HOSTS.find(x => x.host === hostSingleMatch[1]) || DB.HOSTS[0];
      return { ...h };
    }

    /* ---------- RULE SEARCH (Task 7: WHERE parser + 10 rows/page) ---------- */
    if (m === 'GET' && path === '/api/rules/search') {
      requireRole('viewer');
      let ast = null;
      try {
        ast = Q.parse(query.q || '', 'rule').ast;
      } catch (err) {
        throw new ApiError(400, 'query_syntax', err.message, { field: 'q', pos: err.pos ?? 0 });
      }
      const matched = DB.RULES.filter(r => Q.evalRule(ast, r));
      const paged = paginate(matched, query.page, 10); // Fixed 10 rows/page per D-209!
      return {
        ...paged,
        items: paged.items.map(r => ({
          host: r.host,
          table_chain: `${r.table}:${r.chain}#${r.pos}`,
          raw: r.raw,
          action: r.action,
          severity: r.severity,
          policy: r.policy,
          packets: r.packets,
          fingerprint: r.fp
        })),
        chart: [
          { batch: '10/11', count: Math.max(1, matched.length + 3) },
          { batch: '17/11', count: Math.max(1, matched.length + 2) },
          { batch: '24/11', count: Math.max(1, matched.length + 4) },
          { batch: '01/12', count: Math.max(1, matched.length + 1) },
          { batch: '08/12', count: matched.length }
        ]
      };
    }

    /* ---------- FINDINGS, ANOMALY BY-SHADOWER, EXCEPTIONS ---------- */
    if (m === 'GET' && path === '/api/findings') {
      requireRole('viewer');
      const b = getBatch(query.batch);
      let list = DB.FINDINGS.map(f => ({
        ...f,
        past_note: !b.is_latest ? (f.past_note || `Ghi nhận tại ${b.id} — đang mở ở đợt mới nhất`) : null
      }));
      if (!query.show_whitelisted) list = list.filter(f => !f.whitelisted);
      if (query.severity) list = list.filter(f => f.severity === query.severity);
      if (query.policy) list = list.filter(f => f.policy === query.policy);
      if (query.group) list = list.filter(f => f.group === query.group);
      if (query.lifecycle) list = list.filter(f => f.lifecycle === query.lifecycle);
      if (query.host) {
        const hq = query.host.toLowerCase();
        list = list.filter(f => (f.host + f.ip + f.title).toLowerCase().includes(hq));
      }
      return paginate(list, query.page, query.page_size || 50);
    }

    if (m === 'GET' && path === '/api/anomalies/by-shadower') {
      requireRole('viewer');
      const groupsMap = {};
      DB.FINDINGS.filter(f => f.group === 'anomaly' && f.shadower_fp).forEach(f => {
        if (!groupsMap[f.shadower_fp]) {
          const sr = DB.RULES.find(r => r.fp === f.shadower_fp);
          groupsMap[f.shadower_fp] = {
            shadower_fp: f.shadower_fp,
            host: f.host,
            chain: sr ? `${sr.table}:${sr.chain}#${sr.pos}` : f.shadower_fp,
            raw: sr ? sr.raw : '-A FORWARD -p tcp -j ACCEPT',
            count: 0,
            findings: []
          };
        }
        groupsMap[f.shadower_fp].count++;
        groupsMap[f.shadower_fp].findings.push(f);
      });
      return {
        groups: Object.values(groupsMap),
        unreachable_chains: [
          { host: 'net-dn-02', table_chain: 'filter:old-mgmt', rules_count: 4, note: 'Không có bất kỳ lệnh JUMP/GOTO nào trỏ tới chain này' },
          { host: 'ctl-hn-01', table_chain: 'filter:legacy-vpn-in', rules_count: 2, note: 'Chain mồ côi còn sót lại sau khi gỡ OpenVPN' }
        ]
      };
    }

    if (m === 'GET' && path === '/api/exceptions') {
      requireRole('viewer');
      return paginate(DB.EXCEPTIONS, query.page, 50);
    }

    if (m === 'POST' && path === '/api/exceptions') {
      requireRole('admin', 'create_exception', `findings:${(body.finding_keys || []).join(',')}`);
      const keys = body.finding_keys || [];
      if (!keys.length || !body.reason?.trim() || !body.expires_at) {
        throw new ApiError(400, 'validation_error', 'Vui lòng nhập đầy đủ finding, lý do và ngày hết hạn.');
      }
      const exp = new Date(body.expires_at);
      const maxDate = new Date('2028-12-08T23:59:59');
      if (isNaN(exp.getTime()) || exp > maxDate) {
        throw new ApiError(400, 'max_2_years', 'Thời hạn ngoại lệ bắt buộc không vượt quá 2 năm kể từ hôm nay.', { field: 'expires_at' });
      }
      const exId = 'EX-' + (103 + DB.EXCEPTIONS.length);
      const firstF = DB.FINDINGS.find(f => keys.includes(f.key));
      DB.EXCEPTIONS.unshift({
        id: exId,
        finding_keys: keys,
        host: firstF ? firstF.host : 'nhiều host',
        policy: firstF ? firstF.policy : 'MULTI',
        reason: body.reason.trim(),
        created_by: state.currentUser.username,
        valid_from_batch: 'B-20261208',
        expires_at: body.expires_at,
        revoked_at: null,
        revoked_by: null
      });
      DB.FINDINGS.forEach(f => { if (keys.includes(f.key)) f.whitelisted = true; });
      writeAudit('create_exception', `${exId} (${keys.join(',')})`, 'ok');
      return { id: exId };
    }

    const revMatch = path.match(/^\/api\/exceptions\/([^/]+)\/revoke$/);
    if (m === 'POST' && revMatch) {
      requireRole('admin', 'revoke_exception', `exception:${revMatch[1]}`);
      const ex = DB.EXCEPTIONS.find(x => x.id === revMatch[1]);
      if (ex) {
        ex.revoked_at = nowStr();
        ex.revoked_by = state.currentUser.username;
        DB.FINDINGS.forEach(f => { if (ex.finding_keys.includes(f.key)) f.whitelisted = false; });
      }
      writeAudit('revoke_exception', `exception:${revMatch[1]}`, 'ok');
      return { ok: true };
    }

    /* ---------- FORENSIC TRACE (Task 8) ---------- */
    if (m === 'POST' && path === '/api/trace') {
      requireRole('viewer');
      let parsed;
      try {
        parsed = Q.extractTraceParams(body.q || '');
      } catch (err) {
        throw new ApiError(400, 'query_syntax', err.message, { field: 'q', pos: err.pos ?? 0 });
      }
      writeAudit('forensic_trace', body.q.slice(0, 64), 'ok');
      const p = parsed.params;
      const hostCond = p.host;

      // Multi-host mode if no host specified or LIKE/IN
      if (!hostCond || hostCond.op === 'LIKE' || hostCond.op === 'IN') {
        let matchedHosts = DB.HOSTS;
        if (hostCond && hostCond.op === 'LIKE') {
          const rx = new RegExp('^' + String(hostCond.val).replace(/%/g, '.*') + '$', 'i');
          matchedHosts = DB.HOSTS.filter(h => rx.test(h.host));
        }
        return {
          mode: 'multi',
          query_params: p,
          rows: matchedHosts.slice(0, 8).map((h, i) => ({
            host: h.host,
            ip: h.ip,
            verdict: i % 3 === 2 ? 'DROP' : 'ALLOW',
            nat: h.host.startsWith('dock') ? 'DNAT → 172.17.0.4:22' : null,
            confidence: h.data,
            deciding_rule: i % 3 === 2 ? 'POLICY filter:INPUT (DROP)' : 'filter:DOCKER#3 (fp_dock_03)',
            fp: 'fp_dock_03'
          }))
        };
      }

      // Single-host mode
      const h = DB.HOSTS.find(x => x.host === hostCond.val || x.ip === hostCond.val) || DB.HOSTS[1];
      const isPartial = h.data === 'partial';
      return {
        mode: 'single',
        host: h.host,
        ip: h.ip,
        verdict: Number(p.dport.val) === 443 && h.host === 'cmp-hn-12' ? 'ALLOW' : 'ALLOW',
        nat: `DNAT ${p.dst.val}:${p.dport.val} → 172.17.0.4:22`,
        confidence: h.data,
        reasons: isPartial
          ? ['Rule neutron-openvswi-FORWARD#2 dùng match physdev nhưng thiếu bảng bridge fdb trong snapshot']
          : ['Đầy đủ bảng iptables-nft, routing table và socket ss -tulnp tại thời điểm snapshot'],
        steps: [
          { fingerprint: 'fp_dock_03', chain: 'nat:PREROUTING#1', action: 'JUMP', raw: '-m addrtype --dst-type LOCAL -j DOCKER' },
          { fingerprint: 'fp_dock_03', chain: 'nat:DOCKER#3', action: 'DNAT', raw: `-p ${p.proto.val} --dport ${p.dport.val} -j DNAT --to-destination 172.17.0.4:22` },
          { fingerprint: 'fp_fwd_14', chain: 'filter:FORWARD#1', action: 'JUMP', raw: '-j DOCKER' },
          { fingerprint: 'fp_dock_03', chain: 'filter:DOCKER#3', action: 'ACCEPT', raw: '-d 172.17.0.4/32 -p tcp --dport 22 -j ACCEPT' }
        ],
        on_host: {
          iface_in: 'eth0 (10.20.4.27/24)',
          iface_out: 'docker0 → veth88a1c',
          container: isPartial ? null : 'ssh-bastion (alpine/sshd:2.4 · 172.17.0.4)',
          socket: isPartial ? null : `0.0.0.0:${p.dport.val} (LISTEN)`,
          process: isPartial ? null : 'PID 2190 · /usr/bin/docker-proxy (user: root)',
          file: isPartial ? null : { exe: '/usr/bin/docker-proxy', sha256: 'e3b0c44298fc1c149afbf4c8996fb924…7841e464', pkg: 'docker-ce 5:26.1.3-1~ubuntu.22.04' },
          recent_files: isPartial ? [] : ['/etc/ssh/sshd_config (sửa 07/12 22:14)', '/root/.ssh/authorized_keys (sửa 06/12 10:02)'],
          flows: [`${p.src.val}:51422 → 172.17.0.4:22 (ESTABLISHED, conntrack 142 pkts)`]
        }
      };
    }

    /* ---------- GRAPH (Task 9: Neighborhood + 20k Overview) ---------- */
    if (m === 'GET' && path === '/api/graph/neighborhood') {
      requireRole('viewer');
      const depth = Math.min(6, Math.max(1, Number(query.depth) || 1));
      const onlyHigh = query.only_high === true || query.only_high === 'true';
      const onlyNat = query.only_nat === true || query.only_nat === 'true';

      // Review Focus 4: truncated when depth >= 5 and !onlyHigh
      const truncated = depth >= 5 && !onlyHigh;

      // D-205: Edge severity computed dynamically from open, un-whitelisted findings on rule_fp!
      const sevOrder = { Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0 };
      let edges = DB.GRAPH_NEIGHBORS.map(e => {
        const openF = DB.FINDINGS.filter(f => f.rule_fp === e.rule_fp && !f.whitelisted);
        openF.sort((a, b) => (sevOrder[b.severity] || 0) - (sevOrder[a.severity] || 0));
        return { ...e, severity: openF[0] ? openF[0].severity : null };
      });

      if (onlyHigh) edges = edges.filter(e => e.severity === 'High' || e.severity === 'Critical');
      if (onlyNat) edges = edges.filter(e => e.nat);
      if (depth === 1 && query.host) {
        edges = edges.filter(e => e.source === query.host || e.target === query.host);
        if (!edges.length) edges = DB.GRAPH_NEIGHBORS.slice(0, 5);
      }

      const nodeIds = new Set();
      if (query.host) nodeIds.add(query.host);
      edges.forEach(e => { nodeIds.add(e.source); nodeIds.add(e.target); });

      const nodes = [...nodeIds].map(id => {
        const h = DB.HOSTS.find(x => x.host === id);
        if (h) {
          return {
            id: h.host, label: `${h.host}\n${h.ip}`, kind: 'host', ip: h.ip,
            high: h.critical + h.high, med: h.med, rules: h.rules, data: h.data, labels: h.labels
          };
        }
        return { id, label: `Dải mạng\n${id}`, kind: 'range', ip: id, high: 0, med: 0, rules: 0, data: 'full', labels: ['CIDR'] };
      });

      return { nodes, edges, truncated };
    }

    if (m === 'GET' && path === '/api/graph/overview') {
      requireRole('viewer');
      return DB.getOverview20k(state.overviewSeed);
    }

    if (m === 'POST' && path === '/api/graph/overview/relayout') {
      requireRole('operator', 'graph_relayout', 'graph_layout:B-20261208');
      state.overviewSeed++;
      writeAudit('graph_relayout', 'graph_layout:B-20261208', 'ok');
      return DB.getOverview20k(state.overviewSeed);
    }

    /* ---------- INGEST & OPS (Task 10) ---------- */
    const filesMatch = path.match(/^\/api\/batches\/([^/]+)\/files$/);
    if (m === 'GET' && filesMatch) {
      requireRole('operator');
      const st = query.status ?? 'error'; // Default 'error' per D-196
      let list = DB.BATCH_FILES.slice();
      if (st && st !== 'all') list = list.filter(f => f.status === st);
      if (query.error_type) list = list.filter(f => f.error_type === query.error_type);
      if (query.server) list = list.filter(f => f.server.toLowerCase().includes(query.server.toLowerCase()));

      const counts = {};
      DB.BATCH_FILES.filter(f => f.status === 'error').forEach(f => {
        counts[f.error_type] = (counts[f.error_type] || 0) + 1;
      });
      return {
        ...paginate(list, query.page, 50),
        error_types: Object.entries(counts).map(([type, count]) => ({ type, count }))
      };
    }

    const reqMatch = path.match(/^\/api\/batches\/([^/]+)\/requeue$/);
    if (m === 'POST' && reqMatch) {
      requireRole('operator', 'requeue_files', `batch:${reqMatch[1]}`);
      const ids = body.file_ids || [];
      const requeued = [];
      const skipped = [];
      DB.BATCH_FILES.forEach(f => {
        if (ids.includes(f.id) || body.all_matching) {
          if (!f.requeueable) skipped.push(f.id);
          else if (f.status === 'error') {
            f.status = 'done';
            f.last_error = '';
            f.error_type = null;
            requeued.push(f.id);
          }
        }
      });
      writeAudit('requeue_files', `batch:${reqMatch[1]} (${requeued.length} files)`, 'ok');
      return { requeued, skipped };
    }

    if (m === 'POST' && path === '/api/collect-script') {
      requireRole('operator', 'generate_collect_script', `ips:${(body.ips || []).length}`);
      const ips = (body.ips || []).filter(Boolean);
      const script = [
        '#!/usr/bin/env bash',
        '# ItableV2 Offline Snapshot Collector (D-201 — Chỉ sinh script, Web không chạy SSH)',
        'set -euo pipefail',
        'OUT_DIR="./itable_batch_$(date +%Y%m%d_%H%M)"',
        'mkdir -p "$OUT_DIR"',
        `HOSTS=(${ips.map(ip => `"${ip.trim()}"`).join(' ') || '"10.20.4.27" "10.254.171.20"'})`,
        'for H in "${HOSTS[@]}"; do',
        '  echo "[+] Thu thập snapshot từ $H ..."',
        '  ssh -o BatchMode=yes "audit@$H" "sudo /opt/itable/collect-host.sh" > "$OUT_DIR/${H}.tar.gz"',
        'done',
        'echo "[OK] Hoàn tất tại $OUT_DIR — tải thư mục này lên mục Nạp dữ liệu."'
      ].join('\n');
      writeAudit('generate_collect_script', `${ips.length} hosts`, 'ok');
      return { script };
    }

    if (m === 'GET' && path === '/api/ops/events') {
      requireRole('operator');
      return paginate(DB.OPS_EVENTS, query.page, 50);
    }

    const ackMatch = path.match(/^\/api\/ops\/events\/([^/]+)\/ack$/);
    if (m === 'POST' && ackMatch) {
      requireRole('operator', 'ack_ops_event', `ops_event:${ackMatch[1]}`);
      const ev = DB.OPS_EVENTS.find(e => e.id === ackMatch[1]);
      if (ev && !ev.ack_by) {
        ev.ack_by = state.currentUser.username;
        ev.ack_at = new Date().toTimeString().slice(0, 5);
      }
      writeAudit('ack_ops_event', `ops_event:${ackMatch[1]}`, 'ok');
      return { ok: true, event: ev };
    }

    if (m === 'GET' && path === '/api/ops/status') {
      requireRole('operator');
      return {
        workers: [
          { name: 'engine-eval-worker-1', status: 'idle', processed_24h: 10120, mem_mb: 148 },
          { name: 'engine-eval-worker-2', status: 'idle', processed_24h: 9720, mem_mb: 142 },
          { name: 'graph-layout-worker', status: 'ready', processed_24h: 3, mem_mb: 96 }
        ],
        cleanup: { enabled: state.cleanupEnabled ?? true, next_run: '09/12/2026 03:00 (giữ 90 ngày)' },
        inbox_disk: { used_gb: 68.4, total_gb: 200 },
        unacked_count: DB.OPS_EVENTS.filter(e => !e.ack_by).length
      };
    }

    if (m === 'POST' && path === '/api/ops/cleanup-toggle') {
      requireRole('operator', 'toggle_cleanup', `enabled:${body.enabled}`);
      state.cleanupEnabled = !!body.enabled;
      writeAudit('toggle_cleanup', `enabled:${state.cleanupEnabled}`, 'ok');
      return { enabled: state.cleanupEnabled };
    }

    /* ---------- VERSIONED RISK CONFIG (Task 11) ---------- */
    if (m === 'GET' && path === '/api/risk-config') {
      requireRole('viewer');
      return JSON.parse(JSON.stringify(DB.RISK_CONFIG));
    }

    if (m === 'PUT' && path === '/api/risk-config/draft') {
      requireRole('admin', 'save_risk_draft', 'risk_config:draft');
      DB.RISK_CONFIG.draft = {
        updated_by: state.currentUser.username,
        updated_at: nowStr(),
        content: JSON.parse(JSON.stringify(body.content))
      };
      writeAudit('save_risk_draft', 'risk_config:draft', 'ok');
      return JSON.parse(JSON.stringify(DB.RISK_CONFIG));
    }

    if (m === 'POST' && path === '/api/risk-config/apply') {
      requireRole('admin', 'apply_risk_config', `risk_config:v${DB.RISK_CONFIG.active.version + 1}`);
      if (DB.RISK_CONFIG.draft) {
        DB.RISK_CONFIG.active = {
          version: DB.RISK_CONFIG.active.version + 1,
          updated_by: state.currentUser.username,
          updated_at: nowStr(),
          content: DB.RISK_CONFIG.draft.content
        };
        DB.RISK_CONFIG.draft = null;
      }
      writeAudit('apply_risk_config', `risk_config:v${DB.RISK_CONFIG.active.version} (từ đợt sau)`, 'ok');
      return JSON.parse(JSON.stringify(DB.RISK_CONFIG));
    }

    /* ---------- USERS & AUDIT (Task 12) ---------- */
    if (m === 'GET' && path === '/api/users') {
      requireRole('admin');
      return DB.USERS;
    }

    if (m === 'POST' && path === '/api/users') {
      requireRole('admin', 'create_user', `user:${body.username}`);
      if (!body.username?.trim()) throw new ApiError(400, 'invalid_user', 'Tên tài khoản không được rỗng.');
      const temp_password = 'Tmp!' + Math.random().toString(36).slice(2, 8).toUpperCase() + '#9a';
      const newUser = {
        id: 'u' + (DB.USERS.length + 1),
        username: body.username.trim(),
        full_name: body.full_name?.trim() || body.username.trim(),
        role: body.role || 'viewer',
        last_login: 'Chưa đăng nhập',
        status: 'must_change',
        must_change: true,
        locked_minutes: 0,
        disabled: false
      };
      DB.USERS.unshift(newUser);
      writeAudit('create_user', `user:${newUser.username} (role=${newUser.role})`, 'ok');
      return { user: newUser, temp_password };
    }

    const userPatchMatch = path.match(/^\/api\/users\/([^/]+)$/);
    if (m === 'PATCH' && userPatchMatch) {
      requireRole('admin', 'update_user', `user:${userPatchMatch[1]}`);
      const u = DB.USERS.find(x => x.id === userPatchMatch[1]);
      if (!u) throw new ApiError(404, 'not_found', 'Không tìm thấy tài khoản.');

      // Review Focus 5: Protect last active admin!
      const activeAdmins = DB.USERS.filter(x => x.role === 'admin' && !x.disabled);
      if (u.role === 'admin' && activeAdmins.length <= 1 && ((body.role && body.role !== 'admin') || body.disabled === true)) {
        writeAudit('update_user', `user:${u.username} (last_admin_guard)`, 'error');
        throw new ApiError(409, 'last_admin', 'Không thể hạ quyền hoặc khóa tài khoản Admin hoạt động cuối cùng của hệ thống.');
      }

      if (body.role) u.role = body.role;
      if (typeof body.disabled === 'boolean') {
        u.disabled = body.disabled;
        u.status = u.disabled ? 'disabled' : (u.must_change ? 'must_change' : 'active');
      }
      writeAudit('update_user', `user:${u.username}`, 'ok');
      return { user: u };
    }

    const resetPwMatch = path.match(/^\/api\/users\/([^/]+)\/reset-password$/);
    if (m === 'POST' && resetPwMatch) {
      requireRole('admin', 'reset_password', `user:${resetPwMatch[1]}`);
      const u = DB.USERS.find(x => x.id === resetPwMatch[1]);
      const temp_password = 'Rst!' + Math.random().toString(36).slice(2, 8).toUpperCase() + '@7z';
      if (u) { u.must_change = true; u.status = 'must_change'; u.locked_minutes = 0; }
      writeAudit('reset_password', `user:${u?.username}`, 'ok');
      return { temp_password };
    }

    const unlockMatch = path.match(/^\/api\/users\/([^/]+)\/unlock$/);
    if (m === 'POST' && unlockMatch) {
      requireRole('admin', 'unlock_user', `user:${unlockMatch[1]}`);
      const u = DB.USERS.find(x => x.id === unlockMatch[1]);
      if (u) { u.locked_minutes = 0; u.status = 'active'; state.failCounts[u.username] = 0; }
      writeAudit('unlock_user', `user:${u?.username}`, 'ok');
      return { user: u };
    }

    if (m === 'GET' && path === '/api/audit') {
      requireRole('admin');
      let list = DB.AUDIT_LOGS.slice();
      if (query.actor) list = list.filter(a => a.actor.toLowerCase().includes(query.actor.toLowerCase()));
      if (query.action) list = list.filter(a => a.action === query.action);
      if (query.result) list = list.filter(a => a.result === query.result);
      if (query.object) list = list.filter(a => a.object.toLowerCase().includes(query.object.toLowerCase()));
      return paginate(list, query.page, query.page_size || 15);
    }

    if (m === 'POST' && path === '/api/audit/export') {
      requireRole('admin', 'export_audit_csv', `rows:${body.count || 0}`);
      writeAudit('export_audit_csv', `filter:${body.filter || 'all'}`, 'ok');
      return { ok: true };
    }

    throw new ApiError(404, 'not_found', `Endpoint không tồn tại: ${m} ${path}`);
  }

  return { ApiError, state, ROLE_RANK, request, quickSwitchRole, writeAudit };
})();
