/* ==========================================================================
   ItableV2 (007-web) — Main Vue 3.5 Application (17 Screens, 3 Roles, Batches)
   ========================================================================== */
(function () {
  const { createApp, ref, reactive, computed, watch, onMounted, onUnmounted } = Vue;
  const API = window.FWA_API;
  const C = window.FWA_COMPONENTS;

  createApp({
    components: {
      AppIcon: C.AppIcon,
      SeverityPill: C.SeverityPill,
      StatusPill: C.StatusPill,
      ErrorState: C.ErrorState,
      EmptyState: C.EmptyState,
      Pager: C.Pager,
      QueryBox: C.QueryBox,
      HistoryStrip: C.HistoryStrip,
      EvidenceView: C.EvidenceView,
      ExceptionModal: C.ExceptionModal,
      FindingInspector: C.FindingInspector,
      EChartBox: C.EChartBox,
      NeighborhoodGraph: C.NeighborhoodGraph,
      OverviewGraph20k: C.OverviewGraph20k
    },
    setup() {
      /* ---------- Theme (Light / Dark) ---------- */
      const dark = ref(localStorage.getItem('itable_proto_theme') === 'dark');
      const applyTheme = () => {
        document.documentElement.classList.toggle('dark', dark.value);
        localStorage.setItem('itable_proto_theme', dark.value ? 'dark' : 'light');
      };
      onMounted(applyTheme);
      const toggleTheme = () => { dark.value = !dark.value; applyTheme(); };

      /* ---------- Floating Rail ---------- */
      const railHovered = ref(false);

      /* ---------- Session & Role Permissions (D-091, D-208) ---------- */
      const session = reactive({ user: null, recentLogins: [] });
      const roleRank = computed(() => session.user ? (API.ROLE_RANK[session.user.role] || 0) : 0);
      const isOperator = computed(() => roleRank.value >= 2);
      const isAdmin = computed(() => roleRank.value >= 3);

      /* ---------- Batches & URL `?batch=<id>` Sync (Scalable Date/Batch Popover) ---------- */
      const batches = ref([]);
      const batchPopoverOpen = ref(false);
      const batchSearch = ref('');
      const filteredBatches = computed(() => {
        const q = batchSearch.value.trim().toLowerCase();
        return q ? batches.value.filter(b => (b.id + ' ' + b.completed_at).toLowerCase().includes(q)) : batches.value;
      });
      const readUrlBatch = () => {
        const sp = new URLSearchParams(location.search);
        return sp.get('batch') || '';
      };
      const currentBatchId = ref(readUrlBatch());
      const currentBatch = computed(() => batches.value.find(b => b.id === currentBatchId.value) || batches.value[0]);
      // latestBatchId là đợt mới nhất (is_latest), rỗng khi chưa có đợt nào.
      const latestBatchId = computed(() => (batches.value.find(b => b.is_latest) || batches.value[0] || {}).id || '');
      // loadBatches nạp danh sách đợt; đợt đang chọn không còn tồn tại thì về đợt mới nhất.
      const loadBatches = async () => {
        batches.value = await API.request('GET', '/api/batches');
        if (!currentBatchId.value || !batches.value.some(b => b.id === currentBatchId.value)) currentBatchId.value = latestBatchId.value;
      };
      // noBatch: DB chưa có đợt nào nên các màn theo đợt chưa có dữ liệu.
      const noBatch = computed(() => !!session.user && batchesLoaded.value && !batches.value.length);
      const batchesLoaded = ref(false);
      // hostOptions là danh sách host (tối đa 200) của đợt đang xem cho ô chọn host ở So sánh và Graph.
      const hostOptions = ref([]);
      let hostOptionsBatch = null;
      // loadHostOptions nạp toàn bộ host của đợt (API trả tối đa 200 mỗi trang); gọi trùng thì dùng chung một lượt nạp.
      let hostOptionsLoad = null;
      const loadHostOptions = () => {
        const batch = currentBatchId.value;
        if (hostOptionsBatch === batch) return hostOptionsLoad;
        hostOptionsBatch = batch;
        hostOptionsLoad = (async () => {
          const all = [];
          try {
            for (let page = 1; batch; page++) {
              const r = await API.request('GET', '/api/hosts', { query: { batch, page, page_size: 200 } });
              all.push(...r.items);
              if (!r.items.length || all.length >= r.total) break;
            }
            hostOptions.value = all;
          } catch (_) { hostOptions.value = []; hostOptionsBatch = null; }
        })();
        return hostOptionsLoad;
      };
      const isLatestBatch = computed(() => !!currentBatch.value?.is_latest);

      const selectBatch = (bId) => {
        currentBatchId.value = bId;
        batchPopoverOpen.value = false;
        try {
          const url = new URL(location.href);
          if (bId === latestBatchId.value) url.searchParams.delete('batch');
          else url.searchParams.set('batch', bId);
          history.replaceState(null, '', url.toString());
        } catch {}
        loadCurrentPage();
      };

      /* ---------- Hash Router + Role Guard (Review Focus 2) ---------- */
      const ROUTE_MIN_ROLE = {
        overview: 'viewer', hosts: 'viewer', host: 'viewer', diff: 'viewer', rule: 'viewer',
        findings: 'viewer', anomaly: 'viewer', exceptions: 'viewer', search: 'viewer',
        forensic: 'viewer', graph: 'viewer', 'risk-config': 'viewer', account: 'viewer', 'change-password': 'viewer',
        ingest: 'operator', ops: 'operator', errors: 'operator',
        users: 'admin', audit: 'admin'
      };

      const parseHash = () => {
        const raw = location.hash.replace(/^#\/?/, '') || 'overview';
        const [pathPart, qPart] = raw.split('?');
        const segs = pathPart.split('/').map(s => decodeURIComponent(s));
        const query = Object.fromEntries(new URLSearchParams(qPart || ''));
        // Support #/host/<h>/rules/<fp>
        if (segs[0] === 'host' && segs[2] === 'rules' && segs[3]) {
          return { page: 'rule', param: segs[1], sub: segs[3], query };
        }
        const page = segs[0] === 'dashboard' ? 'overview' : (segs[0] || 'overview');
        return { page, param: segs[1] || '', sub: segs[2] || '', query };
      };

      const route = reactive(parseHash());
      const go = (targetHash) => {
        const clean = targetHash.startsWith('#/') ? targetHash : '#/' + targetHash.replace(/^\//, '');
        if (location.hash === clean) loadCurrentPage();
        else location.hash = clean;
      };

      const routeForbidden = computed(() => {
        if (!session.user || route.page === 'login') return false;
        const min = ROUTE_MIN_ROLE[route.page] || 'viewer';
        return (API.ROLE_RANK[session.user.role] || 0) < (API.ROLE_RANK[min] || 1);
      });

      /* ---------- SideRail Menu (Exact 3 groups & role visibility per D-208) ---------- */
      const navGroups = computed(() => {
        const adminGroup = [];
        if (isOperator.value) {
          adminGroup.push({ id: 'ingest', label: 'Nạp dữ liệu', icon: 'upload-cloud' });
          adminGroup.push({ id: 'ops', label: 'Vận hành', icon: 'activity', badge: unackedEventsCount.value });
          adminGroup.push({ id: 'errors', label: 'Nhật ký lỗi', icon: 'file-warning' });
        }
        adminGroup.push({ id: 'risk-config', label: 'Cấu hình rủi ro', icon: 'sliders-horizontal' });
        if (isAdmin.value) {
          adminGroup.push({ id: 'users', label: 'Người dùng', icon: 'users' });
          adminGroup.push({ id: 'audit', label: 'Nhật ký thao tác', icon: 'file-clock' });
        }
        return [
          {
            title: 'Chung',
            items: [
              { id: 'overview', label: 'Tổng quan', icon: 'layout-dashboard' },
              { id: 'hosts', label: 'Host', icon: 'server' },
              { id: 'findings', label: 'Findings', icon: 'shield-alert' },
              { id: 'anomaly', label: 'Anomaly', icon: 'git-branch' },
              { id: 'search', label: 'Tìm rule', icon: 'terminal' }
            ]
          },
          {
            title: 'Phân tích',
            items: [
              { id: 'forensic', label: 'Forensic', icon: 'route' },
              { id: 'graph', label: 'Graph liên server', icon: 'network' },
              { id: 'diff', label: 'So sánh snapshot', icon: 'git-compare' },
              { id: 'exceptions', label: 'Ngoại lệ', icon: 'shield-off' }
            ]
          },
          { title: 'Quản trị', items: adminGroup }
        ];
      });

      const activeNavId = computed(() => {
        if (route.page === 'host') return 'hosts';
        if (route.page === 'rule') return 'findings';
        return route.page;
      });

      /* ---------- Toasts & Clipboard ---------- */
      const toasts = ref([]);
      let toastSeq = 0;
      const notify = (msg, type = 'ok') => {
        const id = ++toastSeq;
        toasts.value.push({ id, msg, type });
        setTimeout(() => { toasts.value = toasts.value.filter(t => t.id !== id); }, 3400);
      };
      const copyText = (t) => {
        if (navigator.clipboard) navigator.clipboard.writeText(String(t));
        notify('Đã sao chép vào bộ nhớ tạm');
      };

      /* ---------- Unacknowledged Ops Events & Open Findings Count ---------- */
      const unackedEventsCount = ref(0);
      const openFindingsCount = ref(0);
      // refreshUnacked cập nhật số sự kiện chưa xác nhận (operator+) và số finding đang mở; lỗi thì bỏ qua.
      const refreshUnacked = async () => {
        try {
          if (isOperator.value) unackedEventsCount.value = (await API.request('GET', '/api/ops/status')).unacked_count;
          if (currentBatchId.value) openFindingsCount.value = (await API.request('GET', '/api/findings', { query: { batch: currentBatchId.value, page_size: 1 } })).total;
        } catch (_) { /* đếm huy hiệu không quan trọng bằng nội dung trang */ }
      };

      // confirmDlg: hộp thoại xác nhận dùng chung (thay window.confirm); askConfirm trả Promise<boolean>.
      const confirmDlg = reactive({ open: false, title: '', message: '', okText: 'Xác nhận', danger: false });
      let confirmResolve = null;
      const askConfirm = (opts) => new Promise(resolve => {
        Object.assign(confirmDlg, { title: '', message: '', okText: 'Xác nhận', danger: false }, opts, { open: true });
        confirmResolve = resolve;
      });
      const answerConfirm = (ok) => { confirmDlg.open = false; if (confirmResolve) confirmResolve(ok); confirmResolve = null; };

      /* ---------- Phân trang: mọi bảng truy vấn hiển thị 15 dòng/trang ---------- */
      const PAGE_SIZE = 15;
      // pageOf cắt một mảng đã nạp đủ theo trang (dùng cho bảng không có API phân trang).
      const pageOf = (arr, page) => (arr || []).slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

      /* ---------- Page Error & Loading ---------- */
      const pageError = ref('');

      /* ==================== 1. LOGIN & ACCOUNT ==================== */
      const loginForm = reactive({ username: '', password: '', error: '', busy: false });
      const doLogin = async () => {
        if (loginForm.busy) return;
        loginForm.error = ''; loginForm.busy = true;
        try {
          const res = await API.request('POST', '/api/login', { body: { username: loginForm.username.trim(), password: loginForm.password } });
          session.user = res.user;
          // Mật khẩu tạm: server chặn mọi API khác (403 must_change_password) nên chưa nạp đợt ở đây.
          if (!res.user.must_change) { await loadBatches(); batchesLoaded.value = true; }
          if (res.user.must_change) {
            notify('Tài khoản dùng mật khẩu tạm — vui lòng đổi mật khẩu', 'err');
            go('change-password');
          } else {
            notify('Đăng nhập thành công');
            go('overview');
          }
        } catch (err) {
          loginForm.error = err.message;
        } finally { loginForm.busy = false; loginForm.password = ''; }
      };
      // loadAccount nạp lại user + 10 lần đăng nhập gần nhất từ GET /api/me (POST /api/login không trả danh sách này).
      const accountState = reactive({ loading: false, err: '' });
      const ROLE_LABELS = { admin: 'Quản trị (admin)', operator: 'Vận hành (operator)', viewer: 'Chỉ xem (viewer)' };
      const loadAccount = async () => {
        accountState.loading = true; accountState.err = '';
        try {
          const me = await API.request('GET', '/api/me');
          session.user = me.user;
          session.recentLogins = me.recent_logins || [];
        } catch (err) { accountState.err = err.message; }
        finally { accountState.loading = false; }
      };
      const doLogout = async () => {
        await API.request('POST', '/api/logout');
        session.user = null; batchesLoaded.value = false; batches.value = [];
        go('login');
      };

      const pwForm = reactive({ oldPw: '', newPw: '', confirmPw: '', err: '', busy: false });
      // changeMyPassword kiểm tra form phía client rồi gọi POST /api/me/password; thành công thì nạp đợt và vào Tổng quan.
      const changeMyPassword = async () => {
        pwForm.err = '';
        if (pwForm.newPw.length < 12) { pwForm.err = 'Mật khẩu mới phải có tối thiểu 12 ký tự.'; return; }
        if (pwForm.newPw !== pwForm.confirmPw) { pwForm.err = 'Mật khẩu nhập lại không khớp.'; return; }
        if (pwForm.newPw === pwForm.oldPw) { pwForm.err = 'Mật khẩu mới phải khác mật khẩu hiện tại.'; return; }
        pwForm.busy = true;
        try {
          await API.request('POST', '/api/me/password', { body: { old_password: pwForm.oldPw, new_password: pwForm.newPw } });
          session.user.must_change = false;
          pwForm.oldPw = ''; pwForm.newPw = ''; pwForm.confirmPw = '';
          notify('Đã đổi mật khẩu thành công');
          // Sau khi đổi mật khẩu tạm mới được gọi API khác: nạp đợt rồi vào Tổng quan.
          if (!batchesLoaded.value) { try { await loadBatches(); } catch (_) {} batchesLoaded.value = true; }
          go('overview');
        } catch (err) { pwForm.err = err.message; }
        finally { pwForm.busy = false; }
      };

      /* ==================== 2. OVERVIEW (Task 3) ==================== */
      const overview = ref(null);
      const loadOverview = async () => {
        overview.value = await API.request('GET', `/api/batches/${currentBatchId.value}/summary`);
      };
      // CHART_FONT là font chữ của biểu đồ, cùng font giao diện.
      const CHART_FONT = "'Source Sans 3', system-ui, sans-serif";
      const overviewBandsChart = computed(() => {
        const sb = overview.value?.score_bands || { low: 0, medium: 0, high: 0, critical: 0 };
        const txt = dark.value ? '#CBD5E1' : '#334155';
        return {
          backgroundColor: 'transparent',
          tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
          textStyle: { fontFamily: CHART_FONT },
          grid: { left: 70, right: 48, top: 12, bottom: 24 },
          xAxis: { type: 'value', axisLabel: { color: txt, fontSize: 11 }, splitLine: { lineStyle: { color: dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9' } } },
          yAxis: { type: 'category', inverse: true, data: ['Critical', 'High', 'Medium', 'Low'], axisLabel: { color: txt, fontSize: 12 }, axisLine: { show: false }, axisTick: { show: false } },
          series: [{
            type: 'bar', barWidth: 18, label: { show: true, position: 'right', color: txt, fontSize: 12 },
            data: [
              { value: sb.critical, itemStyle: { color: '#C62828', borderRadius: [0, 4, 4, 0] } },
              { value: sb.high, itemStyle: { color: '#E0571B', borderRadius: [0, 4, 4, 0] } },
              { value: sb.medium, itemStyle: { color: '#C98A12', borderRadius: [0, 4, 4, 0] } },
              { value: sb.low, itemStyle: { color: '#7A8593', borderRadius: [0, 4, 4, 0] } }
            ]
          }]
        };
      });
      const overviewTrendChart = computed(() => {
        const tr = overview.value?.trend || [];
        const txt = dark.value ? '#8B9BB4' : '#64748B';
        return {
          backgroundColor: 'transparent',
          tooltip: { trigger: 'axis' },
          textStyle: { fontFamily: CHART_FONT },
          legend: { top: 0, right: 0, textStyle: { color: txt, fontSize: 12 } },
          grid: { left: 42, right: 14, top: 32, bottom: 24 },
          xAxis: { type: 'category', data: tr.map(x => x.batch), axisLabel: { color: txt, fontSize: 11 }, axisLine: { show: false }, axisTick: { show: false } },
          yAxis: { type: 'value', axisLabel: { color: txt, fontSize: 11 }, splitLine: { lineStyle: { color: dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9' } } },
          series: [
            { name: 'Host Critical', type: 'line', data: tr.map(x => x.critical_hosts), itemStyle: { color: '#C62828' }, lineStyle: { width: 2 } },
            { name: 'Host High', type: 'line', data: tr.map(x => x.high_hosts), itemStyle: { color: '#E0571B' }, lineStyle: { width: 2 } }
          ]
        };
      });

      // firstHostName lấy tên host đầu tiên của đợt đang xem (mặc định cho Chi tiết host, So sánh, Graph); rỗng nếu chưa có host.
      const firstHostName = async () => {
        const r = await API.request('GET', '/api/hosts', { query: { batch: currentBatchId.value, page: 1, page_size: 1 } });
        return r.items.length ? r.items[0].host : '';
      };

      /* ==================== 3. HOSTS LIST (Task 4) ==================== */
      const hostsState = reactive({ items: [], total: 0, page: 1, q: '', band: '', group: '', data: '', selected: [] });
      // hostLabelOptions: các nhãn đang có ở host của đợt (lấy từ hostOptions), dùng cho ô lọc Nhãn thay danh sách cố định.
      const hostLabelOptions = computed(() => [...new Set(hostOptions.value.flatMap(h => h.labels || []))].sort());
      // hostsFiltered cho biết có bộ lọc nào đang bật (để hiện nút "Xoá lọc").
      const hostsFiltered = computed(() => !!(hostsState.q || hostsState.band || hostsState.group || hostsState.data));
      // loadHosts nạp một trang host theo bộ lọc; fromRoute=true nhận band/group/data/q từ URL (vd. từ Tổng quan) và về trang 1.
      const loadHosts = async (fromRoute = false) => {
        if (fromRoute) {
          hostsState.data = route.query.data || '';
          hostsState.band = route.query.band || '';
          hostsState.group = route.query.group || '';
          hostsState.q = route.query.q || '';
          hostsState.page = 1;
          hostsState.selected = [];
          loadHostOptions();
        }
        const res = await API.request('GET', '/api/hosts', {
          query: { batch: currentBatchId.value, page: hostsState.page, page_size: PAGE_SIZE, q: hostsState.q, band: hostsState.band, group: hostsState.group, data: hostsState.data }
        });
        hostsState.items = res.items;
        hostsState.total = res.total;
      };
      // applyHostFilter về trang 1 và nạp lại khi đổi bộ lọc.
      const applyHostFilter = () => { hostsState.page = 1; hostsState.selected = []; loadHosts().catch(err => notify(err.message, 'err')); };
      // clearHostFilter xoá mọi bộ lọc.
      const clearHostFilter = () => { Object.assign(hostsState, { q: '', band: '', group: '', data: '' }); applyHostFilter(); };
      // toggleSelectAllHosts chọn/bỏ chọn các host trên trang, trừ host đang được phân tích lại.
      const toggleSelectAllHosts = (ev) => {
        hostsState.selected = ev.target.checked ? hostsState.items.filter(h => !h.reanalyzing).map(h => h.host) : [];
      };
      // reanalyzeSelectedHosts đưa host đã chọn vào hàng đợi phân tích lại và báo cả host bị bỏ qua (D-210).
      const reanalyzeSelectedHosts = async () => {
        if (!hostsState.selected.length) return;
        try {
          const res = await API.request('POST', '/api/hosts/reanalyze', { body: { hosts: hostsState.selected, batch: currentBatchId.value } });
          const skipped = (res.skipped || []).length;
          notify(`Đã đưa ${res.queued.length} host vào hàng đợi phân tích lại` + (skipped ? `, bỏ qua ${skipped} host (${res.skipped.map(x => x.host + ': ' + x.reason).join('; ')})` : ''));
          hostsState.selected = [];
          loadHosts();
        } catch (err) { notify(err.message, 'err'); }
      };

      /* ==================== 4. HOST DETAIL 9 TABS, DIFF, RULE DETAIL (Task 5) ==================== */
      // HOST_TAB_GROUPS: 5 nhóm, mỗi tab con là một tab nguồn của API (giữ deep-link #/host/<h>/<tab>).
      const HOST_TAB_GROUPS = [
        ['Overview & Firewall', [['overview', 'Overview'], ['rules', 'Rules'], ['exposure', 'Published ports'], ['snapshots', 'Snapshots'], ['parselog', 'Parse log']]],
        ['Network & Connections', [['interfaces', 'Interfaces'], ['routes', 'Routes'], ['iprules', 'Policy routing'], ['listen', 'Listening ports'], ['flows', 'Connections'], ['vrrp', 'VRRP']]],
        ['System & Services', [['sysctl', 'Sysctl'], ['units', 'Systemd'], ['docker', 'Containers'], ['processes', 'Processes'], ['packages', 'Packages']]],
        ['Access & Security', [['users', 'Accounts'], ['groups', 'Groups'], ['sudo', 'Sudo'], ['pam', 'PAM'], ['sshd', 'SSHD & login.defs'], ['ssh_keys', 'SSH keys'], ['logins', 'Logins']]],
        ['Persistence & Changes', [['persistence', 'Persistence'], ['cron', 'Cron'], ['recentfiles', 'Changed files'], ['hostitems', 'Other host items']]]
      ];
      const HOST_TABS = HOST_TAB_GROUPS.flatMap(([, tabs]) => tabs.map(([key, label]) => [key, label, [key]]));
      // HOST_TAB_ALIAS đổi đường dẫn tab gộp cũ sang tab con đầu tiên tương ứng.
      const HOST_TAB_ALIAS = Object.fromEntries([...HOST_TABS.map(([k]) => [k, k]),
        ['network', 'interfaces'], ['services', 'listen'], ['containers', 'docker'], ['access', 'users'], ['activity', 'persistence']]);
      // rowModal: hộp thoại xem đủ các trường của một dòng bảng inventory (giá trị dài như cmdline, args).
      const rowModal = reactive({ open: false, title: '', columns: [], row: [] });
      // BLOCK_TEXT_COLS là cột của bảng inventory hiển thị chữ thường (còn lại là giá trị kỹ thuật, dùng font mono).
      const BLOCK_TEXT_COLS = new Set(['Thuộc tính', 'Giá trị', 'Severity', 'Nhóm', 'Trạng thái', 'Mô tả', 'Ghi chú', 'Tên']);
      const blockCellIsCode = (col) => !BLOCK_TEXT_COLS.has(col);
      const openRowModal = (blk, row) => Object.assign(rowModal, { open: true, title: blk.title, columns: blk.columns, row: row.slice(0, blk.columns.length) });
      const hostDetail = reactive({
        info: null, tab: 'overview', blocks: [], rules: [], ruleGroupFilter: '', revealed: {},
        ruleQ: '', ruleSeverity: '', ruleAction: '', rulePage: 1, blockQ: {}, blockPage: {}
      });
      // activeHostGroup là nhóm chứa tab đang mở.
      const activeHostGroup = computed(() => HOST_TAB_GROUPS.find(([, tabs]) => tabs.some(([k]) => k === hostDetail.tab)) || HOST_TAB_GROUPS[0]);
      // hostRulesFiltered lọc bảng rule theo nhóm, severity, action và từ khoá (chain/raw/policy).
      const hostRulesFiltered = computed(() => {
        const q = hostDetail.ruleQ.trim().toLowerCase();
        return hostDetail.rules.filter(r =>
          (!hostDetail.ruleGroupFilter || r.group === hostDetail.ruleGroupFilter) &&
          (!hostDetail.ruleSeverity || r.severity === hostDetail.ruleSeverity) &&
          (!hostDetail.ruleAction || r.action === hostDetail.ruleAction) &&
          (!q || `${r.table}:${r.chain}#${r.pos} ${r.raw} ${r.policy || ''}`.toLowerCase().includes(q)));
      });
      const hostRuleActions = computed(() => [...new Set(hostDetail.rules.map(r => r.action).filter(Boolean))].sort());
      // blockRowsFiltered lọc hàng của một bảng inventory theo ô tìm (mọi cột, trừ cột ẩn khoá reveal).
      const blockRowsFiltered = (blk, idx) => {
        const q = (hostDetail.blockQ[idx] || '').trim().toLowerCase();
        if (!q) return blk.rows;
        return blk.rows.filter(row => row.slice(0, blk.columns.length).some(c => String(c).toLowerCase().includes(q)));
      };
      const loadHostDetail = async () => {
        const hName = route.param || await firstHostName();
        if (!hName) { hostDetail.info = null; return; }
        const tab = HOST_TAB_ALIAS[route.sub || 'overview'] || 'overview';
        hostDetail.tab = tab;
        const sources = HOST_TABS.find(t => t[0] === tab)[2];
        const q = { query: { batch: currentBatchId.value } };
        const [info, ...parts] = await Promise.all([
          API.request('GET', `/api/hosts/${hName}`, q),
          ...sources.map(src => API.request('GET', `/api/hosts/${hName}/tab/${src}`, q))
        ]);
        hostDetail.info = info;
        hostDetail.blocks = parts.flatMap(r => r.blocks || []);
        hostDetail.rules = parts.flatMap(r => r.rules || []);
        hostDetail.rulePage = 1; hostDetail.blockQ = {}; hostDetail.blockPage = {};
      };
      const reanalyzeSingleHost = async () => {
        if (!hostDetail.info) return;
        try {
          await API.request('POST', '/api/hosts/reanalyze', { body: { hosts: [hostDetail.info.host], batch: currentBatchId.value } });
          hostDetail.info.reanalyzing = true;
          notify('Đang phân tích lại host ' + hostDetail.info.host + '...');
          setTimeout(() => loadHostDetail(), 1200);
        } catch (err) { notify(err.message, 'err'); }
      };
      const revealCell = async (table, secretKey) => {
        try {
          const res = await API.request('POST', `/api/hosts/${hostDetail.info.host}/reveal`, { body: { table, key: secretKey } });
          hostDetail.revealed[secretKey] = res.value;
          notify('Đã hiển thị giá trị đầy đủ (đã ghi audit_log)');
        } catch (err) { notify(err.message, 'err'); }
      };

      // diffState giữ lựa chọn host/from/to, danh sách snapshot của host (snaps), kết quả diff và trạng thái tải/lỗi.
      const diffState = reactive({ host: '', from: '', to: '', snaps: [], data: null, loading: false, error: '', batch: null });
      // loadDiffSnaps nạp mã snapshot của host từ tab Snapshots (cột "Mã", mới nhất trước) cho hai ô chọn From/To.
      const loadDiffSnaps = async () => {
        const r = await API.request('GET', `/api/hosts/${diffState.host}/tab/snapshots`, { query: { batch: currentBatchId.value } });
        const rows = ((r.blocks || [])[0] || {}).rows || [];
        diffState.snaps = rows.map(row => row[0]);
      };
      // loadDiff nạp snapshot + diff; bỏ from/to thì backend tự chọn hai snapshot gần nhất rồi trả về `from`/`to` đã chọn.
      // resetPair=true khi đổi host: xoá cặp cũ vì mã snapshot chỉ thuộc về host cũ.
      const loadDiff = async (resetPair = false) => {
        if (route.param && route.param !== diffState.host) { diffState.host = route.param; resetPair = true; }
        if (!diffState.host) diffState.host = await firstHostName();
        diffState.error = '';
        await loadHostOptions(); // ô chọn host cần danh sách host của đợt, kể cả khi vào thẳng #/diff
        if (diffState.batch !== currentBatchId.value) { diffState.batch = currentBatchId.value; resetPair = true; } // đổi đợt: cặp cũ có thể không còn
        if (!diffState.host) { diffState.data = null; return; }
        if (resetPair === true) { diffState.from = ''; diffState.to = ''; diffState.snaps = []; }
        diffState.loading = true;
        try {
          if (!diffState.snaps.length) await loadDiffSnaps();
          const q = { batch: currentBatchId.value };
          if (diffState.from) q.from = diffState.from;
          if (diffState.to) q.to = diffState.to;
          const d = await API.request('GET', `/api/hosts/${diffState.host}/diff`, { query: q });
          diffState.from = d.from; diffState.to = d.to; diffState.data = d;
        } catch (err) {
          diffState.data = null;
          diffState.error = err.status === 404 ? 'Host này chưa có đủ hai snapshot để so sánh.' : err.message;
        } finally { diffState.loading = false; }
      };
      // diffTotals tổng +/−/~ của mọi nhóm để hiện ở đầu trang.
      const diffTotals = computed(() => {
        const t = { added: 0, removed: 0, changed: 0 };
        Object.values((diffState.data || {}).summary || {}).forEach(c => { t.added += c.added; t.removed += c.removed; t.changed += c.changed; });
        return t;
      });

      // fmtBytes đổi số byte sang đơn vị dễ đọc (B/KB/MB/GB).
      const fmtBytes = (n) => {
        const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0, v = Number(n) || 0;
        while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
        return (i ? v.toFixed(1) : v) + ' ' + u[i];
      };
      const ruleDetail = ref(null);
      const loadRuleDetail = async () => {
        if (!route.param || !route.sub) { ruleDetail.value = null; return; }
        ruleDetail.value = await API.request('GET', `/api/hosts/${route.param}/rules/${route.sub}`, { query: { batch: currentBatchId.value } });
      };

      /* ==================== 5. FINDINGS, ANOMALY, EXCEPTIONS (Task 6) ==================== */
      const findState = reactive({
        items: [], total: 0, page: 1, severity: '', policy: '', group: '', host: '', lifecycle: '', showWhitelisted: false,
        sevCounts: {}, catalog: [], catalogLoaded: false,
        selectedKey: '', highlightedKey: null, highlightedEntered: false, fullModal: false, secondaryModal: null
      });
      const openFindingWithHighlight = (findingKey) => {
        findState.severity = '';
        findState.policy = '';
        findState.group = '';
        findState.host = '';
        findState.lifecycle = '';
        findState.selectedKey = findingKey;
        findState.highlightedKey = findingKey;
        findState.highlightedEntered = false;
        go('findings');
      };
      const onFindingRowEnter = (key) => {
        if (findState.highlightedKey === key) findState.highlightedEntered = true;
        hoverFinding(key);
      };
      const onFindingRowLeave = (key) => {
        if (findState.highlightedKey === key && findState.highlightedEntered) {
          findState.highlightedKey = null;
          findState.highlightedEntered = false;
        }
      };
      // Danh mục policy (mã + nhóm) lấy từ cấu hình rủi ro đang dùng; nạp một lần cho ô lọc "Mã policy".
      const loadPolicyCatalog = async () => {
        if (findState.catalogLoaded) return;
        try {
          const cfg = await API.request('GET', '/api/risk-config');
          findState.catalog = (cfg.active.content.policy_severities || []).map(p => ({ code: p.code, group: p.group }));
          findState.catalogLoaded = true;
        } catch (e) { findState.catalog = []; }
      };
      // Danh mục theo nhóm; khi đã chọn nhóm thì chỉ hiện mã thuộc nhóm đó.
      const catalogByGroup = computed(() => {
        const out = {};
        findState.catalog.filter(p => !findState.group || p.group === findState.group)
          .forEach(p => { (out[p.group] = out[p.group] || []).push(p.code); });
        return out;
      });
      // Bộ lọc dùng chung cho danh sách và các số đếm (không gồm severity).
      const findingQuery = (forcedGroup) => ({
        batch: currentBatchId.value,
        policy: findState.policy,
        group: forcedGroup || findState.group,
        host: findState.host,
        lifecycle: findState.lifecycle,
        show_whitelisted: findState.showWhitelisted
      });
      // Đếm theo severity bằng total của từng truy vấn page_size=1 (đếm đủ mọi trang, không chỉ trang hiện tại).
      const loadSeverityCounts = async (forcedGroup) => {
        const sevs = ['Critical', 'High', 'Medium', 'Low', 'Info'];
        const totals = await Promise.all(sevs.map(sv =>
          API.request('GET', '/api/findings', { query: { ...findingQuery(forcedGroup), severity: sv, page_size: 1 } }).then(r => r.total)));
        sevs.forEach((sv, i) => { findState.sevCounts[sv] = totals[i]; });
      };
      // keepPage=true chỉ khi bấm chuyển trang; đổi bộ lọc thì về trang 1.
      const loadFindings = async (forcedGroup = null, keepPage = false) => {
        if (!keepPage) findState.page = 1;
        loadPolicyCatalog();
        const res = await API.request('GET', '/api/findings', {
          query: { ...findingQuery(forcedGroup), severity: findState.severity, page: findState.page, page_size: PAGE_SIZE }
        });
        findState.items = res.items;
        findState.total = res.total;
        if (!keepPage) loadSeverityCounts(forcedGroup);
        if (res.items.length && !res.items.some(x => x.key === findState.selectedKey)) {
          findState.selectedKey = res.items[0].key;
        }
      };
      const activeFinding = computed(() => findState.items.find(f => f.key === findState.selectedKey) || findState.items[0] || null);
      // Tổng = cộng 5 severity (không đổi khi đang lọc một severity); số theo severity lấy từ sevCounts (đếm toàn bộ, không theo trang).
      const findingCounts = computed(() => {
        const c = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0, ...findState.sevCounts };
        return { ...c, total: c.Critical + c.High + c.Medium + c.Low + c.Info };
      });
      let hoverTimer = null;
      const hoverFinding = (k) => { clearTimeout(hoverTimer); hoverTimer = setTimeout(() => { findState.selectedKey = k; }, 45); };

      // Anomaly (D-105, D-112): mặc định "Theo finding"; "Theo rule che" gom theo rule che chính.
      const ANOM_POLICIES = ['SHADOWED', 'DEAD-AFTER-DROP', 'REDUNDANT', 'DUPLICATE'];
      const SEV_RANK = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };
      const anomViewMode = ref('by-finding'); // 'by-finding' | 'by-shadower'
      const anomShadowerData = reactive({ groups: [], total_groups: 0, unreachable_chains: [] });
      const anomOpen = ref([]);    // khoá nhóm rule che đang mở: "host|shadower_fp"
      const anomChecked = ref([]); // finding đang chọn để chấp nhận rủi ro hàng loạt (D-114)
      const anomGroupKey = (g) => g.host + '|' + g.shadower_fp;
      // Nhóm rule che kèm severity cao nhất trong nhóm (D-112).
      const anomGroups = computed(() => anomShadowerData.groups.map(g => ({
        ...g,
        topSeverity: g.findings.reduce((m, f) => (SEV_RANK[f.severity] || 0) > (SEV_RANK[m] || 0) ? f.severity : m, 'Info')
      })));
      const toggleAnomGroup = (g) => {
        const k = anomGroupKey(g);
        anomOpen.value = anomOpen.value.includes(k) ? anomOpen.value.filter(x => x !== k) : [...anomOpen.value, k];
      };
      const loadAnomaly = async (keepPage = false) => {
        // Bộ lọc dùng chung với Findings; mã policy ngoài 4 mã Anomaly sẽ làm trang trống nên bỏ.
        if (findState.policy && !ANOM_POLICIES.includes(findState.policy)) findState.policy = '';
        anomChecked.value = [];
        const [, sh] = await Promise.all([
          loadFindings('anomaly', keepPage),
          API.request('GET', '/api/anomalies/by-shadower', { query: { batch: currentBatchId.value } })
        ]);
        anomShadowerData.groups = sh.groups || [];
        anomShadowerData.total_groups = sh.total_groups || 0;
        anomShadowerData.unreachable_chains = sh.unreachable_chains || [];
      };
      // Phím ↑↓ đổi finding đang chọn ở chế độ Theo finding (D-113).
      const anomKeyNav = (e) => {
        if (route.page !== 'anomaly' || anomViewMode.value !== 'by-finding' || !findState.items.length) return;
        if (['INPUT', 'SELECT', 'TEXTAREA'].includes(e.target.tagName)) return;
        const d = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
        if (!d) return;
        e.preventDefault();
        const i = findState.items.findIndex(f => f.key === findState.selectedKey);
        const n = Math.min(findState.items.length - 1, Math.max(0, i + d));
        findState.selectedKey = findState.items[n].key;
      };
      onMounted(() => window.addEventListener('keydown', anomKeyNav));
      onUnmounted(() => window.removeEventListener('keydown', anomKeyNav));

      const exceptionsList = ref([]);
      const excPage = reactive({ page: 1, total: 0 });
      const excModal = reactive({ open: false, keys: [] });
      // Bộ lọc trạng thái trang Ngoại lệ (D-114): hiệu lực / sắp hết hạn 14 ngày / hết hạn / đã thu hồi.
      const EXC_FILTERS = [['all', 'Tất cả'], ['active', 'Đang hiệu lực'], ['expiring', 'Sắp hết hạn (14 ngày)'], ['expired', 'Hết hạn'], ['revoked', 'Đã thu hồi']];
      const excFilter = ref('all');
      const openExceptionModal = (keys) => { excModal.keys = Array.isArray(keys) ? keys : [keys]; excModal.open = true; };
      // Suy ra trạng thái của một ngoại lệ từ revoked_at và expires_at (so với hôm nay).
      const excStatus = (ex) => {
        if (ex.revoked_at) return 'revoked';
        const days = Math.ceil((new Date(ex.expires_at + 'T23:59:59') - new Date()) / 86400000);
        if (days < 0) return 'expired';
        return days <= 14 ? 'expiring' : 'active';
      };
      const EXC_STATUS_UI = {
        active: ['OK', 'Hiệu lực'], expiring: ['MEDIUM', 'Sắp hết hạn'],
        expired: ['DISABLED', 'Hết hạn'], revoked: ['ERROR', 'Đã thu hồi']
      };
      // Danh sách đang hiển thị sau khi lọc theo trạng thái.
      const exceptionsShown = computed(() => exceptionsList.value.filter(ex => excFilter.value === 'all' || excStatus(ex) === excFilter.value));
      const loadExceptions = async () => {
        const res = await API.request('GET', '/api/exceptions', { query: { page: excPage.page, page_size: PAGE_SIZE } });
        exceptionsList.value = res.items;
        excPage.total = res.total;
      };
      const revokeException = async (id) => {
        if (!await askConfirm({ title: 'Thu hồi ngoại lệ ' + id, message: 'Các finding thuộc ngoại lệ này sẽ hiện lại ở lần phân tích sau.', okText: 'Thu hồi', danger: true })) return;
        await API.request('POST', `/api/exceptions/${id}/revoke`);
        notify('Đã thu hồi ngoại lệ ' + id);
        loadExceptions();
      };

      /* ==================== 6. RULE SEARCH (Task 7: WHERE + 10 rows/page) ==================== */
      const searchState = reactive({
        q: "port = 22 AND policy = 'PUB-SVC'",
        presets: [
          "port = 22 AND policy = 'PUB-SVC'",
          "severity = 'High' OR severity = 'Critical'",
          "(src = '10.20.0.0/16' OR src = '0.0.0.0/0') AND action != 'DROP'",
          "host LIKE 'dock-%'"
        ],
        items: [], total: 0, page: 1, chart: [], error: null
      });
      const runRuleSearch = async (resetPage = false) => {
        if (resetPage) searchState.page = 1;
        searchState.error = null;
        try {
          const res = await API.request('GET', '/api/rules/search', { query: { q: searchState.q, page: searchState.page, page_size: PAGE_SIZE, batch: currentBatchId.value } });
          searchState.items = res.items;
          searchState.total = res.total;
          searchState.chart = res.chart;
        } catch (err) {
          if (err.code === 'query_syntax') {
            // Lỗi cú pháp: xoá kết quả cũ để không hiển thị dữ liệu của truy vấn trước dưới thông báo lỗi.
            searchState.error = { message: err.message, pos: err.pos };
            searchState.items = []; searchState.total = 0; searchState.chart = [];
          } else pageError.value = err.message;
        }
      };
      const searchChartOpt = computed(() => {
        const txt = dark.value ? '#8B9BB4' : '#64748B';
        return {
          backgroundColor: 'transparent',
          tooltip: { trigger: 'axis' },
          grid: { left: 36, right: 12, top: 12, bottom: 22 },
          xAxis: { type: 'category', data: searchState.chart.map(c => c.batch), axisLabel: { color: txt, fontSize: 11 }, axisLine: { show: false }, axisTick: { show: false } },
          yAxis: { type: 'value', axisLabel: { color: txt, fontSize: 11 }, splitLine: { lineStyle: { color: dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9' } } },
          series: [{ type: 'bar', barWidth: '42%', data: searchState.chart.map(c => c.count), itemStyle: { color: dark.value ? '#38BDF8' : '#4F46E5', borderRadius: [6, 6, 0, 0] } }]
        };
      });

      /* ==================== 7. FORENSIC (Task 8) ==================== */
      const forensicState = reactive({
        q: "src = '203.0.113.7' AND dst = '10.20.4.27' AND proto = 'tcp' AND dport = 8022 AND host = 'dock-hn-07'",
        presets: [
          "src = '203.0.113.7' AND dst = '10.20.4.27' AND proto = 'tcp' AND dport = 8022 AND host = 'dock-hn-07'",
          "src = '172.16.8.21' AND dst = '10.20.5.3' AND proto = 'tcp' AND dport = 6443 AND host = 'cmp-hn-12'",
            "src = '203.0.113.7' AND dst = '10.20.4.27' AND proto = 'tcp' AND dport = 8022 AND host LIKE 'dock-%'"
        ],
        error: null,
        result: null,
        page: 1
      });
      const runForensic = async () => {
        forensicState.error = null;
        try {
          forensicState.result = await API.request('POST', '/api/trace', { body: { q: forensicState.q } });
          forensicState.page = 1;
        } catch (err) {
          if (err.code === 'query_syntax') forensicState.error = { message: err.message, pos: err.pos };
          else notify(err.message, 'err');
        }
      };
      // Khối on_host của kết quả single (null khi thiếu dữ liệu).
      const ohost = computed(() => (forensicState.result && forensicState.result.on_host) || null);

      // Dựng lại truy vấn cho một host từ query_params của kết quả multi (host = tên host được bấm).
      const drillForensicHost = (hName) => {
        const qp = (forensicState.result && forensicState.result.query_params) || {};
        const str = (k) => `${k} = '${String(qp[k]).replace(/'/g, "''")}'`;
        const conds = ['src', 'dst', 'proto'].filter(k => qp[k] != null && qp[k] !== '').map(str);
        if (qp.dport != null && qp.dport !== '') conds.push(`dport = ${Number(qp.dport)}`);
        conds.push(`host = '${String(hName).replace(/'/g, "''")}'`);
        if (qp.time) conds.push(str('time'));
        forensicState.q = conds.join(' AND ');
        runForensic();
      };

      // Hiển thị NAT: backend trả {dnat_to, snat}; bản mock trả chuỗi.
      const fmtNat = (nat) => {
        if (!nat) return '';
        if (typeof nat === 'string') return nat;
        return [nat.dnat_to && `DNAT → ${nat.dnat_to}`, nat.snat && `SNAT ${nat.snat}`].filter(Boolean).join(' · ');
      };
      // Hiển thị một mục on_host (container/socket/process) dạng chuỗi; null → ''.
      const fmtOnHost = (kind, v) => {
        if (v == null || v === '') return '';
        if (typeof v === 'string') return v;
        if (kind === 'container') return `${v.name || v.id} (${String(v.id || '').slice(0, 12)} · ${v.network_mode || '—'})`;
        if (kind === 'socket') return `${v.bind_addr}:${v.port}/${v.proto}${v.user ? ' · ' + v.user : ''}`;
        if (kind === 'process') return `${v.name || '—'} · ${v.exe || '—'}${v.user ? ' (user: ' + v.user + ')' : ''}${v.unit ? ' · ' + v.unit : ''}`;
        return JSON.stringify(v);
      };
      // File cấu hình sửa gần đây: {path, mtime} hoặc chuỗi.
      const fmtRecentFile = (f) => (typeof f === 'string' ? f : `${f.path}${f.mtime ? ' (sửa ' + f.mtime + ')' : ''}`);
      // Luồng đã thấy: {proto,src,dst,dport,state,process,direction,times_seen} hoặc chuỗi.
      const fmtFlow = (f) => (typeof f === 'string' ? f
        : `${f.src} → ${f.dst}:${f.dport ?? '*'} (${f.proto}${f.state ? ' ' + f.state : ''}${f.direction ? ' · ' + f.direction : ''}${f.process ? ' · ' + f.process : ''}) ×${f.times_seen}`);
      // Verdict null = engine không kết luận được.
      const fmtVerdict = (v) => v || 'UNKNOWN';

      /* ==================== 8. GRAPH (Task 9: Neighborhood + 20k Overview) ==================== */
      const graphState = reactive({
        tab: 'neighborhood', // 'neighborhood' | 'overview'
        host: '',
        depth: 1,
        onlyHigh: false,
        onlyNat: false,
        neighborhood: { nodes: [], edges: [], truncated: false },
        centerInfo: null,
        overview: { total_nodes: 0, nodes: [], edges: [] }
      });
      const loadGraph = async () => {
        if (route.query.host) graphState.host = route.query.host;
        if (route.query.tab) graphState.tab = route.query.tab;
        await loadHostOptions();
        if (graphState.tab === 'neighborhood') {
          loadAssets().catch(() => {});
          if (!graphState.host) graphState.host = hostOptions.value[0]?.host || await firstHostName();
          if (!graphState.host) return;
          graphState.neighborhood = await API.request('GET', '/api/graph/neighborhood', {
            query: { host: graphState.host, depth: graphState.depth, only_high: graphState.onlyHigh, only_nat: graphState.onlyNat, batch: currentBatchId.value }
          });
          // Số Critical/High của host trung tâm lấy từ danh sách host (nút graph không tách Critical).
          const found = await API.request('GET', '/api/hosts', { query: { batch: currentBatchId.value, q: graphState.host, page: 1, page_size: 20 } });
          graphState.centerInfo = found.items.find(h => h.host === graphState.host || h.ip === graphState.host) || null;
        } else {
          graphState.overview = await API.request('GET', '/api/graph/overview', { query: { batch: currentBatchId.value } });
        }
      };
      watch(() => [graphState.tab, graphState.host, graphState.depth, graphState.onlyHigh, graphState.onlyNat], () => {
        if (route.page === 'graph') loadGraph();
      });
      const expandGraphNode = (nodeId) => {
        // Nút host có id là IP; tên host là dòng đầu của nhãn.
        const node = graphState.neighborhood.nodes.find(n => n.id === nodeId);
        if (node && node.kind === 'host') graphState.host = String(node.label).split('\n')[0];
        else if (!node) graphState.host = nodeId;
        graphState.depth = Math.min(6, graphState.depth + 1);
        notify(`Đã mở rộng lân cận tầng ${graphState.depth} quanh ${graphState.host}`);
      };
      const relayoutOverview = async () => {
        graphState.overview = await API.request('POST', '/api/graph/overview/relayout');
        notify(`Đã tính lại bố cục ForceAtlas2 cho ${(graphState.overview.total_nodes || 0).toLocaleString('vi')} server`);
      };

      /* ==================== 9. INGEST & OPS (Task 10) ==================== */
      // INGEST_STATUS ánh xạ trạng thái file của Ingestion (D-069) sang nhãn tiếng Việt (D-196).
      const INGEST_STATUS = {
        queued: 'Chờ', processing: 'Đang nạp', loaded: 'Đã nạp', failed: 'Lỗi',
        collection_failed: 'Thu thập lỗi', rejected_stale: 'Snapshot cũ', skipped_duplicate: 'Trùng server'
      };
      const ingestStatusLabel = (s) => INGEST_STATUS[s] || s;
      const ingestState = reactive({
        statusFilter: 'error', errorType: '', serverQ: '', page: 1, total: 0, files: [], errorTypes: [], selectedIds: [],
        batchFiles: 0, batchErrors: 0, loadingFiles: false,
        uploadedCount: 0, uploading: false, ipInput: '', generatedScript: '',
        pendingBatch: ''   // đợt vừa tải lên, chưa đóng (API /api/batches chỉ trả đợt đã hoàn tất)
      });
      // ingestStatusOptions là các trạng thái cho bộ lọc: "Chỉ lỗi" (mặc định), "Tất cả" và từng trạng thái đơn lẻ.
      const ingestStatusOptions = [{ value: 'error', label: 'Chỉ lỗi (mặc định)' }, { value: 'all', label: 'Tất cả file' }]
        .concat(Object.keys(INGEST_STATUS).map(k => ({ value: k, label: INGEST_STATUS[k] })));
      // loadIngestProgress đếm tổng file và số file lỗi của đợt để vẽ thanh tiến độ thật (D-196).
      const loadIngestProgress = async () => {
        const base = `/api/batches/${currentBatchId.value}/files`;
        try {
          const [all, err] = await Promise.all([
            API.request('GET', base, { query: { status: 'all', page: 1, page_size: 1 } }),
            API.request('GET', base, { query: { status: 'error', page: 1, page_size: 1 } })
          ]);
          ingestState.batchFiles = all.total; ingestState.batchErrors = err.total;
        } catch (_) { ingestState.batchFiles = 0; ingestState.batchErrors = 0; }
      };
      // loadIngest nạp danh sách file của đợt đang xem; chưa có đợt thì để trống (vẫn tải thư mục lên được).
      const loadIngest = async (keepPage = false) => {
        if (keepPage !== true) ingestState.page = 1;
        if (!currentBatchId.value) {
          Object.assign(ingestState, { files: [], errorTypes: [], selectedIds: [], total: 0, batchFiles: 0, batchErrors: 0 });
          return;
        }
        ingestState.loadingFiles = true;
        try {
          const res = await API.request('GET', `/api/batches/${currentBatchId.value}/files`, {
            query: { status: ingestState.statusFilter, error_type: ingestState.errorType, server: ingestState.serverQ, page: ingestState.page, page_size: PAGE_SIZE }
          });
          ingestState.files = res.items;
          ingestState.total = res.total;
          ingestState.errorTypes = res.error_types;
          ingestState.selectedIds = [];
          if (keepPage !== true) loadIngestProgress();
        } catch (err) { notify(err.message, 'err'); }
        finally { ingestState.loadingFiles = false; }
      };
      // loadIngestDebounced chờ người dùng ngừng gõ ô lọc server rồi mới gọi API.
      let ingestTimer = null;
      const loadIngestDebounced = () => { clearTimeout(ingestTimer); ingestTimer = setTimeout(() => loadIngest(), 300); };
      // selectBatch chuyển sang xem đợt khác trong trang Nạp dữ liệu.
      const selectIngestBatch = async (id) => { currentBatchId.value = id; ingestState.errorType = ''; await loadIngest(); };
      // watchPendingBatch hỏi lại mỗi 3 giây (khi đang ở trang Nạp dữ liệu) cho tới khi đợt vừa tải lên đóng xong,
      // để danh sách đợt và tiến độ tự cập nhật mà không cần tải lại trang. Dừng sau 2 giờ hoặc khi rời trang.
      let pendingTimer = null;
      const watchPendingBatch = (id) => {
        clearTimeout(pendingTimer);
        ingestState.pendingBatch = id;
        const started = Date.now();
        const tick = async () => {
          if (ingestState.pendingBatch !== id) return;
          if (route.page !== 'ingest' || Date.now() - started > 2 * 3600 * 1000) { ingestState.pendingBatch = ''; return; }
          try {
            await loadBatches();
            if (batches.value.some(b => b.id === id)) { ingestState.pendingBatch = ''; currentBatchId.value = id; notify(`Đợt ${id} đã đóng xong`); await loadIngest(); return; }
            await loadIngestProgress();
          } catch (_) { /* lỗi mạng tạm thời: thử lại ở lần sau */ }
          pendingTimer = setTimeout(tick, 3000);
        };
        pendingTimer = setTimeout(tick, 3000);
      };
      // onFolderSelect gửi mọi file của thư mục chọn trong một request multipart (D-216) rồi chuyển sang đợt mới.
      const onFolderSelect = async (ev) => {
        const files = Array.from(ev.target.files || []);
        if (!files.length) return;
        ingestState.uploading = true;
        ingestState.uploadedCount = files.length;
        try {
          const form = new FormData();
          files.forEach(f => form.append('files', f, f.webkitRelativePath || f.name));
          const res = await API.request('POST', '/api/uploads', { form });
          notify(`Đã nạp ${res.files} file snapshot vào đợt ${res.batch_id}`);
          await loadBatches();
          currentBatchId.value = res.batch_id;
          await loadIngest();
          watchPendingBatch(res.batch_id);
        } catch (err) { notify(err.message, 'err'); }
        finally { ingestState.uploading = false; ev.target.value = ''; }
      };
      // Danh bạ tài sản IP–service: xem (GET /api/assets) và nạp file JSON ghi đè (POST /api/assets, admin).
      const assetsState = reactive({ total: 0, loaded_at: '', source: '', items: [], loading: false });
      const loadAssets = async () => {
        try { Object.assign(assetsState, await API.request('GET', '/api/assets')); }
        catch (err) { notify(err.message, 'err'); }
      };
      const onAssetsSelect = async (ev) => {
        const file = (ev.target.files || [])[0];
        if (!file) return;
        assetsState.loading = true;
        try {
          const form = new FormData();
          form.append('file', file, file.name);
          const res = await API.request('POST', '/api/assets', { form });
          notify(`Đã nạp ${res.loaded} IP từ ${res.source}`);
          await loadAssets();
        } catch (err) { notify(err.message, 'err'); }
        finally { assetsState.loading = false; ev.target.value = ''; }
      };
      // forceCloseBatch đóng cưỡng bức đợt đang xem (POST /api/batches/{id}/force-close).
      const forceCloseBatch = async () => {
        if (!currentBatchId.value) return;
        if (!await askConfirm({ title: 'Đóng cưỡng bức đợt ' + currentBatchId.value, message: 'File chưa xử lý xong sẽ bị bỏ. Thao tác được ghi audit_log.', okText: 'Đóng cưỡng bức', danger: true })) return;
        try {
          await API.request('POST', `/api/batches/${currentBatchId.value}/force-close`);
          notify('Đã đóng cưỡng bức đợt ' + currentBatchId.value);
          await loadBatches();
          loadIngest();
        } catch (err) { notify(err.message, 'err'); }
      };
      const selectAllRequeueable = () => {
        ingestState.selectedIds = ingestState.files.filter(f => f.requeueable).map(f => f.id);
      };
      const requeueSelected = async (allMatching = false) => {
        if (!currentBatchId.value) return;
        if (allMatching && !await askConfirm({ title: 'Requeue theo bộ lọc', message: 'Đưa lại hàng đợi mọi file lỗi khớp bộ lọc hiện tại (không chỉ trang đang xem).', okText: 'Requeue tất cả' })) return;
        if (!allMatching && !ingestState.selectedIds.length) return;
        let res;
        try {
          res = await API.request('POST', `/api/batches/${currentBatchId.value}/requeue`, {
            body: { file_ids: ingestState.selectedIds, all_matching: allMatching }
          });
        } catch (err) { notify(err.message, 'err'); return; }
        notify(`Đã Requeue ${res.requeued.length} file` + (res.skipped.length ? ` (bỏ qua ${res.skipped.length} file không hỗ trợ requeue)` : ''));
        loadIngest();
      };
      const genCollectScript = async () => {
        const ips = ingestState.ipInput.split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean);
        if (!ips.length) { notify('Nhập ít nhất một IP', 'err'); return; }
        try {
          const res = await API.request('POST', '/api/collect-script', { body: { ips } });
          ingestState.generatedScript = res.script;
        } catch (err) { notify(err.message, 'err'); }
      };

      const opsState = reactive({ events: [], total: 0, page: 1, status: null, openIds: [] });
      // toggleEventDetail bật/tắt khung chi tiết (kind, đợt, host, raw payload) của một sự kiện vận hành.
      const toggleEventDetail = (id) => {
        const i = opsState.openIds.indexOf(id);
        if (i >= 0) opsState.openIds.splice(i, 1); else opsState.openIds.push(id);
      };
      const loadOps = async () => {
        const [evRes, stRes] = await Promise.all([
          API.request('GET', '/api/ops/events', { query: { page: opsState.page, page_size: PAGE_SIZE } }),
          API.request('GET', '/api/ops/status')
        ]);
        opsState.events = evRes.items;
        opsState.total = evRes.total;
        opsState.status = stRes;
        refreshUnacked();
        loadHostOptions();
      };
      // isAckable cho biết sự kiện có cần xác nhận không: chỉ mức High/Medium (error/warning, D-197).
      const isAckable = (ev) => ev.level === 'High' || ev.level === 'Medium';
      // ackEvent xác nhận một sự kiện; lỗi (vd đã có người xác nhận, 409) hiện toast rồi nạp lại danh sách.
      const ackEvent = async (id) => {
        try {
          await API.request('POST', `/api/ops/events/${id}/ack`);
          notify('Đã xác nhận sự kiện ' + id);
        } catch (err) { notify(err.message, 'err'); }
        loadOps();
      };
      // toggleCleanup bật/tắt lịch dọn dẹp rồi nạp lại trạng thái để lấy next_run mới từ server.
      const toggleCleanup = async () => {
        const next = !opsState.status.cleanup.enabled;
        try {
          await API.request('POST', '/api/ops/cleanup-toggle', { body: { enabled: next } });
          notify(next ? 'Đã bật lịch dọn dẹp tự động' : 'Đã tạm tắt lịch dọn dẹp');
        } catch (err) { notify(err.message, 'err'); }
        loadOps();
      };
      // diskPct trả % dung lượng inbox đã dùng (0 nếu server chưa đọc được tổng dung lượng).
      const diskPct = computed(() => {
        const d = opsState.status && opsState.status.inbox_disk;
        return d && d.total_gb > 0 ? Math.min(100, Math.round(d.used_gb / d.total_gb * 100)) : 0;
      });

      /* ---------- Nhật ký lỗi (D-281): nạp / engine / worker / web sai ở bước nào, vì sao ---------- */
      // ERROR_SOURCE ánh xạ nguồn lỗi (error_log.source) sang nhãn tiếng Việt.
      const ERROR_SOURCE = { ingest_file: 'Nạp file', eval_queue: 'Đánh giá (engine)', worker: 'Worker / chốt đợt', web: 'Web' };
      const errorSourceLabel = (s) => ERROR_SOURCE[s] || s;
      // STAGE_LABEL đổi mã bước lỗi (error_log.stage) sang lời dễ hiểu; mã nhóm dùng khi không có mã chi tiết.
      const STAGE_LABEL = {
        'scan': 'Quét đợt', 'scan.header': 'Đọc đầu file', 'scan.duplicate': 'Trùng server trong đợt',
        'parse': 'Đọc file', 'parse.read': 'Mở file', 'parse.meta': 'Đọc thông tin máy', 'parse.classify': 'Chia mục trong file',
        'parse.rulesets': 'Đọc bộ rule', 'parse.assemble': 'Ghép dữ liệu',
        'load': 'Ghi vào DB', 'load.commit': 'Lưu vào DB', 'load.batch': 'Ghi đợt', 'load.collected_at': 'Kiểm tra giờ thu thập',
        'load.server': 'Ghi server', 'load.warnings': 'Ghi cảnh báo', 'load.ingest_file': 'Cập nhật trạng thái file',
        'load.enqueue_eval': 'Xếp lịch đánh giá', 'load.snapshot': 'Ghi snapshot', 'load.tier2': 'Ghi rule',
        'load.manifest': 'Ghi danh sách mục', 'load.ruleset_meta': 'Ghi thông tin bộ rule', 'load.tier3': 'Ghi thông tin hệ thống',
        'load.aux': 'Ghi dữ liệu phụ',
        'engine': 'Engine', 'engine.args': 'Engine: tham số', 'engine.start': 'Engine: không chạy được', 'engine.timeout': 'Engine: quá thời gian',
        'engine.output': 'Engine: kết quả hỏng', 'engine.db.open': 'Engine: kết nối DB', 'engine.config': 'Engine: đọc cấu hình rủi ro',
        'engine.input': 'Engine: đọc dữ liệu host', 'engine.db.snapshot': 'Engine: đọc snapshot', 'engine.db.last_run': 'Engine: đọc lần chạy trước',
        'engine.reuse.write': 'Engine: dùng lại kết quả cũ', 'engine.reuse.counts': 'Engine: dùng lại kết quả cũ',
        'engine.evaluate': 'Engine: đánh giá', 'engine.reach': 'Engine: tính đường đi gói tin', 'engine.postprocess': 'Engine: tổng hợp',
        'engine.edges': 'Engine: tính cạnh graph', 'engine.write': 'Engine: ghi kết quả',
        'eval': 'Sau đánh giá', 'eval.reactivate': 'Mở lại host', 'eval.collection_failed': 'Ghi host thu thập lỗi',
        'eval.config_version': 'Đọc phiên bản cấu hình', 'eval.done': 'Đánh dấu xong', 'eval.lifecycle.finding': 'Cập nhật vòng đời finding',
        'eval.lifecycle.edge': 'Cập nhật cạnh graph', 'eval.incomplete': 'Ghi cảnh báo thiếu dữ liệu',
        'batch.close': 'Chốt đợt', 'batch.close.image': 'Chốt đợt: lưu ảnh đợt', 'batch.close.absent': 'Chốt đợt: đánh dấu host vắng',
        'batch.close.summary': 'Chốt đợt: tổng hợp', 'batch.close.score': 'Chốt đợt: chấm điểm host', 'batch.close.complete': 'Chốt đợt: hoàn tất',
        'batch.maintenance': 'Dọn dẹp sau đợt',
        'worker.crash': 'Worker dừng đột ngột', 'worker.memory': 'Worker vượt bộ nhớ', 'supervisor': 'Điều phối worker'
      };
      // stageLabel trả tên bước dễ hiểu; mã có tham số (vd parse.section:IPTABLES, engine.policy:SHADOWED, web:GET /api/x) ghép tên kèm tham số.
      const stageLabel = (code) => {
        if (!code) return '—';
        if (STAGE_LABEL[code]) return STAGE_LABEL[code];
        const [base, arg] = [code.split(':')[0], code.slice(code.indexOf(':') + 1)];
        if (base === 'parse.section') return 'Đọc mục ' + arg;
        if (base === 'parse.rulesets') return 'Đọc bộ rule ' + arg;
        if (base === 'engine.policy') return 'Engine: chạy policy ' + arg;
        if (base === 'web') return 'Trang web (' + arg + ')';
        const prefix = Object.keys(STAGE_LABEL).filter(k => code.startsWith(k + '.')).sort((a, b) => b.length - a.length)[0];
        return prefix ? STAGE_LABEL[prefix] : code;
      };
      // plainError bỏ tiền tố "[bước] Kiểu: " của chuỗi lỗi, thay bằng tên bước dễ hiểu; limit>0 thì cắt bớt.
      const plainError = (text, limit = 0) => {
        const m = /^\[([^\]]+)\]\s+[^:\s]+:\s*([\s\S]*)$/.exec(String(text || ''));
        const out = m ? `${stageLabel(m[1])}: ${m[2]}` : String(text || '');
        return limit && out.length > limit ? out.slice(0, limit) + '…' : out;
      };
      // INGEST_ERROR_LABEL đổi mã lý do lỗi của file nạp sang lời dễ hiểu.
      const INGEST_ERROR_LABEL = {
        header_missing: 'Thiếu thông tin đầu file', duplicate_server_in_batch: 'Trùng server trong đợt', batch_force_closed: 'Đợt bị đóng ngay',
        permanent: 'Lỗi không thử lại', transient: 'Lỗi tạm, sẽ thử lại', failed: 'Lỗi', rejected_stale: 'Snapshot cũ hơn bản đã có',
        collection_failed: 'Thu thập trên máy lỗi'
      };
      const ingestErrorLabel = (t) => INGEST_ERROR_LABEL[t] || t;
      // ERROR_FILTER_KEYS là các bộ lọc đọc được từ query của hash, để trang khác mở thẳng đúng lỗi (#/errors?batch=..).
      const ERROR_FILTER_KEYS = ['batch', 'source', 'stage', 'server', 'q', 'job_id'];
      const errorsState = reactive({ batch: '', source: '', stage: '', server: '', q: '', job_id: '', page: 1,
        items: [], total: 0, stages: [], loading: false });
      // loadErrors nạp một trang nhật ký lỗi; fromRoute=true thì lấy bộ lọc từ hash (khi vào trang).
      const loadErrors = async (fromRoute = false) => {
        if (fromRoute === true) {
          ERROR_FILTER_KEYS.forEach(k => { errorsState[k] = route.query[k] || ''; });
          errorsState.page = 1;
        }
        errorsState.loading = true;
        try {
          const query = { page: errorsState.page, page_size: PAGE_SIZE };
          ERROR_FILTER_KEYS.forEach(k => { query[k] = errorsState[k]; });
          const res = await API.request('GET', '/api/errors', { query });
          Object.assign(errorsState, { items: res.items, total: res.total, stages: res.stages });
        } finally { errorsState.loading = false; }
      };
      // applyErrorFilter về trang 1 rồi nạp lại; delay>0 thì chờ người dùng ngừng gõ.
      let errorsTimer = null;
      const applyErrorFilter = (delay = 0) => {
        clearTimeout(errorsTimer);
        errorsTimer = setTimeout(() => { errorsState.page = 1; loadErrors().catch(err => notify(err.message, 'err')); }, delay);
      };
      // filterErrorStage bật/tắt lọc theo một bước (bấm lại chip đang chọn thì bỏ lọc).
      const filterErrorStage = (stage) => { errorsState.stage = errorsState.stage === stage ? '' : stage; applyErrorFilter(); };
      // clearErrorFilter xoá mọi bộ lọc của trang nhật ký lỗi.
      const clearErrorFilter = () => { ERROR_FILTER_KEYS.forEach(k => { errorsState[k] = ''; }); applyErrorFilter(); };
      // fileErrorsLink trả link nhật ký lỗi của một file nạp (id dạng BF-<n> là ingest_file.file_id).
      const fileErrorsLink = (f) => '#/errors?source=ingest_file&job_id=' + String(f.id).replace(/^BF-/, '');

      // errorModal: hộp xem đủ một lỗi (bước, traceback/stack, stderr của engine, lệnh chạy) để sửa lỗi.
      const peek = ref(null);
      const expanded = ref(null);
      const errorModal = reactive({ open: false, loading: false, item: null });
      // openErrorModal tải GET /api/errors/{id} (id dạng ERR-<n> hoặc số) rồi mở hộp.
      const openErrorModal = async (id) => {
        const key = String(id).startsWith('ERR-') ? String(id) : 'ERR-' + id;
        Object.assign(errorModal, { open: true, loading: true, item: null });
        try { errorModal.item = await API.request('GET', `/api/errors/${encodeURIComponent(key)}`); }
        catch (err) { errorModal.open = false; notify(err.message, 'err'); }
        finally { errorModal.loading = false; }
      };
      // ERROR_DETAIL_BLOCKS là các khoá detail hiện thành khối riêng; phần còn lại hiện dạng JSON.
      const ERROR_DETAIL_BLOCKS = [
        { key: 'traceback', label: 'Traceback / stack' },
        { key: 'stderr_tail', label: 'Log cuối của engine (stderr)' },
        { key: 'error_chain', label: 'Chuỗi lỗi (web)' },
        { key: 'command', label: 'Lệnh đã chạy' }
      ];
      // errorDetailRest trả phần detail chưa hiện riêng (exit_code, request_id, worker…), null nếu không còn gì.
      const errorDetailRest = computed(() => {
        const d = errorModal.item && errorModal.item.detail;
        if (!d) return null;
        const rest = Object.fromEntries(Object.entries(d).filter(([k]) => !ERROR_DETAIL_BLOCKS.some(b => b.key === k)));
        return Object.keys(rest).length ? rest : null;
      });
      // errorBlockText đổi một giá trị detail thành chữ (mảng lệnh nối bằng dấu cách).
      const errorBlockText = (v) => Array.isArray(v) ? v.join(' ') : String(v);
      // copyErrorReport sao chép toàn bộ lỗi dạng JSON để dán vào ticket sửa lỗi.
      const copyErrorReport = () => copyText(JSON.stringify(errorModal.item, null, 2));

      /* ==================== 10. RISK CONFIG (Task 11, D-204, D-273) ==================== */
      // Tên hiển thị của nhóm policy (D-119).
      const RISK_GROUP_LABEL = { exposure: 'Exposure', chain_host: 'Chain/host', anomaly: 'Anomaly', ops: 'Vận hành' };
      const RISK_SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
      // RISK_THRESHOLD_LABEL là tên dễ hiểu của các ngưỡng trong cấu hình rủi ro (mã gốc hiện khi rê chuột).
      const RISK_THRESHOLD_LABEL = { pub_wide_prefix: 'Prefix public coi là rộng', broad_prefix: 'Prefix coi là dải rộng',
        broad_iprange: 'Số IP coi là dải rộng', max_ports_per_source: 'Số port tối đa mỗi nguồn', stale_snapshot_hours: 'Snapshot cũ sau (giờ)' };
      const riskCfg = reactive({ activeVersion: 0, activeMeta: null, activeContent: null, draft: null, form: null,
        showDiff: false, confirmApply: false, loadError: '', fieldError: null, busy: false });
      const cloneJSON = (o) => JSON.parse(JSON.stringify(o));
      // riskGroupLabel trả tên hiển thị của nhóm, nhóm lạ giữ nguyên mã.
      const riskGroupLabel = (g) => RISK_GROUP_LABEL[g] || g;
      // applyRiskState nạp phản hồi {active, draft} của API vào state; form lấy từ bản nháp nếu có.
      const applyRiskState = (res) => {
        riskCfg.activeVersion = res.active.version;
        riskCfg.activeMeta = { by: res.active.updated_by, at: res.active.updated_at };
        riskCfg.activeContent = res.active.content;
        riskCfg.draft = res.draft || null;
        riskCfg.form = cloneJSON(res.draft ? res.draft.content : res.active.content);
        riskCfg.loadError = '';
        riskCfg.fieldError = null;
      };
      // loadRiskConfig gọi GET /api/risk-config; lỗi hiện thành khối báo lỗi thay vì trang trắng.
      const loadRiskConfig = async () => {
        try { applyRiskState(await API.request('GET', '/api/risk-config')); }
        catch (err) { riskCfg.loadError = err.message; riskCfg.form = null; notify(err.message, 'err'); }
      };
      // riskFail ghi lỗi trường (nếu có) để tô viền và báo lỗi.
      const riskFail = (err) => { riskCfg.fieldError = err.field ? { field: err.field, msg: err.message } : null; notify(err.message, 'err'); };
      // saveRiskDraft lưu form thành bản nháp (PUT /api/risk-config/draft); trả true nếu thành công.
      const saveRiskDraft = async (quiet) => {
        riskCfg.busy = true;
        try {
          applyRiskState(await API.request('PUT', '/api/risk-config/draft', { body: { content: riskCfg.form } }));
          if (quiet !== true) notify('Đã lưu bản nháp cấu hình rủi ro');
          return true;
        } catch (err) { riskFail(err); return false; }
        finally { riskCfg.busy = false; }
      };
      // applyRiskConfig lưu form làm nháp rồi áp dụng (POST /api/risk-config/apply), hiệu lực từ đợt kế tiếp.
      const applyRiskConfig = async () => {
        riskCfg.confirmApply = false;
        if (!(await saveRiskDraft(true))) return;
        riskCfg.busy = true;
        try {
          applyRiskState(await API.request('POST', '/api/risk-config/apply'));
          notify('Đã áp dụng phiên bản v' + riskCfg.activeVersion + ' (hiệu lực từ đợt kế tiếp)');
        } catch (err) { riskFail(err); }
        finally { riskCfg.busy = false; }
      };
      // resetRiskForm bỏ thay đổi chưa lưu, quay về bản nháp (hoặc bản đang dùng).
      const resetRiskForm = () => {
        riskCfg.form = cloneJSON(riskCfg.draft ? riskCfg.draft.content : riskCfg.activeContent);
        riskCfg.fieldError = null;
      };
      // riskDiff so hai nội dung cấu hình, trả danh sách {key, old, new} cho mọi trường khác nhau.
      const riskDiff = (a, b) => {
        const out = [];
        const add = (key, x, y) => { if (String(x) !== String(y)) out.push({ key, old: x, new: y }); };
        add('sensitive_ports', a.sensitive_ports, b.sensitive_ports);
        add('tunnel.controlled', a.tunnel_controlled, b.tunnel_controlled);
        ['thresholds', 'weights', 'bands'].forEach(g => Object.keys(a[g] || {}).forEach(k => add(g + '.' + k, a[g][k], (b[g] || {})[k])));
        const bySev = Object.fromEntries((b.policy_severities || []).map(p => [p.code, p.severity]));
        (a.policy_severities || []).forEach(p => add('policy.' + p.code, p.severity, bySev[p.code]));
        return out;
      };
      const riskDiffLines = computed(() => (riskCfg.activeContent && riskCfg.form) ? riskDiff(riskCfg.activeContent, riskCfg.form) : []);
      // riskDirty: form khác bản đã lưu (nháp hoặc bản đang dùng) tức có thay đổi chưa lưu.
      const riskDirty = computed(() => {
        if (!riskCfg.form) return false;
        const saved = riskCfg.draft ? riskCfg.draft.content : riskCfg.activeContent;
        return riskDiff(saved, riskCfg.form).length > 0;
      });
      // riskChanged: policy có severity khác bản đang dùng (để tô dòng trong bảng).
      const riskChanged = (code, sev) => {
        const p = (riskCfg.activeContent.policy_severities || []).find(x => x.code === code);
        return !!p && p.severity !== sev;
      };
      // riskFieldErr trả thông báo lỗi nếu lỗi máy chủ thuộc trường (hoặc nhóm trường) có tiền tố field.
      const riskFieldErr = (field) => (riskCfg.fieldError && riskCfg.fieldError.field.startsWith(field)) ? riskCfg.fieldError.msg : '';

      /* ==================== 11. USERS & AUDIT (Task 12) ==================== */
      const usersState = reactive({ page: 1, list: [], addOpen: false, newU: '', newName: '', newRole: 'viewer', oneTimePw: null, oneTimeUser: '' });
      const loadUsers = async () => {
        usersState.list = await API.request('GET', '/api/users');
        usersState.page = Math.min(usersState.page, Math.max(1, Math.ceil(usersState.list.length / PAGE_SIZE)));
      };
      // isLastAdmin cho biết u là admin hoạt động duy nhất (D-192: không cho khoá/hạ vai trò; server cũng chặn bằng last_admin).
      const isLastAdmin = (u) => u.role === 'admin' && !u.disabled && usersState.list.filter(x => x.role === 'admin' && !x.disabled).length <= 1;
      // userErrorMessage đổi mã lỗi API tài khoản sang thông điệp tiếng Việt dễ hiểu.
      const userErrorMessage = (err) => ({
        last_admin: 'Không thể khoá hoặc hạ vai trò admin hoạt động cuối cùng.',
        username_taken: 'Tên đăng nhập đã tồn tại.',
        invalid_user: 'Tên đăng nhập sai dạng (chữ, số, . _ @ - ; tối đa 64 ký tự).'
      }[err.code] || err.message);
      const createUser = async () => {
        try {
          const body = { username: usersState.newU.trim(), role: usersState.newRole };
          if (usersState.newName.trim()) body.full_name = usersState.newName.trim();
          const res = await API.request('POST', '/api/users', { body });
          usersState.addOpen = false;
          usersState.newU = ''; usersState.newName = ''; usersState.newRole = 'viewer';
          usersState.oneTimeUser = res.user.username;
          usersState.oneTimePw = res.temp_password; // Shown ONCE!
          loadUsers();
        } catch (err) { notify(userErrorMessage(err), 'err'); }
      };
      const updateUserRole = async (u, newRole) => {
        try {
          await API.request('PATCH', `/api/users/${u.id}`, { body: { role: newRole } });
          notify(`Đã đổi vai trò ${u.username} → ${newRole}`);
          loadUsers();
        } catch (err) {
          notify(userErrorMessage(err), 'err');
          loadUsers();
        }
      };
      const toggleLockUser = async (u) => {
        if (!(u.locked_minutes > 0) && !u.disabled && !await askConfirm({ title: 'Vô hiệu hoá ' + u.username, message: 'Tài khoản sẽ không đăng nhập được cho tới khi bật lại.', okText: 'Vô hiệu hoá', danger: true })) return;
        try {
          if (u.locked_minutes > 0) await API.request('POST', `/api/users/${u.id}/unlock`);
          else await API.request('PATCH', `/api/users/${u.id}`, { body: { disabled: !u.disabled } });
          notify('Đã cập nhật trạng thái tài khoản ' + u.username);
          loadUsers();
        } catch (err) { notify(userErrorMessage(err), 'err'); }
      };
      const resetUserPw = async (u) => {
        if (!await askConfirm({ title: 'Đặt lại mật khẩu ' + u.username, message: 'Mật khẩu cũ mất hiệu lực; mật khẩu tạm chỉ hiện một lần.', okText: 'Đặt lại', danger: true })) return;
        try {
          const res = await API.request('POST', `/api/users/${u.id}/reset-password`);
          usersState.oneTimeUser = u.username;
          usersState.oneTimePw = res.temp_password;
          loadUsers();
        } catch (err) { notify(userErrorMessage(err), 'err'); }
      };
      const closeOneTimePw = () => {
        usersState.oneTimePw = null; // Wiped permanently upon closing!
        usersState.oneTimeUser = '';
      };

      // AUDIT_ACTIONS: các action server ghi vào audit_log (khớp đúng, D-194) để lọc bằng danh sách chọn.
      const AUDIT_ACTIONS = ['login', 'logout', 'change_password', 'create_user', 'update_user', 'reset_password', 'unlock_user',
        'export_audit_csv', 'create_exception', 'revoke_exception', 'reveal_secret', 'forensic_trace', 'reanalyze_hosts',
        'graph_relayout', 'save_risk_draft', 'apply_risk_config', 'load_assets', 'upload_snapshots', 'force_close_batch',
        'requeue_files', 'ack_event', 'generate_collect_script', 'toggle_cleanup'];
      // AUDIT_ACTION_LABEL là tên tiếng Việt của từng hành động audit; mã gốc vẫn hiện ở tooltip và trong CSV.
      const AUDIT_ACTION_LABEL = {
        login: 'Đăng nhập', logout: 'Đăng xuất', change_password: 'Đổi mật khẩu', create_user: 'Tạo tài khoản',
        update_user: 'Sửa tài khoản', reset_password: 'Đặt lại mật khẩu', unlock_user: 'Mở khoá tài khoản',
        export_audit_csv: 'Xuất CSV nhật ký', create_exception: 'Tạo ngoại lệ', revoke_exception: 'Thu hồi ngoại lệ',
        reveal_secret: 'Xem giá trị bị che', forensic_trace: 'Chạy forensic', reanalyze_hosts: 'Phân tích lại host',
        graph_relayout: 'Dựng lại graph', save_risk_draft: 'Lưu nháp cấu hình rủi ro', apply_risk_config: 'Áp dụng cấu hình rủi ro',
        load_assets: 'Nạp danh bạ IP', upload_snapshots: 'Tải lên snapshot', force_close_batch: 'Đóng đợt',
        requeue_files: 'Nạp lại file', ack_event: 'Xác nhận sự kiện', generate_collect_script: 'Tạo lệnh thu thập',
        toggle_cleanup: 'Bật/tắt dọn dữ liệu'
      };
      // auditActionLabel đổi mã hành động sang tên dễ đọc, mã lạ thì giữ nguyên.
      const auditActionLabel = (code) => AUDIT_ACTION_LABEL[code] || code;
      // shortUserAgent rút chuỗi User-Agent dài thành "Trình duyệt bản, hệ điều hành".
      const shortUserAgent = (ua) => {
        if (!ua) return '—';
        const m = ua.match(/(Edg|OPR|Firefox|HeadlessChrome|Chrome|Safari)\/(\d+)/);
        const names = { Edg: 'Edge', OPR: 'Opera', HeadlessChrome: 'Chrome (headless)' };
        const os = /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /Linux/.test(ua) ? 'Linux' : '';
        if (!m) return ua.split(' ')[0];
        return (names[m[1]] || m[1]) + ' ' + m[2] + (os ? ', ' + os : '');
      };
      const AUDIT_FILTERS = ['actor', 'action', 'result', 'object', 'from', 'to'];
      const auditState = reactive({ items: [], total: 0, page: 1, actor: '', action: '', result: '', object: '', from: '', to: '', loading: false, error: '' });
      // auditFilter gom các bộ lọc đang có giá trị (dùng chung cho danh sách và xuất CSV).
      const auditFilter = () => {
        const f = {};
        AUDIT_FILTERS.forEach(k => { if (auditState[k]) f[k] = auditState[k]; });
        return f;
      };
      // auditRangeInvalid báo khoảng ngày sai (từ > đến) để chặn gọi API.
      const auditRangeInvalid = () => !!(auditState.from && auditState.to && auditState.from > auditState.to);
      // loadAudit nạp trang audit theo bộ lọc; lỗi hiện ngay trên trang thay vì giữ dữ liệu cũ.
      const loadAudit = async (fromRoute = false) => {
        if (fromRoute) {
          AUDIT_FILTERS.forEach(k => { auditState[k] = route.query[k] || ''; });
          auditState.page = 1;
        }
        auditState.error = '';
        if (auditRangeInvalid()) { auditState.items = []; auditState.total = 0; auditState.error = 'Ngày bắt đầu phải trước hoặc bằng ngày kết thúc.'; return; }
        auditState.loading = true;
        try {
          const res = await API.request('GET', '/api/audit', { query: { page: auditState.page, page_size: PAGE_SIZE, ...auditFilter() } });
          auditState.items = res.items;
          auditState.total = res.total;
        } catch (err) {
          if (err.status === 401) throw err;
          auditState.items = []; auditState.total = 0; auditState.error = err.message;
        } finally { auditState.loading = false; }
      };
      let auditTimer = null;
      // applyAuditFilter về trang 1 và nạp lại; ô gõ chờ 300ms để không gọi API mỗi phím.
      const applyAuditFilter = (delay = 0) => {
        auditState.page = 1;
        clearTimeout(auditTimer);
        auditTimer = setTimeout(loadAudit, delay);
      };
      // clearAuditFilter xoá toàn bộ bộ lọc.
      const clearAuditFilter = () => { AUDIT_FILTERS.forEach(k => { auditState[k] = ''; }); applyAuditFilter(); };
      // exportAuditCSV tải phản hồi CSV do server dựng (POST /api/audit/export, D-214) theo bộ lọc hiện tại.
      const exportAuditCSV = async () => {
        if (auditRangeInvalid()) { notify('Ngày bắt đầu phải trước hoặc bằng ngày kết thúc.', 'err'); return; }
        try {
          const csv = await API.request('POST', '/api/audit/export', { body: auditFilter() });
          const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8;' }));
          const a = document.createElement('a'); a.href = url; a.download = 'audit_log.csv'; a.click();
          URL.revokeObjectURL(url);
          notify('Đã xuất CSV (server ghi audit export)');
          loadAudit();
        } catch (err) { notify(err.message, 'err'); }
      };

      /* ---------- Central Page Loader ---------- */
      const loadCurrentPage = async () => {
        pageError.value = '';
        if (!session.user && route.page !== 'login') { go('login'); return; }
        if (session.user && !session.user.must_change && !batchesLoaded.value) {
          try { await loadBatches(); } catch (err) { pageError.value = err.message; }
          batchesLoaded.value = true;
        }
        // Mật khẩu tạm: chỉ cho ở trang đổi mật khẩu, mọi trang khác đều bị server chặn.
        if (session.user?.must_change) {
          if (route.page !== 'change-password' && route.page !== 'login') go('change-password');
          return;
        }
        refreshUnacked();
        if (routeForbidden.value) {
          return;
        }
        try {
          const p = route.page;
          // Chưa có đợt: các màn theo đợt hiển thị banner thay vì gọi API.
          if (!batches.value.length && ['overview', 'hosts', 'host', 'diff', 'rule', 'findings', 'anomaly', 'search', 'graph'].includes(p)) return;
          if (p === 'overview') await loadOverview();
          else if (p === 'hosts') await loadHosts(true);
          else if (p === 'host') await loadHostDetail();
          else if (p === 'diff') await loadDiff();
          else if (p === 'rule') await loadRuleDetail();
          else if (p === 'findings') await loadFindings();
          else if (p === 'anomaly') await loadAnomaly();
          else if (p === 'exceptions') await loadExceptions();
          else if (p === 'search') await runRuleSearch();
          else if (p === 'graph') await loadGraph();
          else if (p === 'ingest') { await loadIngest(); loadAssets(); }
          else if (p === 'ops') await loadOps();
          else if (p === 'errors') await loadErrors(true);
          else if (p === 'risk-config') await loadRiskConfig();
          else if (p === 'users') await loadUsers();
          else if (p === 'audit') await loadAudit(true);
          else if (p === 'account') await loadAccount();
        } catch (err) {
          if (err.status === 401) go('login');
          else pageError.value = err.message;
        }
      };

      const onHashChange = () => {
        const n = parseHash();
        route.page = n.page; route.param = n.param; route.sub = n.sub; route.query = n.query;
        // Đổi trang (vd. nút Back) thì đóng hộp thoại của trang cũ để lớp phủ không chặn trang mới; giữ hộp mật khẩu tạm (chỉ hiện một lần).
        usersState.addOpen = false; rowModal.open = false; excModal.open = false; errorModal.open = false;
        if (confirmDlg.open) answerConfirm(false);
        window.scrollTo({ top: 0, behavior: 'smooth' });
        loadCurrentPage();
      };

      // bootstrap khôi phục phiên (GET /api/me); chưa đăng nhập thì loadCurrentPage chuyển sang màn đăng nhập.
      const bootstrap = async () => {
        try {
          const me = await API.request('GET', '/api/me');
          session.user = me.user;
          session.recentLogins = me.recent_logins || [];
          if (me.user.must_change) go('change-password');
          else if (route.page === 'login') go('overview');
        } catch (_) { /* 401: chưa có phiên */ }
        loadCurrentPage();
      };
      onMounted(() => {
        window.addEventListener('hashchange', onHashChange);
        bootstrap();
      });
      onUnmounted(() => window.removeEventListener('hashchange', onHashChange));

      return {
        dark, toggleTheme, railHovered,
        session, isOperator, isAdmin, noBatch, hostOptions,
        batches, batchPopoverOpen, batchSearch, filteredBatches, currentBatchId, currentBatch, isLatestBatch, selectBatch,
        route, go, routeForbidden, navGroups, activeNavId,
        toasts, notify, copyText, unackedEventsCount, pageError, loadCurrentPage,
        loginForm, doLogin, doLogout, pwForm, changeMyPassword, accountState, loadAccount, ROLE_LABELS,
        overview, overviewBandsChart, overviewTrendChart,
        hostsState, hostLabelOptions, hostsFiltered, applyHostFilter, clearHostFilter, loadHosts, toggleSelectAllHosts, reanalyzeSelectedHosts,
        HOST_TAB_GROUPS, activeHostGroup, HOST_TABS, rowModal, openRowModal, blockCellIsCode, hostDetail, hostRulesFiltered, hostRuleActions, blockRowsFiltered, loadHostDetail, reanalyzeSingleHost, revealCell,
        diffState, loadDiff, diffTotals, ruleDetail, fmtBytes,
        PAGE_SIZE, pageOf, excPage, confirmDlg, answerConfirm,
        findState, catalogByGroup, loadFindings, activeFinding, findingCounts, hoverFinding,
        openFindingWithHighlight, onFindingRowEnter, onFindingRowLeave,
        anomViewMode, anomShadowerData, anomGroups, anomOpen, anomChecked, anomGroupKey, toggleAnomGroup, loadAnomaly, ANOM_POLICIES,
        exceptionsList, exceptionsShown, excFilter, EXC_FILTERS, excStatus, EXC_STATUS_UI, excModal, openExceptionModal, loadExceptions, revokeException,
        searchState, runRuleSearch, searchChartOpt,
        forensicState, ohost, runForensic, drillForensicHost, fmtNat, fmtOnHost, fmtRecentFile, fmtFlow, fmtVerdict,
        graphState, expandGraphNode, relayoutOverview,
        ingestState, loadIngest, loadIngestDebounced, selectIngestBatch, ingestStatusOptions, ingestStatusLabel, onFolderSelect, assetsState, onAssetsSelect, forceCloseBatch, selectAllRequeueable, requeueSelected, genCollectScript,
        opsState, ackEvent, isAckable, diskPct, toggleEventDetail, toggleCleanup,
        errorsState, loadErrors, applyErrorFilter, filterErrorStage, clearErrorFilter, errorSourceLabel, ERROR_SOURCE, fileErrorsLink, stageLabel, plainError, ingestErrorLabel,
        peek, expanded, errorModal, openErrorModal, ERROR_DETAIL_BLOCKS, errorDetailRest, errorBlockText, copyErrorReport,
        riskCfg, saveRiskDraft, applyRiskConfig, riskDiffLines, riskDirty, riskChanged, riskFieldErr, resetRiskForm, riskGroupLabel, loadRiskConfig, RISK_SEVERITIES, RISK_THRESHOLD_LABEL,
        usersState, isLastAdmin, createUser, updateUserRole, toggleLockUser, resetUserPw, closeOneTimePw,
        auditState, AUDIT_ACTIONS, auditActionLabel, shortUserAgent, loadAudit, applyAuditFilter, clearAuditFilter, exportAuditCSV
      };
    }
  }).mount('#app');
})();
