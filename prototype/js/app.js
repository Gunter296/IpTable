/* ==========================================================================
   ItableV2 (007-web) — Main Vue 3.5 Application (17 Screens, 3 Roles, Batches)
   ========================================================================== */
(function () {
  const { createApp, ref, reactive, computed, watch, onMounted, onUnmounted } = Vue;
  const API = window.FWA_API;
  const DB = window.FWA_MOCK_DB;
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
      const session = reactive({
        user: API.state.currentUser ? { ...API.state.currentUser } : null,
        recentLogins: API.state.recentLogins
      });
      const roleRank = computed(() => session.user ? (API.ROLE_RANK[session.user.role] || 0) : 0);
      const isOperator = computed(() => roleRank.value >= 2);
      const isAdmin = computed(() => roleRank.value >= 3);

      const switchDemoRole = async (role) => {
        const u = API.quickSwitchRole(role);
        session.user = { ...u };
        notify(`Đang xem với vai trò: ${u.role.toUpperCase()} (${u.username})`);
        loadCurrentPage();
      };

      /* ---------- Simulated 500 Toggle (Review Focus 5 Demo) ---------- */
      const sim500 = ref(false);
      const toggleSim500 = () => {
        sim500.value = !sim500.value;
        API.state.simulate500 = sim500.value;
        notify(sim500.value ? 'Đã bật mô phỏng lỗi API 500 — chuyển trang để kiểm thử nút Thử lại' : 'Đã tắt mô phỏng lỗi 500');
        loadCurrentPage();
      };

      /* ---------- Batches & URL `?batch=<id>` Sync (Scalable Date/Batch Popover) ---------- */
      const batches = ref(DB.BATCHES);
      const batchPopoverOpen = ref(false);
      const batchSearch = ref('');
      const filteredBatches = computed(() => {
        const q = batchSearch.value.trim().toLowerCase();
        return q ? batches.value.filter(b => (b.id + ' ' + b.completed_at).toLowerCase().includes(q)) : batches.value;
      });
      const readUrlBatch = () => {
        const sp = new URLSearchParams(location.search);
        return sp.get('batch') || DB.BATCHES[0].id;
      };
      const currentBatchId = ref(readUrlBatch());
      const currentBatch = computed(() => batches.value.find(b => b.id === currentBatchId.value) || batches.value[0]);
      const isLatestBatch = computed(() => !!currentBatch.value?.is_latest);

      const selectBatch = (bId) => {
        currentBatchId.value = bId;
        batchPopoverOpen.value = false;
        try {
          const url = new URL(location.href);
          if (bId === batches.value[0].id) url.searchParams.delete('batch');
          else url.searchParams.set('batch', bId);
          history.replaceState(null, '', url.toString());
        } catch {}
        loadCurrentPage();
      };

      /* ---------- Hash Router + Role Guard (Review Focus 2) ---------- */
      const ROUTE_MIN_ROLE = {
        overview: 'viewer', hosts: 'viewer', host: 'viewer', diff: 'viewer', rule: 'viewer',
        findings: 'viewer', anomaly: 'viewer', exceptions: 'viewer', search: 'viewer',
        forensic: 'viewer', graph: 'viewer', 'risk-config': 'viewer', account: 'viewer',
        ingest: 'operator', ops: 'operator',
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
        }
        adminGroup.push({ id: 'risk-config', label: 'Cấu hình rủi ro', icon: 'sliders-horizontal' });
        if (isAdmin.value) {
          adminGroup.push({ id: 'users', label: 'Tài khoản', icon: 'users' });
          adminGroup.push({ id: 'audit', label: 'Audit', icon: 'file-clock' });
        }
        return [
          {
            title: 'Chung',
            items: [
              { id: 'overview', label: 'Tổng quan', icon: 'layout-dashboard' },
              { id: 'hosts', label: 'Danh sách host', icon: 'server' },
              { id: 'findings', label: 'Findings', icon: 'shield-alert', badge: openFindingsCount.value },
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
      const unackedEventsCount = ref(DB.OPS_EVENTS.filter(e => !e.ack_by).length);
      const openFindingsCount = ref(DB.FINDINGS.filter(f => !f.whitelisted).length);
      const refreshUnacked = () => {
        unackedEventsCount.value = DB.OPS_EVENTS.filter(e => !e.ack_by).length;
        openFindingsCount.value = DB.FINDINGS.filter(f => !f.whitelisted).length;
      };

      /* ---------- Page Error & Loading ---------- */
      const pageError = ref('');

      /* ==================== 1. LOGIN & ACCOUNT ==================== */
      const loginForm = reactive({ username: 'admin', password: 'correct-password', error: '' });
      const doLogin = async () => {
        loginForm.error = '';
        try {
          const res = await API.request('POST', '/api/login', { body: { username: loginForm.username.trim(), password: loginForm.password } });
          session.user = res.user;
          if (res.user.must_change) {
            notify('Tài khoản dùng mật khẩu tạm — vui lòng đổi mật khẩu', 'err');
            go('account');
          } else {
            notify('Đăng nhập thành công');
            go('overview');
          }
        } catch (err) {
          loginForm.error = err.message;
        }
      };
      const doLogout = async () => {
        await API.request('POST', '/api/logout');
        session.user = null;
        go('login');
      };

      const pwForm = reactive({ oldPw: '', newPw: '', err: '' });
      const changeMyPassword = async () => {
        pwForm.err = '';
        try {
          await API.request('POST', '/api/me/password', { body: { old_password: pwForm.oldPw, new_password: pwForm.newPw } });
          session.user.must_change = false;
          pwForm.oldPw = ''; pwForm.newPw = '';
          notify('Đã đổi mật khẩu thành công');
        } catch (err) { pwForm.err = err.message; }
      };

      /* ==================== 2. OVERVIEW (Task 3) ==================== */
      const overview = ref(null);
      const loadOverview = async () => {
        overview.value = await API.request('GET', `/api/batches/${currentBatchId.value}/summary`);
      };
      const overviewBandsChart = computed(() => {
        const sb = overview.value?.score_bands || { low: 0, medium: 0, high: 0, critical: 0 };
        const txt = dark.value ? '#CBD5E1' : '#334155';
        return {
          backgroundColor: 'transparent',
          tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
          grid: { left: 95, right: 28, top: 12, bottom: 24 },
          xAxis: { type: 'value', axisLabel: { color: txt, fontSize: 11 }, splitLine: { lineStyle: { color: dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9' } } },
          yAxis: { type: 'category', inverse: true, data: ['Critical (≥70)', 'High (40–69)', 'Medium (20–39)', 'Low (<20)'], axisLabel: { color: txt, fontSize: 11, fontWeight: 600 }, axisLine: { show: false }, axisTick: { show: false } },
          series: [{
            type: 'bar', barWidth: 20,
            data: [
              { value: sb.critical, itemStyle: { color: '#E11D48', borderRadius: [0, 7, 7, 0] } },
              { value: sb.high, itemStyle: { color: '#F43F5E', borderRadius: [0, 7, 7, 0] } },
              { value: sb.medium, itemStyle: { color: '#D97706', borderRadius: [0, 7, 7, 0] } },
              { value: sb.low, itemStyle: { color: '#10B981', borderRadius: [0, 7, 7, 0] } }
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
          legend: { top: 0, right: 0, textStyle: { color: txt, fontSize: 11 } },
          grid: { left: 42, right: 14, top: 32, bottom: 24 },
          xAxis: { type: 'category', data: tr.map(x => x.batch), axisLabel: { color: txt, fontSize: 11 }, axisLine: { show: false }, axisTick: { show: false } },
          yAxis: { type: 'value', axisLabel: { color: txt, fontSize: 11 }, splitLine: { lineStyle: { color: dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9' } } },
          series: [
            { name: 'Host Critical', type: 'line', smooth: true, data: tr.map(x => x.critical_hosts), itemStyle: { color: '#E11D48' }, areaStyle: { color: 'rgba(225,29,72,0.12)' } },
            { name: 'Host High', type: 'line', smooth: true, data: tr.map(x => x.high_hosts), itemStyle: { color: '#D97706' }, areaStyle: { color: 'rgba(217,119,6,0.08)' } }
          ]
        };
      });

      /* ==================== 3. HOSTS LIST (Task 4) ==================== */
      const hostsState = reactive({ items: [], total: 0, page: 1, q: '', band: '', group: '', data: '', selected: [] });
      const loadHosts = async (fromRoute = false) => {
        if (fromRoute) {
          hostsState.data = route.query.data || '';
          hostsState.page = 1;
        }
        const res = await API.request('GET', '/api/hosts', {
          query: { batch: currentBatchId.value, page: hostsState.page, page_size: 10, q: hostsState.q, band: hostsState.band, group: hostsState.group, data: hostsState.data }
        });
        hostsState.items = res.items;
        hostsState.total = res.total;
      };
      const toggleSelectAllHosts = (ev) => {
        hostsState.selected = ev.target.checked ? hostsState.items.map(h => h.host) : [];
      };
      const reanalyzeSelectedHosts = async () => {
        if (!hostsState.selected.length) return;
        try {
          const res = await API.request('POST', '/api/hosts/reanalyze', { body: { hosts: hostsState.selected, batch: currentBatchId.value } });
          notify(`Đã đưa ${res.queued.length} host vào hàng đợi eval_queue (scope='reanalyze')`);
          hostsState.selected = [];
          loadHosts();
        } catch (err) { notify(err.message, 'err'); }
      };

      /* ==================== 4. HOST DETAIL 9 TABS, DIFF, RULE DETAIL (Task 5) ==================== */
      const HOST_TABS = [
        ['overview', 'Tổng quan'], ['rules', 'Rules'], ['network', 'Mạng'], ['services', 'Dịch vụ'],
        ['containers', 'Container'], ['access', 'Tài khoản & truy cập'], ['persistence', 'Duy trì & hoạt động'],
        ['snapshots', 'Snapshots'], ['parselog', 'Parse log']
      ];
      const hostDetail = reactive({ info: null, tab: 'overview', blocks: [], rules: [], ruleGroupFilter: '', revealed: {} });
      const loadHostDetail = async () => {
        const hName = route.param || 'ctl-hn-01';
        const tab = route.sub || 'overview';
        hostDetail.tab = tab;
        hostDetail.info = await API.request('GET', `/api/hosts/${hName}`, { query: { batch: currentBatchId.value } });
        const tabRes = await API.request('GET', `/api/hosts/${hName}/tab/${tab}`, { query: { batch: currentBatchId.value } });
        hostDetail.blocks = tabRes.blocks || [];
        hostDetail.rules = tabRes.rules || [];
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

      const diffState = reactive({ host: 'ctl-hn-01', from: 'S-20261201-01', to: 'S-20261208-01', data: null });
      const loadDiff = async () => {
        if (route.param) diffState.host = route.param;
        diffState.data = await API.request('GET', `/api/hosts/${diffState.host}/diff`, { query: { from: diffState.from, to: diffState.to } });
      };

      const ruleDetail = ref(null);
      const loadRuleDetail = async () => {
        ruleDetail.value = await API.request('GET', `/api/hosts/${route.param || 'ctl-hn-01'}/rules/${route.sub || 'fp_in_01'}`);
      };

      /* ==================== 5. FINDINGS, ANOMALY, EXCEPTIONS (Task 6) ==================== */
      const findState = reactive({
        items: [], total: 0, severity: '', policy: '', group: '', host: '', lifecycle: '', showWhitelisted: false,
        selectedKey: 'F-9101', highlightedKey: null, highlightedEntered: false, fullModal: false, secondaryModal: null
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
      const loadFindings = async (forcedGroup = null) => {
        const res = await API.request('GET', '/api/findings', {
          query: {
            batch: currentBatchId.value,
            severity: findState.severity,
            policy: findState.policy,
            group: forcedGroup || findState.group,
            host: findState.host,
            lifecycle: findState.lifecycle,
            show_whitelisted: findState.showWhitelisted
          }
        });
        findState.items = res.items;
        findState.total = res.total;
        if (res.items.length && !res.items.some(x => x.key === findState.selectedKey)) {
          findState.selectedKey = res.items[0].key;
        }
      };
      const activeFinding = computed(() => findState.items.find(f => f.key === findState.selectedKey) || findState.items[0] || null);
      const findingCounts = computed(() => {
        const base = findState.showWhitelisted ? DB.FINDINGS : DB.FINDINGS.filter(f => !f.whitelisted);
        return {
          total: base.length,
          Critical: base.filter(f => f.severity === 'Critical').length,
          High: base.filter(f => f.severity === 'High').length,
          Medium: base.filter(f => f.severity === 'Medium').length,
          Low: base.filter(f => f.severity === 'Low').length,
          Info: base.filter(f => f.severity === 'Info').length
        };
      });
      let hoverTimer = null;
      const hoverFinding = (k) => { clearTimeout(hoverTimer); hoverTimer = setTimeout(() => { findState.selectedKey = k; }, 45); };

      const anomViewMode = ref('by-shadower'); // 'by-shadower' | 'list'
      const anomShadowerData = reactive({ groups: [], unreachable_chains: [] });
      const loadAnomaly = async () => {
        await loadFindings('anomaly');
        const sh = await API.request('GET', '/api/anomalies/by-shadower', { query: { batch: currentBatchId.value } });
        anomShadowerData.groups = sh.groups;
        anomShadowerData.unreachable_chains = sh.unreachable_chains;
      };

      const exceptionsList = ref([]);
      const excModal = reactive({ open: false, keys: [] });
      const openExceptionModal = (keys) => { excModal.keys = Array.isArray(keys) ? keys : [keys]; excModal.open = true; };
      const loadExceptions = async () => {
        const res = await API.request('GET', '/api/exceptions');
        exceptionsList.value = res.items;
      };
      const revokeException = async (id) => {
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
          "host LIKE 'dock-%'",
          "port = 22; DROP TABLE x" // Demo chip to test SQLi Syntax Rejection!
        ],
        items: [], total: 0, page: 1, chart: [], error: null
      });
      const runRuleSearch = async (resetPage = false) => {
        if (resetPage) searchState.page = 1;
        searchState.error = null;
        try {
          const res = await API.request('GET', '/api/rules/search', { query: { q: searchState.q, page: searchState.page, batch: currentBatchId.value } });
          searchState.items = res.items;
          searchState.total = res.total;
          searchState.chart = res.chart;
        } catch (err) {
          if (err.code === 'query_syntax') searchState.error = { message: err.message, pos: err.pos };
          else pageError.value = err.message;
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
          "src = '10.250.1.5' AND dst = '10.20.0.0' AND proto = 'tcp' AND dport = 22 AND host LIKE '%'",
          "src = '10.0.0.1' AND proto = 'tcp'" // Missing dst & dport test!
        ],
        error: null,
        result: null
      });
      const runForensic = async () => {
        forensicState.error = null;
        try {
          forensicState.result = await API.request('POST', '/api/trace', { body: { q: forensicState.q } });
        } catch (err) {
          if (err.code === 'query_syntax') forensicState.error = { message: err.message, pos: err.pos };
          else notify(err.message, 'err');
        }
      };
      const drillForensicHost = (hName) => {
        forensicState.q = `src = '10.250.1.5' AND dst = '10.20.4.27' AND proto = 'tcp' AND dport = 22 AND host = '${hName}'`;
        runForensic();
      };

      /* ==================== 8. GRAPH (Task 9: Neighborhood + 20k Overview) ==================== */
      const graphState = reactive({
        tab: 'neighborhood', // 'neighborhood' | 'overview'
        host: 'ctl-hn-01',
        depth: 1,
        onlyHigh: false,
        onlyNat: false,
        neighborhood: { nodes: [], edges: [], truncated: false },
        overview: { total_nodes: 0, nodes: [], edges: [] }
      });
      const loadGraph = async () => {
        if (route.query.host) graphState.host = route.query.host;
        if (route.query.tab) graphState.tab = route.query.tab;
        if (graphState.tab === 'neighborhood') {
          graphState.neighborhood = await API.request('GET', '/api/graph/neighborhood', {
            query: { host: graphState.host, depth: graphState.depth, only_high: graphState.onlyHigh, only_nat: graphState.onlyNat, batch: currentBatchId.value }
          });
        } else {
          graphState.overview = await API.request('GET', '/api/graph/overview', { query: { batch: currentBatchId.value } });
        }
      };
      watch(() => [graphState.tab, graphState.host, graphState.depth, graphState.onlyHigh, graphState.onlyNat], () => {
        if (route.page === 'graph') loadGraph();
      });
      const expandGraphNode = (nodeId) => {
        if (DB.HOSTS.some(h => h.host === nodeId)) graphState.host = nodeId;
        graphState.depth = Math.min(6, graphState.depth + 1);
        notify(`Đã mở rộng lân cận tầng ${graphState.depth} quanh ${graphState.host}`);
      };
      const relayoutOverview = async () => {
        graphState.overview = await API.request('POST', '/api/graph/overview/relayout');
        notify('Đã tính lại bố cục ForceAtlas2 cho 19.840 server');
      };

      /* ==================== 9. INGEST & OPS (Task 10) ==================== */
      const ingestState = reactive({
        statusFilter: 'error', errorType: '', serverQ: '', files: [], errorTypes: [], selectedIds: [],
        uploadedCount: 0, uploading: false, ipInput: '10.20.4.27\n10.254.171.20\n10.30.1.9', generatedScript: ''
      });
      const loadIngest = async () => {
        const res = await API.request('GET', `/api/batches/${currentBatchId.value}/files`, {
          query: { status: ingestState.statusFilter, error_type: ingestState.errorType, server: ingestState.serverQ }
        });
        ingestState.files = res.items;
        ingestState.errorTypes = res.error_types;
        ingestState.selectedIds = [];
      };
      const onFolderSelect = (ev) => {
        const files = ev.target.files;
        if (!files || !files.length) return;
        ingestState.uploading = true;
        ingestState.uploadedCount = files.length;
        setTimeout(() => {
          ingestState.uploading = false;
          notify(`Đã nạp thư mục (${files.length} file snapshot) vào đợt mới`);
        }, 700);
      };
      const selectAllRequeueable = () => {
        ingestState.selectedIds = ingestState.files.filter(f => f.requeueable && f.status === 'error').map(f => f.id);
      };
      const requeueSelected = async (allMatching = false) => {
        const res = await API.request('POST', `/api/batches/${currentBatchId.value}/requeue`, {
          body: { file_ids: ingestState.selectedIds, all_matching: allMatching }
        });
        notify(`Đã Requeue ${res.requeued.length} file` + (res.skipped.length ? ` (bỏ qua ${res.skipped.length} file không hỗ trợ requeue)` : ''));
        loadIngest();
      };
      const genCollectScript = async () => {
        const ips = ingestState.ipInput.split(/[\n,\s]+/).map(s => s.trim()).filter(Boolean);
        const res = await API.request('POST', '/api/collect-script', { body: { ips } });
        ingestState.generatedScript = res.script;
      };

      const opsState = reactive({ events: [], status: null });
      const loadOps = async () => {
        const [evRes, stRes] = await Promise.all([
          API.request('GET', '/api/ops/events'),
          API.request('GET', '/api/ops/status')
        ]);
        opsState.events = evRes.items;
        opsState.status = stRes;
        refreshUnacked();
      };
      const ackEvent = async (id) => {
        await API.request('POST', `/api/ops/events/${id}/ack`);
        notify('Đã xác nhận sự kiện ' + id);
        loadOps();
      };
      const toggleCleanup = async () => {
        const next = !opsState.status.cleanup.enabled;
        await API.request('POST', '/api/ops/cleanup-toggle', { body: { enabled: next } });
        opsState.status.cleanup.enabled = next;
        notify(next ? 'Đã bật lịch dọn dẹp tự động' : 'Đã tạm tắt lịch dọn dẹp');
      };

      /* ==================== 10. RISK CONFIG (Task 11) ==================== */
      const riskCfg = reactive({ activeVersion: 2, draft: null, form: null, showDiff: false, confirmApply: false });
      const loadRiskConfig = async () => {
        const res = await API.request('GET', '/api/risk-config');
        riskCfg.activeVersion = res.active.version;
        riskCfg.activeContent = res.active.content;
        riskCfg.draft = res.draft;
        riskCfg.form = JSON.parse(JSON.stringify(res.draft ? res.draft.content : res.active.content));
      };
      const saveRiskDraft = async () => {
        await API.request('PUT', '/api/risk-config/draft', { body: { content: riskCfg.form } });
        notify('Đã lưu bản nháp cấu hình rủi ro');
        loadRiskConfig();
      };
      const applyRiskConfig = async () => {
        await API.request('POST', '/api/risk-config/apply');
        riskCfg.confirmApply = false;
        notify('Đã áp dụng phiên bản cấu hình mới (hiệu lực từ đợt kế tiếp)');
        loadRiskConfig();
      };
      const riskDiffLines = computed(() => {
        if (!riskCfg.activeContent || !riskCfg.form) return [];
        const diffs = [];
        const a = riskCfg.activeContent;
        const b = riskCfg.form;
        if (a.sensitive_ports !== b.sensitive_ports) diffs.push({ key: 'sensitive_ports', old: a.sensitive_ports, new: b.sensitive_ports });
        if (a.tunnel_controlled !== b.tunnel_controlled) diffs.push({ key: 'tunnel.controlled', old: a.tunnel_controlled, new: b.tunnel_controlled });
        Object.keys(a.thresholds).forEach(k => {
          if (String(a.thresholds[k]) !== String(b.thresholds[k])) diffs.push({ key: `thresholds.${k}`, old: a.thresholds[k], new: b.thresholds[k] });
        });
        Object.keys(a.weights).forEach(k => {
          if (String(a.weights[k]) !== String(b.weights[k])) diffs.push({ key: `weights.${k}`, old: a.weights[k], new: b.weights[k] });
        });
        a.policy_severities.forEach((p, idx) => {
          if (b.policy_severities[idx] && p.severity !== b.policy_severities[idx].severity) {
            diffs.push({ key: `policy.${p.code}`, old: p.severity, new: b.policy_severities[idx].severity });
          }
        });
        return diffs;
      });

      /* ==================== 11. USERS & AUDIT (Task 12) ==================== */
      const usersState = reactive({ list: [], addOpen: false, newU: '', newName: '', newRole: 'viewer', oneTimePw: null, oneTimeUser: '' });
      const loadUsers = async () => { usersState.list = await API.request('GET', '/api/users'); };
      const createUser = async () => {
        try {
          const res = await API.request('POST', '/api/users', { body: { username: usersState.newU, full_name: usersState.newName, role: usersState.newRole } });
          usersState.addOpen = false;
          usersState.newU = ''; usersState.newName = '';
          usersState.oneTimeUser = res.user.username;
          usersState.oneTimePw = res.temp_password; // Shown ONCE!
          loadUsers();
        } catch (err) { notify(err.message, 'err'); }
      };
      const updateUserRole = async (u, newRole) => {
        try {
          await API.request('PATCH', `/api/users/${u.id}`, { body: { role: newRole } });
          notify(`Đã đổi vai trò ${u.username} → ${newRole}`);
          loadUsers();
        } catch (err) {
          notify(err.message, 'err');
          loadUsers();
        }
      };
      const toggleLockUser = async (u) => {
        try {
          if (u.locked_minutes > 0) await API.request('POST', `/api/users/${u.id}/unlock`);
          else await API.request('PATCH', `/api/users/${u.id}`, { body: { disabled: !u.disabled } });
          notify('Đã cập nhật trạng thái tài khoản ' + u.username);
          loadUsers();
        } catch (err) { notify(err.message, 'err'); }
      };
      const resetUserPw = async (u) => {
        const res = await API.request('POST', `/api/users/${u.id}/reset-password`);
        usersState.oneTimeUser = u.username;
        usersState.oneTimePw = res.temp_password;
        loadUsers();
      };
      const closeOneTimePw = () => {
        usersState.oneTimePw = null; // Wiped permanently upon closing!
        usersState.oneTimeUser = '';
      };

      const auditState = reactive({ items: [], total: 0, page: 1, actor: '', action: '', result: '', object: '' });
      const loadAudit = async () => {
        const res = await API.request('GET', '/api/audit', {
          query: { page: auditState.page, actor: auditState.actor, action: auditState.action, result: auditState.result, object: auditState.object }
        });
        auditState.items = res.items;
        auditState.total = res.total;
      };
      const exportAuditCSV = async () => {
        await API.request('POST', '/api/audit/export', { body: { count: auditState.total, filter: auditState.actor || 'all' } });
        const rows = auditState.items.map(a => [a.at, a.actor, a.role, a.action, a.object, a.result, a.ip]);
        const csv = [['at', 'actor', 'role', 'action', 'object', 'result', 'ip'].join(','), ...rows.map(r => r.map(x => `"${x}"`).join(','))].join('\n');
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a'); a.href = url; a.download = 'audit_log.csv'; a.click();
        URL.revokeObjectURL(url);
        notify('Đã xuất CSV và ghi nhận dòng audit export');
        loadAudit();
      };

      /* ---------- Central Page Loader ---------- */
      const loadCurrentPage = async () => {
        pageError.value = '';
        refreshUnacked();
        if (!session.user && route.page !== 'login') { go('login'); return; }
        if (session.user?.must_change && route.page !== 'account' && route.page !== 'login') {
          go('account');
          return;
        }
        if (routeForbidden.value) {
          API.writeAudit('access_page', `route:#/${route.page}`, 'denied');
          return;
        }
        try {
          const p = route.page;
          if (p === 'overview') await loadOverview();
          else if (p === 'hosts') await loadHosts(true);
          else if (p === 'host') await loadHostDetail();
          else if (p === 'diff') await loadDiff();
          else if (p === 'rule') await loadRuleDetail();
          else if (p === 'findings') await loadFindings();
          else if (p === 'anomaly') await loadAnomaly();
          else if (p === 'exceptions') await loadExceptions();
          else if (p === 'search') await runRuleSearch();
          else if (p === 'forensic' && !forensicState.result) await runForensic();
          else if (p === 'graph') await loadGraph();
          else if (p === 'ingest') await loadIngest();
          else if (p === 'ops') await loadOps();
          else if (p === 'risk-config') await loadRiskConfig();
          else if (p === 'users') await loadUsers();
          else if (p === 'audit') await loadAudit();
        } catch (err) {
          if (err.status === 401) go('login');
          else pageError.value = err.message;
        }
      };

      const onHashChange = () => {
        const n = parseHash();
        route.page = n.page; route.param = n.param; route.sub = n.sub; route.query = n.query;
        window.scrollTo({ top: 0, behavior: 'smooth' });
        loadCurrentPage();
      };

      onMounted(() => {
        window.addEventListener('hashchange', onHashChange);
        loadCurrentPage();
      });
      onUnmounted(() => window.removeEventListener('hashchange', onHashChange));

      return {
        DB, dark, toggleTheme, railHovered,
        session, isOperator, isAdmin, switchDemoRole, sim500, toggleSim500,
        batches, batchPopoverOpen, batchSearch, filteredBatches, currentBatchId, currentBatch, isLatestBatch, selectBatch,
        route, go, routeForbidden, navGroups, activeNavId,
        toasts, notify, copyText, unackedEventsCount, pageError, loadCurrentPage,
        loginForm, doLogin, doLogout, pwForm, changeMyPassword,
        overview, overviewBandsChart, overviewTrendChart,
        hostsState, loadHosts, toggleSelectAllHosts, reanalyzeSelectedHosts,
        HOST_TABS, hostDetail, loadHostDetail, reanalyzeSingleHost, revealCell,
        diffState, loadDiff, ruleDetail,
        findState, loadFindings, activeFinding, findingCounts, hoverFinding,
        openFindingWithHighlight, onFindingRowEnter, onFindingRowLeave,
        anomViewMode, anomShadowerData,
        exceptionsList, excModal, openExceptionModal, loadExceptions, revokeException,
        searchState, runRuleSearch, searchChartOpt,
        forensicState, runForensic, drillForensicHost,
        graphState, expandGraphNode, relayoutOverview,
        ingestState, loadIngest, onFolderSelect, selectAllRequeueable, requeueSelected, genCollectScript,
        opsState, ackEvent, toggleCleanup,
        riskCfg, saveRiskDraft, applyRiskConfig, riskDiffLines,
        usersState, createUser, updateUserRole, toggleLockUser, resetUserPw, closeOneTimePw,
        auditState, loadAudit, exportAuditCSV
      };
    }
  }).mount('#app');
})();
