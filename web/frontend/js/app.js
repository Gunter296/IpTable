/* ==========================================================================
   FW Analyzer — frontend ItableV2 (D-253): prototype test3.1 nối API thật.
   Vue 3.5 Composition API · Apache ECharts · Cytoscape · dữ liệu qua FWA_STORE.DataService.
   Thứ tự đợt nối: 0 hạ tầng+đăng nhập → 1 tổng quan/host → 2 finding/anomaly/whitelist/rule/tìm rule
   → 3 forensic/graph/diff → 4 nạp dữ liệu/cấu hình rủi ro/người dùng/vận hành/tài khoản/audit.
   ========================================================================== */
(function () {
  const { createApp, ref, reactive, computed, watch, onMounted, onUnmounted } = Vue;
  const C = window.FWA_COMPONENTS;
  const S = window.FWA_STORE;
  const API = window.FWA_API;
  const svc = new S.DataService(API);

  // Các tab của trang chi tiết host: [khoá route, nhãn, tab API].
  const HOST_TABS = [
    ['tong-quan', 'Tổng quan', 'overview'], ['rules', 'Rules', 'rules'], ['network', 'Mạng', 'network'],
    ['services', 'Dịch vụ', 'services'], ['containers', 'Container', 'containers'],
    ['access', 'Tài khoản & truy cập', 'access'], ['persistence', 'Duy trì & hoạt động', 'persistence'],
    ['snapshots', 'Snapshots', 'snapshots'], ['parselog', 'Parse log', 'parselog']
  ];
  const QUERY_PRESETS = ['port = 22', 'severity = High', 'chain = INPUT', 'action = DROP', 'policy = PUB-MGMT', 'origin = docker'];
  const SEV_PILLS = ['Critical', 'High', 'Medium', 'Low', 'Info'];

  createApp({
    components: {
      AppIcon: C.AppIcon, StatusPill: C.StatusPill, MiniSparkline: C.MiniSparkline,
      CategoryBar: C.CategoryBar, EChartBox: C.EChartBox, CytoGraph: C.CytoGraph
    },
    setup() {
      /* ---------- Theme ---------- */
      const dark = ref(localStorage.getItem('fwa31_theme') === 'dark');
      // applyTheme áp class dark lên <html> và ghi lựa chọn vào localStorage.
      const applyTheme = () => {
        document.documentElement.classList.toggle('dark', dark.value);
        localStorage.setItem('fwa31_theme', dark.value ? 'dark' : 'light');
      };
      onMounted(applyTheme);
      const toggleTheme = () => { dark.value = !dark.value; applyTheme(); };

      /* ---------- Rail, palette ---------- */
      const railHovered = ref(false);
      const mobileMenuOpen = ref(false);
      const cmdOpen = ref(false);
      const cmdQuery = ref('');

      /* ---------- Toast ---------- */
      const toasts = ref([]);
      let tId = 0;
      // notify hiện toast 3,2 giây; type 'err' cho lỗi.
      const notify = (msg, type = 'ok') => {
        const id = ++tId;
        toasts.value.push({ id, msg, type });
        setTimeout(() => { toasts.value = toasts.value.filter((t) => t.id !== id); }, 3200);
      };
      const copyText = (t) => {
        if (navigator.clipboard) navigator.clipboard.writeText(String(t));
        notify('Đã sao chép vào bộ nhớ tạm');
      };
      // download tải một chuỗi văn bản về máy dưới dạng file.
      const download = (filename, text, mime) => {
        const url = URL.createObjectURL(new Blob([text], { type: mime || 'text/plain;charset=utf-8;' }));
        const a = document.createElement('a');
        a.href = url; a.download = filename; a.click();
        URL.revokeObjectURL(url);
        notify('Đã tải xuống ' + filename);
      };
      // exportCSV dựng CSV phía client từ các dòng đang hiển thị (finding, host).
      const exportCSV = (filename, headers, rows) => {
        const csv = [headers.join(','), ...rows.map((r) => r.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','))].join('\n');
        download(filename, csv, 'text/csv;charset=utf-8;');
      };

      /* ---------- Phiên đăng nhập (đợt 0) ---------- */
      const auth = reactive({ status: 'loading', user: null, error: '', busy: false, form: { username: '', password: '' }, recent: [] });
      // can kiểm tra vai trò hiện tại có đạt mức tối thiểu (viewer < operator < admin) không.
      const can = (min) => (API.ROLE_RANK[auth.user && auth.user.role] || 0) >= API.ROLE_RANK[min];

      /* ---------- Router băm ---------- */
      // parseHash tách #/<page>/<param>/<sub>; "risks" là bí danh cũ của findings.
      const parseHash = () => {
        const raw = location.hash.replace(/^#\/?/, '');
        const parts = raw ? raw.split('/') : ['dashboard'];
        const page = parts[0] === 'risks' ? 'findings' : (parts[0] || 'dashboard');
        return { page, param: parts[1] ? decodeURIComponent(parts[1]) : '', sub: parts[2] ? decodeURIComponent(parts[2]) : '' };
      };
      const route = reactive(parseHash());
      const go = (path) => {
        mobileMenuOpen.value = false;
        cmdOpen.value = false;
        const target = path.startsWith('#/') ? path : '#/' + path.replace(/^\//, '');
        if (location.hash !== target) location.hash = target;
      };
      const onHashChange = () => {
        const n = parseHash();
        route.page = n.page; route.param = n.param; route.sub = n.sub;
        window.scrollTo({ top: 0, behavior: 'smooth' });
      };
      // enc mã hoá một đoạn đường dẫn (tên host, fingerprint) cho URL băm.
      const enc = encodeURIComponent;

      /* ---------- Xử lý lỗi chung ---------- */
      // handleError: 401 → về màn đăng nhập; must_change_password → trang tài khoản; còn lại báo toast.
      const handleError = (e) => {
        if (e instanceof API.ApiError) {
          if (e.status === 401) {
            auth.status = 'login';
            auth.error = e.code === 'unauthorized' ? 'Phiên đã hết hạn, hãy đăng nhập lại.' : e.message;
            return;
          }
          if (e.code === 'must_change_password') { go('account'); notify(e.message, 'err'); return; }
          notify(e.message, 'err');
          return;
        }
        console.error(e);
        notify('Lỗi không mong đợi: ' + e.message, 'err');
      };
      // guard chạy một thao tác bất đồng bộ, bắt lỗi và trả undefined khi lỗi.
      const guard = async (fn) => { try { return await fn(); } catch (e) { handleError(e); return undefined; } };

      /* ---------- Kho dữ liệu ---------- */
      const batches = ref([]);
      const batchSel = ref('');
      const curBatchId = computed(() => batchSel.value || ((batches.value.find((b) => b.is_latest) || batches.value[0] || {}).id || ''));
      const dash = ref(null);
      const hosts = ref([]);
      const hostsInfo = reactive({ total: 0, truncated: false });
      const risks = ref([]);
      const risksInfo = reactive({ total: 0, truncated: false });
      const anomalies = ref([]);
      const whitelist = ref([]);
      const users = ref([]);
      const alerts = ref([]);
      const opsStatus = ref(null);
      const coreLoading = ref(false);
      // noBatch: đã tải xong danh sách đợt nhưng DB chưa có đợt nào.
      const noBatch = computed(() => auth.status === 'ready' && !coreLoading.value && !curBatchId.value);
      const loadErrors = ref([]);

      // runLoaders chạy nhiều bộ nạp song song; lỗi 401 chuyển về đăng nhập, lỗi khác gom vào banner.
      const runLoaders = async (jobs) => {
        const res = await Promise.allSettled(jobs.map((j) => j.run()));
        res.forEach((r, i) => {
          if (r.status !== 'rejected') return;
          if (r.reason instanceof API.ApiError && r.reason.status === 401) return handleError(r.reason);
          loadErrors.value.push(jobs[i].label + ': ' + (r.reason && r.reason.message));
        });
      };
      // loadCore nạp dữ liệu dùng chung (tổng quan, host, finding, anomaly, whitelist, vận hành) theo đợt đang chọn.
      const loadCore = async () => {
        coreLoading.value = true;
        loadErrors.value = [];
        const b = batchSel.value;
        // Chưa có đợt nào (DB trống): các API theo đợt trả "Không tìm thấy đợt", nên chỉ nạp phần không phụ thuộc đợt.
        const jobs = [
          { label: 'Whitelist', run: async () => { whitelist.value = await svc.exceptions(); } },
          { label: 'Cấu hình rủi ro', run: loadRisk }
        ];
        if (curBatchId.value) {
          jobs.unshift(
            { label: 'Tổng quan', run: async () => { dash.value = await svc.dashboard(curBatchId.value); } },
            { label: 'Host', run: async () => { const r = await svc.hosts(b); hosts.value = r.items; hostsInfo.total = r.total; hostsInfo.truncated = r.truncated; } },
            { label: 'Finding', run: async () => { const r = await svc.findings(b); risks.value = r.items; risksInfo.total = r.total; risksInfo.truncated = r.truncated; } },
            { label: 'Anomaly', run: async () => { anomalies.value = await svc.anomalies(b); } }
          );
        } else { dash.value = null; hosts.value = []; risks.value = []; anomalies.value = []; }
        if (can('operator')) jobs.push({ label: 'Vận hành', run: loadOps });
        await runLoaders(jobs);
        coreLoading.value = false;
      };
      // loadBatches nạp danh sách đợt; giữ lựa chọn cũ nếu còn tồn tại.
      const loadBatches = async () => {
        batches.value = await svc.batches();
        if (batchSel.value && !batches.value.some((b) => b.id === batchSel.value)) batchSel.value = '';
      };
      watch(batchSel, () => { if (auth.status === 'ready') { loadCore(); loadRoute(); } });

      // bootstrap khôi phục phiên (GET /api/me) rồi nạp đợt và dữ liệu chung.
      const bootstrap = async () => {
        try {
          const me = await svc.me();
          auth.user = me.user; auth.recent = me.recent_logins || [];
        } catch (e) {
          auth.status = 'login';
          if (!(e instanceof API.ApiError && e.status === 401)) auth.error = e.message;
          return;
        }
        await enterApp();
      };
      // enterApp vào giao diện chính sau khi đã có phiên; người dùng phải đổi mật khẩu thì mở trang tài khoản.
      const enterApp = async () => {
        auth.status = 'ready';
        if (auth.user.must_change) { go('account'); notify('Bạn cần đổi mật khẩu tạm trước khi dùng tiếp.', 'err'); return; }
        await guard(loadBatches);
        await loadCore();
        loadRoute();
      };
      const doLogin = async () => {
        auth.busy = true; auth.error = '';
        try {
          const r = await svc.login(auth.form.username.trim(), auth.form.password);
          auth.user = r.user; auth.form.password = '';
          await enterApp();
        } catch (e) {
          auth.error = e instanceof API.ApiError ? e.message : 'Không kết nối được máy chủ.';
        } finally { auth.busy = false; }
      };
      const doLogout = async () => {
        await guard(() => svc.logout());
        auth.user = null; auth.status = 'login'; API.state.csrf = '';
        hosts.value = []; risks.value = []; dash.value = null;
      };

      /* ---------- Điều hướng và nhãn ---------- */
      const highFindingCount = computed(() => risks.value.filter((r) => r.sev === 'High' || r.sev === 'Critical').length);
      const openAlertCount = computed(() => (opsStatus.value ? opsStatus.value.unacked_count : alerts.value.filter((a) => !a.ack).length));
      // navGroups là menu trái, ẩn mục theo vai trò (D-208): nạp/vận hành cần operator, người dùng/audit cần admin.
      const navGroups = computed(() => {
        const groups = [
          { title: 'Chung', items: [
            { id: 'dashboard', label: 'Tổng quan', icon: 'layout-dashboard' },
            { id: 'hosts', label: 'Danh sách host', icon: 'server' },
            { id: 'findings', label: 'Findings', icon: 'shield-alert', badge: highFindingCount.value },
            { id: 'anomalies', label: 'Anomaly', icon: 'git-branch' },
            { id: 'search', label: 'Tìm rule', icon: 'terminal' }] },
          { title: 'Phân tích', items: [
            { id: 'forensic', label: 'Forensic', icon: 'route' },
            { id: 'graph', label: 'Graph liên server', icon: 'network' },
            { id: 'diff', label: 'So sánh snapshot', icon: 'git-compare' },
            { id: 'whitelist', label: 'Whitelist', icon: 'list-checks' }] },
          { title: 'Quản trị', items: [
            { id: 'ingest', label: 'Nạp dữ liệu', icon: 'upload-cloud', min: 'operator' },
            { id: 'risk-config', label: 'Cấu hình rủi ro', icon: 'sliders-horizontal' },
            { id: 'users', label: 'Người dùng', icon: 'users', min: 'admin' },
            { id: 'audit', label: 'Audit', icon: 'scroll-text', min: 'admin' },
            { id: 'ops', label: 'Giám sát', icon: 'activity', badge: openAlertCount.value, min: 'operator' }] }
        ];
        return groups.map((g) => ({ title: g.title, items: g.items.filter((i) => !i.min || can(i.min)) }));
      });
      const activeNavId = computed(() => (route.page === 'host' ? 'hosts' : route.page === 'rule' ? 'findings' : route.page));
      const activePattern = computed(() => {
        const p = route.page;
        if (['dashboard', 'risk-config'].includes(p)) return { num: 1, name: 'Data-First Minimalism', ref: 'Tremor · ECharts' };
        if (['findings', 'anomalies'].includes(p)) return { num: 2, name: 'Master–Detail Split View', ref: 'Linear · Sentry' };
        if (['hosts', 'host', 'rule', 'whitelist', 'users', 'ingest', 'account'].includes(p)) return { num: 3, name: 'Wide Data Grid + Floating Rail', ref: 'TanStack · Rail' };
        if (['search', 'forensic', 'diff', 'ops', 'audit'].includes(p)) return { num: 4, name: 'Query-Centric Workbench', ref: 'Grafana · ClickHouse' };
        if (p === 'graph') return { num: 5, name: 'Full-Bleed Canvas + Floating Inspector', ref: 'Cilium · Cytoscape.js' };
        return { num: 3, name: 'Workspace', ref: 'shadcn/ui' };
      });
      const initials = computed(() => String((auth.user && (auth.user.full_name || auth.user.username)) || '?').split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase());

      /* ---------- Tổng quan (đợt 1) ---------- */
      const kpiCards = computed(() => (dash.value ? dash.value.cards : []));
      const sevSegments = computed(() => (dash.value ? dash.value.segments : []));
      const meta = computed(() => ({
        updatedAt: dash.value && dash.value.batch ? dash.value.batch.completed_at : '—',
        riskVersion: dash.value && dash.value.batch ? dash.value.batch.risk_version : '—',
        batchName: dash.value && dash.value.batch ? dash.value.batch.name : '—'
      }));
      const codeBreakdown = computed(() => S.Mapper.codeBreakdown(risks.value, 8));
      const tooltipBase = computed(() => ({
        transitionDuration: 0.25,
        backgroundColor: dark.value ? 'rgba(18, 24, 38, 0.94)' : 'rgba(15, 23, 42, 0.92)',
        borderColor: dark.value ? 'rgba(148,163,184,0.22)' : 'transparent', borderWidth: 1, padding: [8, 12],
        textStyle: { color: '#F8FAFC', fontSize: 12, fontFamily: 'Plus Jakarta Sans' }
      }));
      const trendChartOpt = computed(() => {
        const txt = dark.value ? '#8B9BB4' : '#64748B';
        const split = dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9';
        const t = dash.value ? dash.value.trend : { dates: [], high: [], critical: [] };
        return {
          backgroundColor: 'transparent', tooltip: { trigger: 'axis', ...tooltipBase.value },
          legend: { top: 0, right: 0, textStyle: { color: txt, fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
          grid: { left: 32, right: 12, top: 34, bottom: 24 },
          xAxis: { type: 'category', boundaryGap: false, data: t.dates, axisLine: { show: false }, axisTick: { show: false }, axisLabel: { color: txt, fontSize: 11 } },
          yAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: split } }, axisLabel: { color: txt, fontSize: 11 } },
          series: [
            { name: 'Host High', type: 'line', smooth: true, symbol: 'circle', symbolSize: 6, data: t.high, itemStyle: { color: '#E11D48' }, areaStyle: { color: 'rgba(225,29,72,0.12)' } },
            { name: 'Host Critical', type: 'line', smooth: true, symbol: 'circle', symbolSize: 6, data: t.critical, itemStyle: { color: '#9F1239' }, areaStyle: { color: 'rgba(159,18,57,0.1)' } }
          ]
        };
      });
      const codeChartOpt = computed(() => {
        const txt = dark.value ? '#CBD5E1' : '#334155';
        const split = dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9';
        const rows = codeBreakdown.value;
        return {
          backgroundColor: 'transparent', tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, ...tooltipBase.value },
          grid: { left: 158, right: 24, top: 12, bottom: 22 },
          xAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: split } }, axisLabel: { color: txt, fontSize: 11 } },
          yAxis: { type: 'category', inverse: true, data: rows.map((x) => x.code), axisLine: { show: false }, axisTick: { show: false }, axisLabel: { color: txt, fontFamily: 'JetBrains Mono', fontSize: 11 } },
          series: [{ type: 'bar', barWidth: 22, data: rows.map((x) => ({ value: x.count, itemStyle: { color: dark.value ? '#38BDF8' : '#4F46E5', borderRadius: [0, 8, 8, 0] } })) }]
        };
      });

      /* ---------- Findings (đợt 2) ---------- */
      const findFilter = reactive({ q: '', sev: 'Tất cả', code: '', nat: false });
      const riskCodes = computed(() => Array.from(new Set(risks.value.map((r) => r.code))).sort());
      const filteredFindings = computed(() => {
        const q = findFilter.q.trim().toLowerCase();
        return risks.value.filter((f) =>
          (findFilter.sev === 'Tất cả' || f.sev === findFilter.sev) && (!findFilter.code || f.code === findFilter.code) &&
          (!findFilter.nat || f.nat) && (f.id + f.host + f.hostName + f.code + f.why + f.subjId).toLowerCase().includes(q));
      });
      const selectedRiskId = ref('');
      const activeRisk = computed(() => filteredFindings.value.find((f) => f.id === selectedRiskId.value) || filteredFindings.value[0] || null);
      let riskHoverTimer = null;
      const hoverRisk = (id) => { clearTimeout(riskHoverTimer); riskHoverTimer = setTimeout(() => { selectedRiskId.value = id; }, 45); };
      // openRuleOf mở chi tiết rule gây ra finding (cần tên host và fingerprint).
      const openRuleOf = (f) => go('rule/' + enc(f.hostName) + '/' + enc(f.rule));

      const anomMode = ref('Loại chính');
      const isDiag = (a) => a.kind === 'REDUNDANT_BY_POLICY' || a.kind === 'CORRELATION';
      const anomFiltered = computed(() => anomalies.value.filter((a) => anomMode.value === 'Tất cả' || (anomMode.value === 'Loại chính' ? !isDiag(a) : isDiag(a))));
      const anomSel = ref('');
      const activeAnom = computed(() => anomFiltered.value.find((a) => a.id === anomSel.value) || anomFiltered.value[0] || null);
      let anomHoverTimer = null;
      const hoverAnom = (id) => { clearTimeout(anomHoverTimer); anomHoverTimer = setTimeout(() => { anomSel.value = id; }, 45); };

      /* ---------- Hosts (đợt 1) ---------- */
      const hostFilter = reactive({ q: '', status: 'Tất cả', sortKey: 'score', sortDir: 'desc' });
      const toggleSort = (key) => {
        if (hostFilter.sortKey === key) hostFilter.sortDir = hostFilter.sortDir === 'desc' ? 'asc' : 'desc';
        else { hostFilter.sortKey = key; hostFilter.sortDir = 'desc'; }
      };
      const filteredHosts = computed(() => {
        const q = hostFilter.q.trim().toLowerCase();
        const dir = hostFilter.sortDir === 'desc' ? -1 : 1;
        return hosts.value
          .filter((h) => (hostFilter.status === 'Tất cả' || h.status === hostFilter.status) && (h.name + h.ip + h.role + h.cluster).toLowerCase().includes(q))
          .sort((a, b) => {
            const k = hostFilter.sortKey;
            if (typeof a[k] === 'number') return (a[k] - b[k]) * dir || (b.med - a.med);
            return String(a[k] || '').localeCompare(String(b[k] || '')) * dir;
          });
      });

      // hostPage: trạng thái trang chi tiết host (host, tab đang xem, dữ liệu tab).
      const hostPage = reactive({ loading: false, host: null, blocks: [], rules: [], overview: [], unreachable: [], error: '' });
      const hostTabKey = computed(() => route.sub || 'tong-quan');
      const hostOnlyFindings = ref(false);
      const selectedChain = ref('');
      const currentHostFindings = computed(() => risks.value.filter((f) => f.hostName === route.param));
      const chainTree = computed(() => S.Mapper.chainTree(hostPage.rules, hostPage.unreachable));
      const currentHostRules = computed(() => hostPage.rules.filter((r) => r.chain === selectedChain.value && (!hostOnlyFindings.value || r.risk)));
      // loadHostPage nạp host và dữ liệu của tab hiện tại.
      const loadHostPage = async () => {
        const name = route.param;
        if (!name) return;
        hostPage.loading = true; hostPage.error = '';
        try {
          const b = batchSel.value;
          if (!hostPage.host || hostPage.host.name !== name) {
            hostPage.host = await svc.host(name, b);
            hostPage.rules = []; hostPage.overview = [];
            hostPage.unreachable = anomalies.value.filter((a) => a.host === name && a.kind === 'UNREACHABLE').map((a) => a.rule);
          }
          const tab = (HOST_TABS.find((t) => t[0] === hostTabKey.value) || HOST_TABS[0])[2];
          if (tab === 'rules') {
            hostPage.rules = await svc.hostRules(name, b);
            if (!hostPage.rules.some((r) => r.chain === selectedChain.value)) {
              const firstT = chainTree.value[0] && chainTree.value[0].tables[0];
              selectedChain.value = firstT ? firstT.chains[0].name : '';
            }
          } else {
            hostPage.blocks = await svc.hostBlocks(name, tab, b);
          }
        } catch (e) {
          hostPage.error = e.message;
          handleError(e);
        } finally { hostPage.loading = false; }
      };
      // revealCell gọi API xem giá trị bị che của một ô (chỉ operator/admin) rồi thay vào bảng.
      const revealCell = async (block, row, ci) => {
        const key = row[block.columns.length];
        if (!key) return;
        const v = await guard(() => svc.reveal(route.param, block.table, key, batchSel.value));
        if (v !== undefined) row[ci] = v;
      };
      const isMasked = (block, ci) => !!block.masked_cols && block.masked_cols.includes(ci);
      // reanalyzeHost xếp hàng phân tích lại một host (operator).
      const reanalyzeHost = async (name) => {
        const r = await guard(() => svc.reanalyze([name], batchSel.value));
        if (!r) return;
        if (r.queued.length) notify('Đã xếp hàng phân tích lại ' + r.queued.join(', '));
        else notify('Bỏ qua: ' + r.skipped.map((s) => s.reason).join(', '), 'err');
        if (hostPage.host) hostPage.host.reanalyzing = true;
      };

      /* ---------- Chi tiết rule (đợt 2) ---------- */
      const rulePage = reactive({ loading: false, rule: null, error: '' });
      const currentRule = computed(() => rulePage.rule);
      const loadRulePage = async () => {
        rulePage.loading = true; rulePage.error = ''; rulePage.rule = null;
        try { rulePage.rule = await svc.rule(route.param, route.sub, batchSel.value); }
        catch (e) { rulePage.error = e.message; handleError(e); }
        finally { rulePage.loading = false; }
      };

      /* ---------- Tìm rule (đợt 2) ---------- */
      const search = reactive({ q: 'port = 22', page: 1, loading: false, items: [], total: 0, pageSize: 10, chart: [], error: null });
      // runSearch gọi /api/rules/search; lỗi cú pháp (400 query_syntax) hiện kèm vị trí ký tự.
      const runSearch = async (page) => {
        search.loading = true; search.error = null; search.page = page || 1;
        try {
          const r = await svc.searchRules(search.q.trim(), search.page, batchSel.value);
          Object.assign(search, { items: r.items, total: r.total, pageSize: r.pageSize, chart: r.chart });
        } catch (e) {
          if (e instanceof API.ApiError && e.code === 'query_syntax') search.error = { message: e.message, pos: e.pos };
          else handleError(e);
          search.items = []; search.total = 0;
        } finally { search.loading = false; }
      };
      const searchPages = computed(() => Math.max(1, Math.ceil(search.total / (search.pageSize || 10))));
      const queryHistogramOpt = computed(() => {
        const txt = dark.value ? '#8B9BB4' : '#64748B';
        const split = dark.value ? 'rgba(148,163,184,0.1)' : '#F1F5F9';
        return {
          backgroundColor: 'transparent', tooltip: { trigger: 'axis', ...tooltipBase.value },
          grid: { left: 32, right: 10, top: 10, bottom: 20 },
          xAxis: { type: 'category', data: search.chart.map((c) => c.batch), axisLine: { show: false }, axisTick: { show: false }, axisLabel: { color: txt, fontSize: 10 } },
          yAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: split } }, axisLabel: { color: txt, fontSize: 10 } },
          series: [{ name: 'Rule khớp', type: 'bar', barWidth: '48%', data: search.chart.map((c) => c.count), itemStyle: { color: dark.value ? '#38BDF8' : '#4F46E5', borderRadius: [5, 5, 0, 0] } }]
        };
      });

      /* ---------- Forensic (đợt 3) ---------- */
      const forensicForm = reactive({ host: '', src: '', dst: '', proto: 'tcp', dport: '22' });
      const forensic = reactive({ loading: false, result: null });
      // runForensic ghép truy vấn trace (chỉ AND) từ form và gọi POST /api/trace.
      const runForensic = async () => {
        const f = forensicForm;
        const parts = [['src', f.src], ['dst', f.dst], ['proto', f.proto], ['dport', f.dport], ['host', f.host]].filter((p) => String(p[1] || '').trim());
        forensic.loading = true;
        try {
          forensic.result = await svc.trace(parts.map((p) => p[0] + '=' + String(p[1]).trim()).join(' AND '));
          notify('Đã hoàn tất truy vấn trace');
        } catch (e) {
          forensic.result = null;
          if (e instanceof API.ApiError && (e.code === 'query_syntax' || e.code === 'validation_error')) notify(e.message + (e.pos != null ? ' (vị trí ' + e.pos + ')' : ''), 'err');
          else handleError(e);
        } finally { forensic.loading = false; }
      };

      /* ---------- Graph (đợt 3) ---------- */
      const graph = reactive({ host: '', depth: 2, loading: false, nodes: [], edges: [], truncated: false });
      // loadGraph nạp đồ thị lân cận quanh host trung tâm (D-206, D-211 chế độ Lân cận).
      const loadGraph = async () => {
        if (!graph.host && hosts.value.length) graph.host = hosts.value[0].name;
        if (!graph.host) return;
        graph.loading = true;
        const r = await guard(() => svc.neighborhood(graph.host, graph.depth, false, false, batchSel.value));
        if (r) Object.assign(graph, r);
        graph.loading = false;
      };
      // openGraphHost mở chi tiết host khi bấm nút trong Inspector (nút dải mạng không có trang).
      const openGraphHost = (n) => { if (n && n.kind !== 'range') go('host/' + enc(n.name)); };

      /* ---------- So sánh snapshot (đợt 3) ---------- */
      const diff = reactive({ host: '', snaps: [], from: '', to: '', data: null, loading: false });
      // loadDiff nạp danh sách snapshot của host rồi so hai snapshot đã chọn (mặc định hai gần nhất).
      const loadDiff = async (keepPick) => {
        if (!diff.host) diff.host = route.param || (hosts.value[0] && hosts.value[0].name) || '';
        if (!diff.host) return;
        diff.loading = true;
        try {
          if (!keepPick) {
            const blocks = await svc.hostBlocks(diff.host, 'snapshots', batchSel.value);
            diff.snaps = blocks.length ? blocks[0].rows.map((r) => r[0]) : [];
            diff.from = ''; diff.to = '';
          }
          diff.data = await svc.hostDiff(diff.host, diff.from, diff.to, batchSel.value);
          diff.from = diff.data.from; diff.to = diff.data.to;
        } catch (e) { diff.data = null; handleError(e); }
        finally { diff.loading = false; }
      };
      const diffTotals = computed(() => (diff.data ? Object.entries(diff.data.summary) : []));

      /* ---------- Whitelist (đợt 2) ---------- */
      const modal = reactive({ open: false, kind: '' });
      const wlForm = reactive({ keys: [], label: '', reason: '', expires: '' });
      const isoDate = (days) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
      const openWlModal = (keys, label) => {
        if (!keys || !keys.length) return notify('Chưa có finding để tạo ngoại lệ', 'err');
        Object.assign(wlForm, { keys, label: label || keys.join(', '), reason: '', expires: isoDate(90) });
        modal.kind = 'wl'; modal.open = true;
      };
      const saveWhitelist = async () => {
        if (!wlForm.reason.trim()) return notify('Nhập lý do ngoại lệ', 'err');
        const r = await guard(() => svc.createException(wlForm.keys, wlForm.reason.trim(), wlForm.expires));
        if (!r) return;
        modal.open = false;
        notify('Đã tạo ngoại lệ ' + r.id);
        whitelist.value = await svc.exceptions();
      };
      const revokeWhitelist = async (w) => {
        if (!window.confirm('Thu hồi ngoại lệ ' + w.id + '?')) return;
        if (await guard(() => svc.revokeException(w.id))) { notify('Đã thu hồi ' + w.id); whitelist.value = await svc.exceptions(); }
      };

      /* ---------- Nạp dữ liệu (đợt 4) ---------- */
      const ingest = reactive({ files: [], picked: [], uploading: false, last: null, ips: '', script: '', closing: false });
      const loadIngest = async () => {
        if (!can('operator') || !curBatchId.value) return;
        const f = await guard(() => svc.batchFiles(curBatchId.value));
        if (f) ingest.files = f;
      };
      const onFileChange = (e) => { ingest.picked = Array.from(e.target.files || []); };
      // startUpload gửi các file đã chọn (multipart, D-216) và nạp lại danh sách file của đợt.
      const startUpload = async () => {
        if (!ingest.picked.length) return notify('Chọn file snapshot trước khi tải lên', 'err');
        ingest.uploading = true;
        const r = await guard(() => svc.upload(ingest.picked));
        ingest.uploading = false;
        if (!r) return;
        ingest.last = r; ingest.picked = [];
        notify('Đã nhận ' + r.files + ' file vào đợt ' + r.batch_id);
        await guard(loadBatches);
        batchSel.value = r.batch_id;
        await loadIngest();
      };
      const requeueFiles = async (ids) => {
        const r = await guard(() => svc.requeue(curBatchId.value, ids));
        if (r) { notify('Đã xếp hàng lại ' + r.requeued.length + ' file' + (r.skipped.length ? ', bỏ qua ' + r.skipped.length : '')); await loadIngest(); }
      };
      const forceCloseBatch = async () => {
        if (!window.confirm('Đóng cưỡng bức đợt ' + curBatchId.value + '? File chưa xử lý xong sẽ bị bỏ.')) return;
        if (await guard(() => svc.forceClose(curBatchId.value))) { notify('Đã đóng đợt ' + curBatchId.value); await guard(loadBatches); await loadIngest(); }
      };
      // genScript sinh script thu thập cho danh sách IP (Web không SSH, D-201).
      const genScript = async () => {
        const ips = ingest.ips.split(/[\s,;]+/).filter(Boolean);
        if (!ips.length) return notify('Nhập ít nhất một IP', 'err');
        const s = await guard(() => svc.collectScript(ips));
        if (s !== undefined) { ingest.script = s; notify('Đã sinh script thu thập cho ' + ips.length + ' IP'); }
      };
      const failedFileIds = computed(() => ingest.files.filter((f) => f.requeueable).map((f) => f.id));

      /* ---------- Cấu hình rủi ro (đợt 4) ---------- */
      const riskCfg = reactive({ active: null, draft: null, edit: null, saving: false });
      const sensitivePorts = computed(() => String((riskCfg.active && riskCfg.active.content.sensitive_ports) || '').split(',').map((p) => p.trim()).filter(Boolean));
      async function loadRisk() {
        const r = await svc.riskConfig();
        riskCfg.active = r.active; riskCfg.draft = r.draft;
        riskCfg.edit = S.Mapper.cloneContent((r.draft || r.active).content);
      }
      const saveRiskDraft = async () => {
        riskCfg.saving = true;
        const r = await guard(() => svc.saveRiskDraft(riskCfg.edit));
        riskCfg.saving = false;
        if (r) { riskCfg.active = r.active; riskCfg.draft = r.draft; notify('Đã lưu bản nháp cấu hình'); }
      };
      const applyRisk = async () => {
        if (!window.confirm('Áp dụng bản nháp? Cấu hình mới dùng cho các đợt sau.')) return;
        const r = await guard(() => svc.applyRiskConfig());
        if (r) { riskCfg.active = r.active; riskCfg.draft = r.draft; riskCfg.edit = S.Mapper.cloneContent(r.active.content); notify('Đã áp dụng cấu hình phiên bản ' + r.active.version); }
      };
      // reanalyzeAll xếp hàng phân tích lại tối đa 500 host đang hiển thị (D-210).
      const reanalyzeAll = async () => {
        const names = hosts.value.slice(0, 500).map((h) => h.name);
        const r = await guard(() => svc.reanalyze(names, batchSel.value));
        if (r) notify('Đã xếp hàng ' + r.queued.length + ' host' + (r.skipped.length ? ', bỏ qua ' + r.skipped.length : ''));
      };

      /* ---------- Người dùng (đợt 4) ---------- */
      const userForm = reactive({ u: '', n: '', role: 'viewer' });
      const tempPw = reactive({ user: '', password: '' });
      const ROLES = ['viewer', 'operator', 'admin'];
      const loadUsers = async () => { if (can('admin')) { const u = await guard(() => svc.users()); if (u) users.value = u; } };
      const openUserModal = () => { Object.assign(userForm, { u: '', n: '', role: 'viewer' }); modal.kind = 'user'; modal.open = true; };
      const showTempPassword = (name, pw) => { Object.assign(tempPw, { user: name, password: pw }); modal.kind = 'temp'; modal.open = true; };
      const saveUser = async () => {
        if (!userForm.u.trim()) return notify('Nhập tên tài khoản', 'err');
        const r = await guard(() => svc.createUser(userForm.u.trim(), userForm.n.trim(), userForm.role));
        if (!r) return;
        showTempPassword(r.user.username, r.temp_password);
        await loadUsers();
      };
      const resetUserPassword = async (u) => {
        if (!window.confirm('Đặt lại mật khẩu của ' + u.u + '?')) return;
        const r = await guard(() => svc.resetPassword(u.id));
        if (r) { showTempPassword(u.u, r.temp_password); await loadUsers(); }
      };
      const unlockUser = async (u) => { if (await guard(() => svc.unlockUser(u.id))) { notify('Đã mở khoá ' + u.u); await loadUsers(); } };
      const toggleUserDisabled = async (u) => {
        if (await guard(() => svc.updateUser(u.id, { disabled: !u.disabled }))) { notify((u.disabled ? 'Đã bật ' : 'Đã vô hiệu ') + u.u); await loadUsers(); }
      };
      const changeUserRole = async (u, role) => { if (await guard(() => svc.updateUser(u.id, { role }))) { notify('Đã đổi quyền ' + u.u); await loadUsers(); } };

      /* ---------- Vận hành (đợt 4) ---------- */
      async function loadOps() {
        const [ev, st] = await Promise.all([svc.opsEvents(), svc.opsStatus()]);
        alerts.value = ev; opsStatus.value = st;
      }
      const ackAlert = async (a) => {
        const ev = await guard(() => svc.ackEvent(a.id));
        if (ev) { Object.assign(a, ev); notify('Đã xác nhận sự kiện'); await guard(async () => { opsStatus.value = await svc.opsStatus(); }); }
      };
      const toggleCleanup = async () => {
        const r = await guard(() => svc.cleanupToggle(!opsStatus.value.cleanup.enabled));
        if (r) { opsStatus.value.cleanup.enabled = r.enabled; notify(r.enabled ? 'Đã bật dọn dẹp tự động' : 'Đã tắt dọn dẹp tự động'); }
      };

      /* ---------- Tài khoản, audit (đợt 4) ---------- */
      const pwForm = reactive({ old: '', next: '' });
      const changePassword = async () => {
        if (await guard(() => svc.changePassword(pwForm.old, pwForm.next))) {
          Object.assign(pwForm, { old: '', next: '' });
          if (auth.user) auth.user.must_change = false;
          notify('Đã đổi mật khẩu thành công');
          if (auth.status === 'ready' && !hosts.value.length) { await guard(loadBatches); await loadCore(); }
        }
      };
      const audit = reactive({ filter: { actor: '', action: '', result: '' }, page: 1, items: [], total: 0, pageSize: 15, loading: false });
      // auditFilter bỏ trường rỗng khỏi bộ lọc trước khi gửi.
      const auditFilter = () => Object.fromEntries(Object.entries(audit.filter).filter((e) => e[1]));
      const loadAudit = async (page) => {
        if (!can('admin')) return;
        audit.loading = true; audit.page = page || 1;
        const r = await guard(() => svc.audit(auditFilter(), audit.page));
        audit.loading = false;
        if (r) Object.assign(audit, { items: r.items, total: r.total, pageSize: r.page_size });
      };
      const auditPages = computed(() => Math.max(1, Math.ceil(audit.total / audit.pageSize)));
      // exportAuditCSV tải phản hồi POST /api/audit/export (CSV dựng ở server, D-214).
      const exportAuditCSV = async () => {
        const csv = await guard(() => svc.exportAudit(auditFilter()));
        if (csv !== undefined) download('audit.csv', csv, 'text/csv;charset=utf-8;');
      };

      /* ---------- Nạp dữ liệu theo trang ---------- */
      // loadRoute nạp phần dữ liệu riêng của trang đang mở (sau khi đã đăng nhập).
      async function loadRoute() {
        if (auth.status !== 'ready') return;
        if (!curBatchId.value && ['host', 'rule', 'search', 'graph', 'diff'].includes(route.page)) return;
        switch (route.page) {
          case 'host': return loadHostPage();
          case 'rule': return loadRulePage();
          case 'search': return search.items.length || search.error ? undefined : runSearch(1);
          case 'graph': return loadGraph();
          case 'diff': diff.host = route.param || diff.host; return loadDiff(false);
          case 'ingest': return loadIngest();
          case 'users': return loadUsers();
          case 'ops': return can('operator') ? guard(loadOps) : undefined;
          case 'audit': return loadAudit(1);
          case 'whitelist': { const w = await guard(() => svc.exceptions()); if (w) whitelist.value = w; return undefined; }
          default: return undefined;
        }
      }
      watch(() => [route.page, route.param, route.sub], loadRoute);

      /* ---------- Command palette, phím tắt ---------- */
      const cmdResults = computed(() => {
        const q = cmdQuery.value.trim().toLowerCase();
        const out = [];
        navGroups.value.forEach((g) => g.items.forEach((it) => {
          if (!q || it.label.toLowerCase().includes(q) || it.id.includes(q)) out.push({ type: 'Trang', title: it.label, sub: '#/' + it.id, icon: it.icon, action: () => go(it.id) });
        }));
        hosts.value.forEach((h) => {
          if (!q || (h.name + h.ip + h.cluster).toLowerCase().includes(q)) out.push({ type: 'Host', title: h.name, sub: h.ip + ' · ' + h.cluster, icon: 'server', action: () => go('host/' + enc(h.name)) });
        });
        return out.slice(0, 9);
      });
      const onKeydown = (e) => {
        if (auth.status !== 'ready') return;
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
          e.preventDefault(); cmdOpen.value = !cmdOpen.value; cmdQuery.value = '';
        } else if (e.key === 'Escape') {
          cmdOpen.value = false; modal.open = false; mobileMenuOpen.value = false;
        } else if (route.page === 'findings' && ['ArrowDown', 'ArrowUp'].includes(e.key) && document.activeElement.tagName !== 'INPUT') {
          e.preventDefault();
          const list = filteredFindings.value;
          const idx = list.findIndex((x) => x.id === (activeRisk.value && activeRisk.value.id));
          if (idx >= 0) selectedRiskId.value = list[e.key === 'ArrowDown' ? Math.min(list.length - 1, idx + 1) : Math.max(0, idx - 1)].id;
        }
      };
      onMounted(() => {
        window.addEventListener('hashchange', onHashChange);
        window.addEventListener('keydown', onKeydown);
        bootstrap();
      });
      onUnmounted(() => { window.removeEventListener('hashchange', onHashChange); window.removeEventListener('keydown', onKeydown); });

      return {
        dark, toggleTheme, railHovered, mobileMenuOpen, cmdOpen, cmdQuery, cmdResults,
        toasts, notify, copyText, exportCSV, download,
        auth, can, doLogin, doLogout, initials, route, go, enc, navGroups, activeNavId, activePattern, openAlertCount,
        batches, batchSel, curBatchId, coreLoading, noBatch, loadErrors, loadCore,
        kpiCards, sevSegments, meta, codeBreakdown, trendChartOpt, codeChartOpt, dash,
        hosts, hostsInfo, risks, risksInfo, anomalies, whitelist, users, alerts, opsStatus,
        SEV_LIST: S.SEV_LIST, SEV_PILLS, riskCodes, findFilter, filteredFindings, selectedRiskId, activeRisk, hoverRisk, openRuleOf,
        anomMode, anomFiltered, anomSel, activeAnom, hoverAnom,
        hostFilter, toggleSort, filteredHosts, HOST_TABS, hostPage, hostTabKey, hostOnlyFindings, selectedChain, currentHostFindings, chainTree, currentHostRules,
        revealCell, isMasked, reanalyzeHost, rulePage, currentRule,
        QUERY_PRESETS, search, runSearch, searchPages, queryHistogramOpt,
        forensicForm, forensic, runForensic, graph, loadGraph, openGraphHost, diff, loadDiff, diffTotals,
        modal, wlForm, openWlModal, saveWhitelist, revokeWhitelist,
        ingest, onFileChange, startUpload, requeueFiles, forceCloseBatch, genScript, failedFileIds,
        riskCfg, sensitivePorts, saveRiskDraft, applyRisk, reanalyzeAll,
        ROLES, userForm, tempPw, openUserModal, saveUser, resetUserPassword, unlockUser, toggleUserDisabled, changeUserRole,
        ackAlert, toggleCleanup, pwForm, changePassword, audit, auditPages, loadAudit, exportAuditCSV
      };
    }
  }).mount('#app');
})();
