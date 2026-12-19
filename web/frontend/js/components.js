/* ==========================================================================
   ItableV2 (007-web) — Shared UI & Data Visualization Components
   Includes: AppIcon, SeverityPill, StatusPill, Pager, ErrorState, EmptyState,
             QueryBox (pos underline), HistoryStrip (8 cells), EvidenceView,
             ExceptionModal (<=2y validation), EChartBox, NeighborhoodGraph,
             and OverviewGraph20k (~20,000 nodes smooth Canvas/WebGL-style)
   ========================================================================== */
window.FWA_COMPONENTS = (function () {
  const { ref, reactive, computed, watch, onMounted, onUnmounted, nextTick } = Vue;
  const Q = window.FWA_QUERY;

  function toPascal(str) {
    return String(str || 'circle')
      .split('-')
      .map(s => s.charAt(0).toUpperCase() + s.slice(1))
      .join('');
  }

  /* ---------- 1. AppIcon ---------- */
  const AppIcon = {
    props: {
      name: { type: String, required: true },
      size: { type: [Number, String], default: 16 },
      strokeWidth: { type: [Number, String], default: 1.9 }
    },
    template: `<span ref="el" class="inline-flex items-center justify-center shrink-0 leading-none" aria-hidden="true"></span>`,
    setup(props) {
      const el = ref(null);
      const render = () => {
        if (!el.value || !window.lucide) return;
        const L = window.lucide;
        const def = L.icons && L.icons[toPascal(props.name)];
        el.value.innerHTML = '';
        if (def && typeof L.createElement === 'function') {
          const svg = L.createElement(def);
          svg.setAttribute('width', String(props.size));
          svg.setAttribute('height', String(props.size));
          svg.setAttribute('stroke-width', String(props.strokeWidth));
          el.value.appendChild(svg);
        } else {
          const i = document.createElement('i');
          i.setAttribute('data-lucide', props.name);
          i.style.width = props.size + 'px';
          i.style.height = props.size + 'px';
          el.value.appendChild(i);
          if (typeof L.createIcons === 'function') L.createIcons();
        }
      };
      onMounted(render);
      watch(() => [props.name, props.size, props.strokeWidth], render);
      return { el };
    }
  };

  /* ---------- 2. SeverityPill (Critical / High / Medium / Low / Info) ---------- */
  const SeverityPill = {
    props: { value: { type: String, default: '' }, label: { type: String, default: '' } },
    computed: {
      cls() {
        const v = (this.value || '').toUpperCase();
        if (v === 'CRITICAL') return 'b-crit';
        if (v === 'HIGH') return 'b-high';
        if (v === 'MEDIUM') return 'b-med';
        if (v === 'LOW') return 'b-low';
        return 'b-info';
      }
    },
    template: `<span v-if="value" class="ui-badge" :class="cls"><span class="ui-dot"></span>{{ label || value }}</span><span v-else class="text-[var(--muted)] text-xs">—</span>`
  };

  /* ---------- 3. StatusPill ---------- */
  const StatusPill = {
    props: { value: { type: String, default: '' }, label: { type: String, default: '' }, dot: { type: Boolean, default: true } },
    computed: {
      cls() {
        const v = (this.value || '').toUpperCase();
        if (['CRITICAL'].includes(v)) return 'b-crit';
        if (['HIGH', 'ERROR', 'FAILED', 'DENIED', 'DISABLED', 'TEMP_LOCKED', 'COLLECTION_FAILED'].includes(v)) return 'b-high';
        if (['MEDIUM', 'PARTIAL', 'REJECTED_STALE', 'PROCESSING', 'ALLOW', 'DNAT', 'MUST_CHANGE', 'RECURRING'].includes(v)) return 'b-med';
        if (['LOW', 'NEW'].includes(v)) return 'b-low';
        if (['OK', 'DONE', 'DROP', 'FULL', 'UP', 'ACTIVE', 'IDLE', 'READY', 'LOADED'].includes(v)) return 'b-ok';
        return 'b-info';
      }
    },
    template: `<span class="ui-badge" :class="cls"><span v-if="dot" class="ui-dot"></span>{{ label || value }}</span>`
  };

  /* ---------- 4. ErrorState (Review Focus 5: API 500 + Retry Button) ---------- */
  const ErrorState = {
    components: { AppIcon },
    props: { message: { type: String, default: 'Không thể tải dữ liệu từ máy chủ.' } },
    emits: ['retry'],
    template: `
      <div class="ui-card p-8 text-center space-y-3 border-rose-500/30">
        <div class="w-11 h-11 rounded-2xl b-high mx-auto flex items-center justify-center">
          <app-icon name="alert-triangle" :size="20"></app-icon>
        </div>
        <div class="font-bold text-sm">Lỗi tải dữ liệu</div>
        <div class="text-xs text-[var(--muted)] max-w-md mx-auto">{{ message }}</div>
        <div>
          <button @click="$emit('retry')" class="ui-btn ui-btn-primary">
            <app-icon name="refresh-cw" :size="14"></app-icon> Thử lại
          </button>
        </div>
      </div>
    `
  };

  /* ---------- 5. EmptyState ---------- */
  const EmptyState = {
    components: { AppIcon },
    props: { title: { type: String, default: 'Không có dữ liệu phù hợp' }, hint: { type: String, default: '' }, icon: { type: String, default: 'inbox' } },
    template: `
      <div class="p-10 text-center space-y-2">
        <app-icon :name="icon" :size="28" class="text-[var(--muted)] opacity-60"></app-icon>
        <div class="text-sm font-bold">{{ title }}</div>
        <div v-if="hint" class="text-xs text-[var(--muted)]">{{ hint }}</div>
      </div>
    `
  };

  /* ---------- 6. Pager (Server Pagination) ---------- */
  const Pager = {
    components: { AppIcon },
    props: {
      page: { type: Number, default: 1 },
      pageSize: { type: Number, default: 10 },
      total: { type: Number, default: 0 }
    },
    emits: ['update:page'],
    setup(props) {
      const totalPages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)));
      const from = computed(() => props.total === 0 ? 0 : (props.page - 1) * props.pageSize + 1);
      const to = computed(() => Math.min(props.total, props.page * props.pageSize));
      return { totalPages, from, to };
    },
    template: `
      <div class="px-4 py-2.5 border-t border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-xs">
        <span class="text-[var(--muted)] tabular-nums">Hiển thị <strong>{{ from }}–{{ to }}</strong> / <strong>{{ total }}</strong> bản ghi</span>
        <div class="flex items-center gap-1.5">
          <button class="ui-btn !py-1 !px-2.5" :disabled="page <= 1" @click="$emit('update:page', page - 1)">← Trước</button>
          <span class="px-2 font-mono font-semibold tabular-nums">Trang {{ page }} / {{ totalPages }}</span>
          <button class="ui-btn !py-1 !px-2.5" :disabled="page >= totalPages" @click="$emit('update:page', page + 1)">Sau →</button>
        </div>
      </div>
    `
  };

  /* ---------- 7. QueryBox (WHERE Syntax Highlighting + Exact `pos` Error Underline) ---------- */
  const QueryBox = {
    components: { AppIcon },
    props: {
      modelValue: { type: String, default: '' },
      placeholder: { type: String, default: '' },
      presets: { type: Array, default: () => [] },
      error: { type: Object, default: null }, // { message, pos }
      buttonText: { type: String, default: 'Truy vấn' }
    },
    emits: ['update:modelValue', 'submit'],
    setup(props) {
      const previewHtml = computed(() => Q.highlightHTML(props.modelValue, props.error?.pos ?? null));
      return { previewHtml };
    },
    template: `
      <div class="space-y-2">
        <form @submit.prevent="$emit('submit')" class="query-bar" :class="{ 'has-error': !!error }">
          <app-icon name="terminal" :size="16" class="text-[var(--accent)] shrink-0"></app-icon>
          <input
            :value="modelValue"
            @input="$emit('update:modelValue', $event.target.value)"
            :placeholder="placeholder"
            spellcheck="false"
            class="flex-1 bg-transparent border-0 outline-none font-mono text-xs sm:text-sm text-[var(--text)]">
          <button v-if="modelValue" type="button" @click="$emit('update:modelValue', ''); $emit('submit')" class="ui-btn !py-1 !px-2 text-xs">Xóa</button>
          <button type="submit" class="ui-btn ui-btn-primary !py-1.5">{{ buttonText }}</button>
        </form>

        <!-- Highlighted Token Preview / Exact Error Character Underline (Review Focus 3!) -->
        <div v-if="modelValue" class="px-3 py-1.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)] font-mono text-xs flex flex-wrap items-center gap-2">
          <span class="text-[10px] uppercase font-sans font-bold text-[var(--muted)]">{{ error ? 'Vị trí lỗi:' : 'Cú pháp:' }}</span>
          <span v-html="previewHtml" class="break-all"></span>
        </div>

        <div v-if="error" class="px-3 py-2 rounded-xl b-high text-xs flex items-center gap-2">
          <app-icon name="alert-circle" :size="14"></app-icon>
          <span><strong>Lỗi cú pháp<template v-if="error.pos !== null && error.pos !== undefined"> (ký tự {{ error.pos + 1 }})</template>:</strong> {{ error.message }}</span>
        </div>

        <div v-if="presets.length" class="flex flex-wrap items-center gap-1.5">
          <span class="text-[11px] text-[var(--muted)] mr-1">Gợi ý nhanh:</span>
          <button
            v-for="p in presets"
            :key="p"
            type="button"
            @click="$emit('update:modelValue', p); $emit('submit')"
            class="query-chip">{{ p }}</button>
        </div>
      </div>
    `
  };

  /* ---------- 8. HistoryStrip (8 Batch Cells + <=3 Lifecycle Events) ---------- */
  const HistoryStrip = {
    props: {
      cells: { type: Array, default: () => [] },
      events: { type: Array, default: () => [] },
      labels: { type: Array, default: null } // nhãn 8 ô (cũ → mới); mặc định -7…nay vì API chưa trả id đợt
    },
    setup(props) {
      const defaults = ['-7', '-6', '-5', '-4', '-3', '-2', '-1', 'nay'];
      const batchLabels = new Proxy([], { get: (_, i) => (props.labels || defaults)[i] });
      const cellClass = (st) => {
        if (st === 'open') return 'hist-open';
        if (st === 'whitelisted') return 'hist-wl';
        if (st === 'closed') return 'hist-closed';
        return 'hist-absent';
      };
      const cellTitle = (st) => st === 'open' ? 'Đang mở' : st === 'whitelisted' ? 'Có ngoại lệ' : st === 'closed' ? 'Đã đóng / Không vi phạm' : 'Vắng mặt';
      return { batchLabels, cellClass, cellTitle };
    },
    template: `
      <div class="space-y-2.5">
        <div class="flex items-center justify-between text-xs">
          <span class="font-bold">Lịch sử 8 đợt gần nhất</span>
          <div class="flex items-center gap-2 text-[10px] text-[var(--muted)]">
            <span class="inline-flex items-center gap-1"><span class="w-2 h-2 rounded-xs bg-rose-500"></span>Mở</span>
            <span class="inline-flex items-center gap-1"><span class="w-2 h-2 rounded-xs bg-emerald-500/50"></span>Đóng</span>
            <span class="inline-flex items-center gap-1"><span class="w-2 h-2 rounded-xs bg-amber-500"></span>Ngoại lệ</span>
          </div>
        </div>
        <div class="grid grid-cols-8 gap-1.5">
          <div
            v-for="(c, idx) in cells.slice(0, 8)"
            :key="idx"
            class="h-7 rounded-lg flex items-center justify-center text-[10px] font-mono font-bold transition hover:scale-105"
            :class="cellClass(c)"
            :title="batchLabels[idx] + ': ' + cellTitle(c)">
            {{ batchLabels[idx] }}
          </div>
        </div>
        <ul v-if="events && events.length" class="space-y-1 text-xs text-[var(--muted)] pt-1">
          <li v-for="(ev, i) in events.slice(0, 3)" :key="i" class="flex items-start gap-2">
            <span class="font-mono text-[11px] text-[var(--text-2)] shrink-0">{{ ev.at }}</span>
            <span>— {{ ev.text }}</span>
          </li>
        </ul>
      </div>
    `
  };

  /* ---------- 9. EvidenceView (D-111: Auto-renders by keys in `data`) ---------- */
  const EvidenceView = {
    components: { StatusPill },
    props: { items: { type: Array, default: () => [] } },
    template: `
      <div class="space-y-3.5">
        <div v-for="(ev, idx) in items" :key="idx" class="p-3.5 rounded-2xl border border-[var(--border)] bg-[var(--surface-2)]/60 space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-bold">{{ ev.label }}</span>
            <span class="ui-badge b-info font-mono !text-[10px]">{{ ev.role }}</span>
          </div>

          <!-- 1) data.step -> Step list -->
          <ol v-if="ev.data && ev.data.step" class="relative border-l-2 border-[var(--border-strong)] ml-2 pl-4 space-y-2">
            <li v-for="(st, sIdx) in ev.data.step" :key="sIdx" class="relative">
              <span class="absolute -left-[21px] top-1 w-2.5 h-2.5 rounded-full bg-[var(--accent)]"></span>
              <div class="flex items-center gap-1.5 mb-0.5">
                <span class="font-mono text-[11px] font-bold">{{ st.chain }}</span>
                <status-pill :value="st.action" :dot="false"></status-pill>
              </div>
              <div class="code-box !py-1.5 !px-2.5 !text-[11px]">{{ st.raw }}</div>
            </li>
          </ol>

          <!-- 2) data.side -> Left/Right comparison -->
          <div v-else-if="ev.data && ev.data.side" class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div class="p-2.5 rounded-xl bg-[var(--surface)] border border-[var(--border)] space-y-1">
              <div class="text-[11px] font-bold text-emerald-600 dark:text-emerald-400">{{ ev.data.side.leftTitle }}</div>
              <div class="font-mono text-[11px] whitespace-pre-wrap break-all">{{ ev.data.side.left }}</div>
            </div>
            <div class="p-2.5 rounded-xl bg-[var(--surface)] border border-rose-500/30 space-y-1">
              <div class="text-[11px] font-bold text-rose-600 dark:text-rose-400">{{ ev.data.side.rightTitle }}</div>
              <div class="font-mono text-[11px] whitespace-pre-wrap break-all">{{ ev.data.side.right }}</div>
            </div>
          </div>

          <!-- 3) data.value + data.limit -> Threshold bar -->
          <div v-else-if="ev.data && ev.data.value !== undefined && ev.data.limit !== undefined" class="space-y-1.5">
            <div class="flex justify-between text-xs">
              <span class="text-[var(--muted)]">{{ ev.data.label }}</span>
              <span class="font-mono font-bold text-rose-600 dark:text-rose-400">
                {{ ev.data.value.toLocaleString('vi') }} / ngưỡng {{ ev.data.limit.toLocaleString('vi') }} {{ ev.data.unit || '' }}
              </span>
            </div>
            <div class="h-2.5 rounded-full bg-[var(--surface)] border border-[var(--border)] overflow-hidden">
              <div class="h-full bg-rose-500 rounded-full" :style="{ width: Math.min(100, Math.round(ev.data.value / Math.max(1, ev.data.limit) * 25)) + '%' }"></div>
            </div>
          </div>

          <!-- 4) data.src -> Source list -->
          <ul v-else-if="ev.data && ev.data.src" class="space-y-1">
            <li v-for="(s, i) in ev.data.src" :key="i" class="font-mono text-xs px-2.5 py-1.5 rounded-lg bg-[var(--surface)] border border-[var(--border)]">
              {{ s }}
            </li>
          </ul>

          <!-- 5) data.key -> Key-value pairs -->
          <dl v-else-if="ev.data && ev.data.key" class="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
            <div v-for="(val, k) in ev.data.key" :key="k" class="p-2 rounded-lg bg-[var(--surface)] border border-[var(--border)]">
              <dt class="text-[10px] uppercase font-mono text-[var(--muted)]">{{ k }}</dt>
              <dd class="font-mono font-semibold mt-0.5 break-all">{{ val }}</dd>
            </div>
          </dl>
        </div>
      </div>
    `
  };

  /* ---------- 10. ExceptionModal (Task 6: Mandatory reason & <= 2 years expires_at) ---------- */
  const ExceptionModal = {
    components: { AppIcon },
    props: {
      open: Boolean,
      findingKeys: { type: Array, default: () => [] }
    },
    emits: ['close', 'saved'],
    setup(props, { emit }) {
      const reason = ref('');
      const expiresAt = ref('2027-06-08');
      const formErr = ref('');
      const saving = ref(false);

      watch(() => props.open, (v) => {
        if (v) { reason.value = ''; expiresAt.value = '2027-06-08'; formErr.value = ''; }
      });

      const submit = async () => {
        formErr.value = '';
        if (!props.findingKeys.length) { formErr.value = 'Chưa chọn finding nào.'; return; }
        if (!reason.value.trim()) { formErr.value = 'Lý do chấp nhận rủi ro là bắt buộc.'; return; }
        if (!expiresAt.value) { formErr.value = 'Ngày hết hạn là bắt buộc.'; return; }

        // Block right on form if > 2 years from 2026-12-08!
        const today = new Date('2026-12-08T00:00:00');
        const maxDate = new Date('2028-12-08T23:59:59');
        const picked = new Date(expiresAt.value + 'T00:00:00');
        if (picked <= today) {
          formErr.value = 'Ngày hết hạn phải lớn hơn ngày hiện tại (08/12/2026).';
          return;
        }
        if (picked > maxDate) {
          formErr.value = 'Thời hạn ngoại lệ tối đa 2 năm (không vượt quá 08/12/2028) — đã chặn trước khi gửi API.';
          return;
        }

        saving.value = true;
        try {
          await window.FWA_API.request('POST', '/api/exceptions', {
            body: { finding_keys: props.findingKeys, reason: reason.value, expires_at: expiresAt.value }
          });
          emit('saved');
          emit('close');
        } catch (err) {
          formErr.value = err.message;
        } finally {
          saving.value = false;
        }
      };

      return { reason, expiresAt, formErr, saving, submit };
    },
    template: `
      <transition name="modal-fade">
        <div v-if="open" class="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-xs" @click.self="$emit('close')">
          <form @submit.prevent="submit" class="modal-box ui-card w-full max-w-lg p-6 space-y-4 shadow-2xl">
            <div class="flex items-center justify-between">
              <h3 class="text-base font-extrabold">Chấp nhận rủi ro (Tạo ngoại lệ)</h3>
              <button type="button" @click="$emit('close')" class="ui-btn !p-1.5"><app-icon name="x" :size="15"></app-icon></button>
            </div>
            <div>
              <label class="block text-xs font-bold text-[var(--muted)] mb-1">Finding áp dụng ({{ findingKeys.length }})</label>
              <div class="flex flex-wrap gap-1.5 p-2.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
                <span v-for="k in findingKeys" :key="k" class="ui-badge b-accent font-mono">{{ k }}</span>
              </div>
            </div>
            <div>
              <label class="block text-xs font-bold text-[var(--muted)] mb-1">Ngày hết hạn (bắt buộc · tối đa 2 năm đến 08/12/2028)</label>
              <input type="date" v-model="expiresAt" class="ui-input w-full font-mono">
              <div class="flex gap-1.5 mt-1.5">
                <button type="button" @click="expiresAt = '2027-03-08'" class="query-chip">+3 tháng</button>
                <button type="button" @click="expiresAt = '2027-12-08'" class="query-chip">+1 năm</button>
                <button type="button" @click="expiresAt = '2029-05-01'" class="query-chip text-rose-500">Thử &gt; 2 năm (kiểm lỗi chặn)</button>
              </div>
            </div>
            <div>
              <label class="block text-xs font-bold text-[var(--muted)] mb-1">Lý do & Mã phê duyệt (bắt buộc)</label>
              <textarea v-model="reason" rows="3" class="ui-input w-full" placeholder="Ví dụ: Theo phiếu phê duyệt SEC-2026-881, mạng lưu trữ nội bộ đã cô lập VLAN..."></textarea>
            </div>
            <div v-if="formErr" class="p-3 rounded-xl b-high text-xs font-semibold flex items-center gap-2">
              <app-icon name="alert-triangle" :size="15"></app-icon>
              <span>{{ formErr }}</span>
            </div>
            <div class="flex justify-end gap-2 pt-2">
              <button type="button" @click="$emit('close')" class="ui-btn">Hủy</button>
              <button type="submit" :disabled="saving" class="ui-btn ui-btn-primary">Lưu ngoại lệ</button>
            </div>
          </form>
        </div>
      </transition>
    `
  };

  /* ---------- 11. EChartBox ---------- */
  /* FindingInspector: khung chi tiết một finding (bên phải bố cục chia đôi, D-113). Chỉ phát sự kiện, không tự gọi API. */
  const FindingInspector = {
    components: { SeverityPill, EvidenceView, HistoryStrip },
    props: { finding: Object, isAdmin: Boolean, isLatestBatch: { type: Boolean, default: true } },
    emits: ['full', 'secondary', 'except', 'open-rule', 'open-host'],
    template: `
      <aside class="ui-card inspector-sticky p-5">
        <div :key="finding.key" class="inspector-body space-y-4">
          <div v-if="!isLatestBatch && finding.past_note" class="p-2.5 rounded-xl b-med text-xs font-semibold">Đợt cũ: {{ finding.past_note }}</div>
          <div class="flex items-start justify-between gap-2 pb-3 border-b border-[var(--border)]">
            <div class="min-w-0">
              <div class="flex items-center gap-2 flex-wrap">
                <severity-pill :value="finding.severity"></severity-pill>
                <span class="font-mono font-extrabold text-sm">{{ finding.policy }}</span>
                <span class="font-mono text-xs text-[var(--muted)]">({{ finding.key }})</span>
              </div>
              <h3 class="text-sm font-bold mt-1.5 leading-snug">{{ finding.title }}</h3>
            </div>
            <button @click="$emit('full')" class="ui-btn !py-1 !px-2.5 text-xs shrink-0">Xem đủ</button>
          </div>
          <evidence-view :items="finding.evidence"></evidence-view>
          <div v-if="finding.secondary && finding.secondary.length" class="p-3 rounded-xl bg-[var(--surface-2)] flex items-center justify-between text-xs">
            <span>Có <strong>{{ finding.secondary.length }}</strong> finding phụ đi kèm</span>
            <button @click="$emit('secondary', finding.secondary)" class="text-[var(--accent)] font-bold hover:underline cursor-pointer">Xem finding phụ</button>
          </div>
          <history-strip :cells="finding.history.cells" :events="finding.history.events"></history-strip>
          <div class="flex flex-wrap gap-2 pt-2 border-t border-[var(--border)]">
            <button v-if="isAdmin && !finding.whitelisted" @click="$emit('except', [finding.key])" class="ui-btn ui-btn-primary">Chấp nhận rủi ro…</button>
            <button @click="$emit('open-rule', finding)" class="ui-btn">Chi tiết Rule</button>
            <button @click="$emit('open-host', finding)" class="ui-btn">Mở Host</button>
          </div>
        </div>
      </aside>
    `
  };

  const EChartBox = {
    props: { option: { type: Object, required: true }, height: { type: String, default: '240px' } },
    template: `<div ref="el" :style="{ height }" class="w-full"></div>`,
    setup(props) {
      const el = ref(null);
      let chart = null;
      let ro = null;
      const init = () => {
        if (!el.value || !window.echarts) return;
        chart = window.echarts.init(el.value);
        chart.setOption(props.option, true);
        if (window.ResizeObserver) {
          ro = new ResizeObserver(() => chart && chart.resize());
          ro.observe(el.value);
        }
      };
      onMounted(() => nextTick(init));
      watch(() => props.option, (opt) => { if (chart && opt) chart.setOption(opt, true); }, { deep: true });
      onUnmounted(() => { if (ro) ro.disconnect(); if (chart) chart.dispose(); });
      return { el };
    }
  };

  /* ---------- 12. NeighborhoodGraph (Task 9: Cytoscape.js + test3.1 controls) ---------- */
  const NeighborhoodGraph = {
    components: { AppIcon, SeverityPill },
    props: {
      nodes: { type: Array, default: () => [] },
      edges: { type: Array, default: () => [] },
      truncated: { type: Boolean, default: false },
      hostList: { type: Array, default: () => [] },
      centerHost: { type: String, default: 'ctl-hn-01' },
      depth: { type: Number, default: 1 },
      onlyHigh: Boolean,
      onlyNat: Boolean,
      dark: Boolean
    },
    emits: ['update:centerHost', 'update:depth', 'update:onlyHigh', 'update:onlyNat', 'open-host', 'expand-node'],
    setup(props, { emit }) {
      const cyRef = ref(null);
      const layoutName = ref('circle');
      const hovered = ref(null);
      const pinned = ref(null);
      const activeInspector = computed(() => hovered.value || pinned.value);
      let cy = null;

      // hostName lấy tên host từ nhãn nút ("tên\nIP"); nút dải mạng trả về id.
      const hostName = (d) => d.kind === 'host' ? String(d.label || d.id).split('\n')[0] : d.id;
      // isCenter cho biết nút là host trung tâm (centerHost có thể là tên hoặc IP).
      const isCenter = (d) => d.kind === 'host' && (d.ip === props.centerHost || hostName(d) === props.centerHost);
      // centerValue chuẩn hoá centerHost về tên host trong danh sách để ô chọn luôn khớp một option.
      const centerValue = computed(() => {
        const h = props.hostList.find(x => x.host === props.centerHost || x.ip === props.centerHost);
        return h ? h.host : props.centerHost;
      });
      // hostChoices là danh sách host cho ô chọn; thêm host hiện tại nếu nằm ngoài 200 host đầu.
      const hostChoices = computed(() => props.hostList.some(h => h.host === centerValue.value) || !centerValue.value
        ? props.hostList : [{ host: centerValue.value }, ...props.hostList]);

      const buildStyle = () => {
        const txt = props.dark ? '#F1F5F9' : '#0F172A';
        const bgLbl = props.dark ? '#121826' : '#FFFFFF';
        return [
          {
            selector: 'node[kind = "host"]',
            style: {
              'shape': 'ellipse',
              'background-color': ele => ele.data('high') > 0 ? '#E11D48' : (props.dark ? '#38BDF8' : '#4F46E5'),
              'width': ele => 36 + Math.min(24, ele.data('high') * 5),
              'height': ele => 36 + Math.min(24, ele.data('high') * 5),
              'label': 'data(label)',
              'color': txt, 'font-family': 'Plus Jakarta Sans, sans-serif', 'font-size': 11, 'font-weight': 600,
              'text-valign': 'bottom', 'text-margin-y': 7, 'text-wrap': 'wrap',
              'border-width': 3, 'border-color': bgLbl
            }
          },
          // Host trung tâm: viền accent dày để nhận ra điểm bắt đầu của lân cận (D-206).
          { selector: 'node.center', style: { 'border-width': 5, 'border-color': props.dark ? '#38BDF8' : '#4F46E5' } },
          {
            // Task 9: Network range node (`kind: range`) drawn as gray rectangle!
            selector: 'node[kind = "range"]',
            style: {
              'shape': 'round-rectangle',
              'background-color': props.dark ? '#475569' : '#94A3B8',
              'width': 78, 'height': 34,
              'label': 'data(label)',
              'color': txt, 'font-family': 'JetBrains Mono, monospace', 'font-size': 10, 'font-weight': 600,
              'text-valign': 'bottom', 'text-margin-y': 6, 'text-wrap': 'wrap',
              'border-width': 2, 'border-color': bgLbl
            }
          },
          {
            selector: 'edge',
            style: {
              'width': ele => ['Critical', 'High'].includes(ele.data('severity')) ? 2.8 : 1.8,
              'line-color': ele => ['Critical', 'High'].includes(ele.data('severity')) ? '#E11D48' : ele.data('severity') === 'Medium' ? '#D97706' : (props.dark ? '#64748B' : '#94A3B8'),
              'target-arrow-color': ele => ['Critical', 'High'].includes(ele.data('severity')) ? '#E11D48' : ele.data('severity') === 'Medium' ? '#D97706' : (props.dark ? '#64748B' : '#94A3B8'),
              'target-arrow-shape': 'triangle',
              'curve-style': 'bezier',
              'label': 'data(label)',
              'font-family': 'JetBrains Mono, monospace', 'font-size': 9.5, 'color': txt,
              'text-background-color': bgLbl, 'text-background-opacity': 0.88, 'text-background-padding': 3,
              'line-style': ele => ele.data('nat') ? 'dashed' : 'solid'
            }
          },
          { selector: '.faded', style: { 'opacity': 0.24 } },
          { selector: '.highlighted', style: { 'border-width': 4, 'border-color': '#38BDF8' } }
        ];
      };

      const mountCy = () => {
        if (!cyRef.value || !window.cytoscape) return;
        if (cy) cy.destroy();
        const elements = [
          ...props.nodes.map(n => ({ data: { ...n }, classes: isCenter(n) ? 'center' : '' })),
          ...props.edges.map(e => ({ data: { ...e } }))
        ];
        cy = window.cytoscape({
          container: cyRef.value,
          elements,
          style: buildStyle(),
          layout: { name: layoutName.value, padding: 60, animate: true, animationDuration: 320 }
        });

        let lastTapTime = 0;
        let lastTapId = null;

        cy.on('mouseover', 'node', (evt) => {
          const n = evt.target;
          cy.elements().addClass('faded');
          n.closedNeighborhood().removeClass('faded');
          n.addClass('highlighted');
          hovered.value = { kind: 'node', data: n.data() };
        });
        cy.on('mouseout', 'node', () => { cy.elements().removeClass('faded highlighted'); hovered.value = null; });

        cy.on('mouseover', 'edge', (evt) => {
          const e = evt.target;
          cy.elements().addClass('faded');
          e.connectedNodes().union(e).removeClass('faded');
          hovered.value = { kind: 'edge', data: e.data() };
        });
        cy.on('mouseout', 'edge', () => { cy.elements().removeClass('faded highlighted'); hovered.value = null; });

        cy.on('tap', 'node', (evt) => {
          const d = evt.target.data();
          const now = Date.now();
          // Double-click expands +1 depth!
          if (lastTapId === d.id && now - lastTapTime < 350) {
            emit('expand-node', d.id);
          } else {
            pinned.value = { kind: 'node', data: d };
          }
          lastTapId = d.id;
          lastTapTime = now;
        });
        cy.on('tap', (evt) => { if (evt.target === cy) pinned.value = null; });
      };

      const runLayout = (name) => {
        if (name) layoutName.value = name;
        if (cy) cy.layout({ name: layoutName.value, padding: 60, animate: true, animationDuration: 340 }).run();
      };
      const zoomBy = (f) => cy && cy.zoom({ level: cy.zoom() * f, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
      const fitGraph = () => cy && cy.fit(undefined, 54);

      onMounted(() => nextTick(mountCy));
      watch(() => [props.nodes, props.edges, props.dark, props.centerHost], () => nextTick(mountCy), { deep: true });
      onUnmounted(() => cy && cy.destroy());

      return { cyRef, layoutName, pinned, activeInspector, runLayout, zoomBy, fitGraph, hostName, centerValue, hostChoices };
    },
    template: `
      <div class="canvas-stage">
        <!-- Review Focus 4: Truncated > 2,000 nodes warning banner -->
        <div v-if="truncated" class="absolute top-4 left-1/2 -translate-x-1/2 z-20 px-4 py-2.5 rounded-2xl b-med shadow-lg flex items-center gap-2 text-xs font-bold">
          <app-icon name="alert-triangle" :size="16"></app-icon>
          <span>Đồ thị vượt trần 2.000 nút (truncated) — Vui lòng thu hẹp bộ lọc hoặc giảm độ sâu!</span>
        </div>

        <div ref="cyRef" class="w-full h-full"></div>

        <!-- Floating Top-Left Controls (exact test3.1 look + Host & Depth 1..6) -->
        <div class="ui-glass absolute top-4 left-4 z-10 rounded-2xl p-3.5 w-72 space-y-3">
          <div class="flex items-center justify-between">
            <span class="text-xs font-bold flex items-center gap-1.5">
              <app-icon name="network" :size="14" class="text-[var(--accent)]"></app-icon> Đồ thị Lân cận
            </span>
            <button @click="runLayout()" class="text-xs font-semibold text-[var(--accent)] hover:underline cursor-pointer">Dựng lại</button>
          </div>

          <div class="grid grid-cols-3 gap-2">
            <div class="col-span-2">
              <label class="block text-[10px] font-bold text-[var(--muted)] mb-1">Host trung tâm</label>
              <select :value="centerValue" @change="$emit('update:centerHost', $event.target.value)" class="ui-input w-full !py-1 !px-2 text-xs font-mono">
                <option v-for="h in hostChoices" :key="h.host" :value="h.host">{{ h.host }}</option>
              </select>
            </div>
            <div>
              <label class="block text-[10px] font-bold text-[var(--muted)] mb-1">Độ sâu (1–6)</label>
              <select :value="depth" @change="$emit('update:depth', Number($event.target.value))" class="ui-input w-full !py-1 !px-2 text-xs font-mono">
                <option v-for="d in [1,2,3,4,5,6]" :key="d" :value="d">{{ d }}</option>
              </select>
            </div>
          </div>

          <div class="space-y-1">
            <div class="text-[10px] font-bold text-[var(--muted)]">Bố cục</div>
            <div class="grid grid-cols-3 gap-1">
              <button v-for="l in ['circle','breadthfirst','concentric']" :key="l" @click="runLayout(l)" class="ui-btn !py-1 !px-2 !text-[11px]" :class="{ 'ui-btn-primary': layoutName === l }">
                {{ l === 'circle' ? 'Vòng' : l === 'breadthfirst' ? 'Phân cấp' : 'Đồng tâm' }}
              </button>
            </div>
          </div>

          <div class="flex gap-1.5">
            <button @click="$emit('update:onlyHigh', !onlyHigh)" class="ui-btn flex-1 !py-1 !text-[11px]" :class="{ 'ui-btn-primary': onlyHigh }">Chỉ High</button>
            <button @click="$emit('update:onlyNat', !onlyNat)" class="ui-btn flex-1 !py-1 !text-[11px]" :class="{ 'ui-btn-primary': onlyNat }">Chỉ NAT</button>
          </div>

          <div class="pt-2 border-t border-[var(--border)] flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-[var(--muted)]">
            <span class="flex items-center gap-1"><span class="w-2.5 h-2.5 rounded-full bg-rose-500"></span>High/Crit</span>
            <span class="flex items-center gap-1"><span class="w-2.5 h-2.5 rounded-full bg-amber-500"></span>Med</span>
            <span class="flex items-center gap-1"><span class="w-3 h-2 rounded-xs bg-slate-400"></span>Dải mạng</span>
          </div>
        </div>

        <!-- Zoom Controls -->
        <div class="ui-glass absolute bottom-4 left-4 z-10 rounded-xl p-1 flex items-center gap-1">
          <button @click="zoomBy(1.2)" class="ui-btn !p-1.5 !border-0"><app-icon name="zoom-in" :size="15"></app-icon></button>
          <button @click="zoomBy(0.82)" class="ui-btn !p-1.5 !border-0"><app-icon name="zoom-out" :size="15"></app-icon></button>
          <button @click="fitGraph" class="ui-btn !p-1.5 !border-0"><app-icon name="maximize-2" :size="15"></app-icon></button>
        </div>

        <!-- Floating Right Host/Edge Inspector (Task 9 fields!) -->
        <transition name="hover-card" mode="out-in">
          <div v-if="activeInspector" :key="activeInspector.data.id" class="ui-glass absolute top-4 right-4 z-10 rounded-2xl p-4 w-72 space-y-3">
            <template v-if="activeInspector.kind === 'node'">
              <div class="flex items-start justify-between gap-2">
                <div>
                  <div class="font-bold text-sm">{{ activeInspector.data.kind === 'range' ? 'Dải mạng' : hostName(activeInspector.data) }}</div>
                  <div class="font-mono text-xs text-[var(--muted)]">
                    {{ activeInspector.data.ip }} · {{ (activeInspector.data.labels || []).join(', ') }}
                  </div>
                </div>
                <button v-if="pinned" @click="pinned = null" class="ui-btn !p-1"><app-icon name="x" :size="13"></app-icon></button>
              </div>
              <div v-if="activeInspector.data.kind === 'host'" class="space-y-3">
                <div class="grid grid-cols-3 gap-2 text-center text-xs">
                  <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">High</div><div class="font-bold text-rose-500">{{ activeInspector.data.high }}</div></div>
                  <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">Med</div><div class="font-bold text-amber-500">{{ activeInspector.data.med }}</div></div>
                  <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">Rules</div><div class="font-bold">{{ activeInspector.data.rules }}</div></div>
                </div>
                <div class="flex items-center justify-between text-xs px-1">
                  <span class="text-[var(--muted)]">Dữ liệu:</span>
                  <span class="font-semibold inline-flex items-center gap-1.5">
                    <span class="w-2 h-2 rounded-full" :class="activeInspector.data.data === 'full' ? 'bg-emerald-500' : 'bg-amber-500'"></span>
                    {{ activeInspector.data.data === 'full' ? 'Đủ' : 'Partial' }}
                  </span>
                </div>
                <button @click="$emit('open-host', activeInspector.data.id)" class="ui-btn ui-btn-primary w-full">
                  Mở chi tiết host <app-icon name="arrow-right" :size="14"></app-icon>
                </button>
              </div>
            </template>
            <template v-else>
              <div class="text-xs space-y-2">
                <div class="font-mono font-bold">{{ activeInspector.data.source }} → {{ activeInspector.data.target }}</div>
                <div class="flex justify-between"><span class="text-[var(--muted)]">Proto/Port</span><span class="font-mono font-bold">{{ activeInspector.data.label }}</span></div>
                <div class="flex justify-between"><span class="text-[var(--muted)]">Severity cạnh</span><severity-pill :value="activeInspector.data.severity || ''"></severity-pill></div>
                <div class="flex justify-between"><span class="text-[var(--muted)]">Hiệu lực</span><span class="font-mono font-bold">{{ activeInspector.data.effectiveness || '—' }}</span></div>
                <div v-if="activeInspector.data.rule_fp" class="flex justify-between"><span class="text-[var(--muted)]">Rule</span><span class="font-mono">{{ String(activeInspector.data.rule_fp).slice(0, 12) }}</span></div>
                <div class="flex justify-between"><span class="text-[var(--muted)]">Qua NAT</span><span>{{ activeInspector.data.nat ? 'Có (nét đứt)' : 'Không' }}</span></div>
              </div>
            </template>
          </div>
          <div v-else key="hint" class="ui-glass absolute bottom-4 right-4 z-10 rounded-xl px-3.5 py-2 text-xs text-[var(--muted)]">
            Bấm đúp nút để mở rộng thêm 1 tầng · Rê chuột để xem nhanh Inspector
          </div>
        </transition>
      </div>
    `
  };

  /* ---------- 13. OverviewGraph20k (2-Level Cluster Drill-Down — Zero Overlapping Labels!) ---------- */
  const OverviewGraph20k = {
    components: { AppIcon },
    props: {
      graphData: { type: Object, required: true }, // { nodes[19840], clusters[], edges[] }
      onlyHigh: Boolean,
      canRelayout: Boolean,
      dark: Boolean
    },
    emits: ['update:onlyHigh', 'relayout', 'open-neighborhood', 'open-host'],
    setup(props) {
      const canvasRef = ref(null);
      const activeCluster = ref(null); // null = Level 1 (All 5 clusters), string = Level 2 (Single cluster drill-down)
      const hoveredNode = ref(null);
      const selected = ref(null);
      const cam = reactive({ x: 0, y: 0, zoom: 0.78 });
      let dragging = false;
      let moved = false;
      let lastX = 0, lastY = 0;

      const visibleClusters = computed(() => props.graphData?.clusters || []);
      // namedServerCount: số server thật (nút có tên host) — các nút còn lại là dải mạng/IP ngoài.
      const namedServerCount = computed(() => (props.graphData?.nodes || []).filter(n => n.named).length);
      const currentClusterObj = computed(() => visibleClusters.value.find(c => c.name === activeCluster.value) || null);
      const clusterTopHosts = computed(() => {
        if (!activeCluster.value || !props.graphData?.nodes) return [];
        return props.graphData.nodes
          .filter(n => n.cluster === activeCluster.value && (n.named || n.high > 0))
          .sort((a, b) => (b.named ? 1 : 0) - (a.named ? 1 : 0) || b.high - a.high)
          .slice(0, 8);
      });

      const focusCluster = (clusterName) => {
        activeCluster.value = clusterName;
        selected.value = null;
        hoveredNode.value = null;
        const c = visibleClusters.value.find(x => x.name === clusterName);
        if (c) {
          cam.zoom = 1.55;
          cam.x = -c.cx * cam.zoom;
          cam.y = -c.cy * cam.zoom;
        } else fitAll();
        requestAnimationFrame(draw);
      };

      // fitAll đặt camera để thấy trọn mọi cụm theo toạ độ bố cục tính sẵn (thay vì zoom cố định).
      const fitAll = () => {
        const cs = visibleClusters.value, cvs = canvasRef.value;
        if (!cs.length || !cvs) { cam.x = 0; cam.y = 0; cam.zoom = 0.78; return; }
        const r = cvs.parentElement.getBoundingClientRect();
        const x0 = Math.min(...cs.map(c => c.cx - c.r - 16)), x1 = Math.max(...cs.map(c => c.cx + c.r + 16));
        const y0 = Math.min(...cs.map(c => c.cy - c.r - 16)), y1 = Math.max(...cs.map(c => c.cy + c.r + 16));
        cam.zoom = Math.min(8, Math.max(0.05, Math.min(r.width / (x1 - x0), r.height / (y1 - y0)) * 0.9));
        cam.x = -((x0 + x1) / 2) * cam.zoom; cam.y = -((y0 + y1) / 2) * cam.zoom;
      };

      const draw = () => {
        const cvs = canvasRef.value;
        if (!cvs || !props.graphData?.nodes) return;
        const rect = cvs.parentElement.getBoundingClientRect();
        const dpr = window.devicePixelRatio || 1;
        cvs.width = rect.width * dpr;
        cvs.height = rect.height * dpr;
        const ctx = cvs.getContext('2d');
        ctx.save();
        ctx.scale(dpr, dpr);
        ctx.clearRect(0, 0, rect.width, rect.height);

        ctx.translate(rect.width / 2 + cam.x, rect.height / 2 + cam.y);
        ctx.scale(cam.zoom, cam.zoom);

        const nodes = props.graphData.nodes;
        const filterCluster = activeCluster.value;

        // Draw edges
        ctx.lineWidth = 0.7 / cam.zoom;
        const nodeMap = new Map();
        for (const n of nodes) nodeMap.set(n.id, n);
        for (const e of (props.graphData.edges || [])) {
          if (props.onlyHigh && e.severity !== 'High' && e.severity !== 'Critical') continue;
          const a = nodeMap.get(e.source);
          const b = nodeMap.get(e.target);
          if (!a || !b) continue;
          if (filterCluster && a.cluster !== filterCluster && b.cluster !== filterCluster) continue;
          ctx.strokeStyle = (e.severity === 'High' || e.severity === 'Critical') ? 'rgba(225,29,72,0.34)' : (props.dark ? 'rgba(148,163,184,0.12)' : 'rgba(100,116,139,0.14)');
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }

        // Cluster boundary halos in Level 1 (or active cluster ring in Level 2)
        for (const c of visibleClusters.value) {
          if (filterCluster && c.name !== filterCluster) continue;
          ctx.save();
          ctx.strokeStyle = props.dark ? 'rgba(56, 189, 248, 0.25)' : 'rgba(79, 70, 229, 0.2)';
          ctx.fillStyle = props.dark ? 'rgba(56, 189, 248, 0.04)' : 'rgba(79, 70, 229, 0.03)';
          ctx.lineWidth = 1.6 / cam.zoom;
          ctx.beginPath();
          ctx.arc(c.cx, c.cy, c.r + 12, 0, Math.PI * 2);
          ctx.fill();
          ctx.stroke();
          ctx.restore();
        }

        // Batched normal dots
        ctx.fillStyle = props.dark ? 'rgba(56, 189, 248, 0.45)' : 'rgba(79, 70, 229, 0.42)';
        if (!props.onlyHigh) {
          ctx.beginPath();
          const rNorm = Math.max(1.2, (filterCluster ? 2.4 : 1.8) / Math.sqrt(cam.zoom));
          for (let i = 0; i < nodes.length; i++) {
            const n = nodes[i];
            if (n.high > 0) continue;
            if (filterCluster && n.cluster !== filterCluster) continue;
            ctx.rect(n.x - rNorm / 2, n.y - rNorm / 2, rNorm, rNorm);
          }
          ctx.fill();
        }

        // Batched High/Critical dots
        ctx.fillStyle = '#E11D48';
        ctx.beginPath();
        const rHigh = Math.max(2.4, (filterCluster ? 4.0 : 3.2) / Math.sqrt(cam.zoom));
        for (let i = 0; i < nodes.length; i++) {
          const n = nodes[i];
          if (n.high <= 0) continue;
          if (filterCluster && n.cluster !== filterCluster) continue;
          ctx.moveTo(n.x + rHigh, n.y);
          ctx.arc(n.x, n.y, rHigh, 0, Math.PI * 2);
        }
        ctx.fill();

        // LEVEL 1: Crisp Cluster Name Badges (ZERO overlapping node text!)
        if (!filterCluster) {
          const placed = []; // khung nhãn đã vẽ: cụm có tâm gần nhau thì đẩy nhãn sau xuống dưới để không đè chữ
          for (const c of visibleClusters.value) {
            const label = `${c.name} (${(c.count ?? 0).toLocaleString('vi')})`; // count = số nút của cụm; totalNodes là tổng toàn đồ thị
            const sub = `${c.highCount} High · Nhấn để mở cụm`;
            const fs = 13 / cam.zoom;
            const fsSub = 10 / cam.zoom;
            ctx.font = `700 ${fs}px "Plus Jakarta Sans", sans-serif`;
            const w = Math.max(ctx.measureText(label).width, 130 / cam.zoom) + 22 / cam.zoom;
            const h = 38 / cam.zoom;
            const bx = c.cx - w / 2;
            let by = c.cy - h / 2;
            while (placed.some(r => bx < r.x + r.w && r.x < bx + w && by < r.y + r.h && r.y < by + h)) by += h + 6 / cam.zoom;
            placed.push({ x: bx, y: by, w, h });
            ctx.fillStyle = props.dark ? 'rgba(18, 24, 38, 0.92)' : 'rgba(255, 255, 255, 0.94)';
            ctx.strokeStyle = props.dark ? 'rgba(148, 163, 184, 0.35)' : 'rgba(15, 23, 42, 0.16)';
            ctx.lineWidth = 1.2 / cam.zoom;
            ctx.beginPath();
            ctx.roundRect(bx, by, w, h, 10 / cam.zoom);
            ctx.fill();
            ctx.stroke();

            ctx.fillStyle = props.dark ? '#F1F5F9' : '#0F172A';
            ctx.textAlign = 'center';
            ctx.fillText(label, c.cx, by + 16 / cam.zoom);
            ctx.font = `600 ${fsSub}px "Plus Jakarta Sans", sans-serif`;
            ctx.fillStyle = '#E11D48';
            ctx.fillText(sub, c.cx, by + 30 / cam.zoom);
            ctx.textAlign = 'left';
          }
        } else {
          // LEVEL 2: Inside Cluster — Draw ONLY clean non-overlapping labels for named hosts + hovered/selected!
          const toLabel = nodes.filter(n => n.cluster === filterCluster && n.named).slice(0, 6);
          if (hoveredNode.value && !toLabel.includes(hoveredNode.value)) toLabel.push(hoveredNode.value);
          if (selected.value && !toLabel.includes(selected.value)) toLabel.push(selected.value);

          ctx.font = `600 ${11 / cam.zoom}px "JetBrains Mono", monospace`;
          for (const n of toLabel) {
            const padX = 6 / cam.zoom;
            const tw = ctx.measureText(n.id).width;
            const th = 16 / cam.zoom;
            const lx = n.x + 7 / cam.zoom;
            const ly = n.y - th / 2;
            ctx.fillStyle = props.dark ? 'rgba(18, 24, 38, 0.92)' : 'rgba(255, 255, 255, 0.94)';
            ctx.strokeStyle = n === selected.value || n === hoveredNode.value ? '#38BDF8' : (props.dark ? 'rgba(148,163,184,0.3)' : 'rgba(15,23,42,0.16)');
            ctx.lineWidth = 1 / cam.zoom;
            ctx.beginPath();
            ctx.roundRect(lx, ly, tw + padX * 2, th, 5 / cam.zoom);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = props.dark ? '#F1F5F9' : '#0F172A';
            ctx.fillText(n.id, lx + padX, n.y + 3.5 / cam.zoom);
          }
        }

        // Highlight selected/hovered node ring
        const ringNode = selected.value || hoveredNode.value;
        if (ringNode && (!filterCluster || ringNode.cluster === filterCluster)) {
          ctx.strokeStyle = '#38BDF8';
          ctx.lineWidth = 2.5 / cam.zoom;
          ctx.beginPath();
          ctx.arc(ringNode.x, ringNode.y, 7 / cam.zoom, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.restore();
      };

      const screenToWorld = (e) => {
        const cvs = canvasRef.value;
        const rect = cvs.getBoundingClientRect();
        return {
          wx: (e.clientX - rect.left - rect.width / 2 - cam.x) / cam.zoom,
          wy: (e.clientY - rect.top - rect.height / 2 - cam.y) / cam.zoom
        };
      };

      const findNodeAt = (wx, wy) => {
        let best = null;
        let bestDist = (14 / cam.zoom) ** 2;
        for (const n of props.graphData.nodes) {
          if (activeCluster.value && n.cluster !== activeCluster.value) continue;
          if (props.onlyHigh && n.high <= 0) continue;
          const d2 = (n.x - wx) ** 2 + (n.y - wy) ** 2;
          if (d2 < bestDist) { bestDist = d2; best = n; }
        }
        return best;
      };

      const onWheel = (e) => {
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.18 : 0.85;
        cam.zoom = Math.min(8, Math.max(0.05, cam.zoom * factor));
        requestAnimationFrame(draw);
      };
      const onDown = (e) => { dragging = true; moved = false; lastX = e.clientX; lastY = e.clientY; };
      const onMove = (e) => {
        if (dragging) {
          const dx = e.clientX - lastX, dy = e.clientY - lastY;
          if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
          cam.x += dx; cam.y += dy;
          lastX = e.clientX; lastY = e.clientY;
          requestAnimationFrame(draw);
          return;
        }
        // In Level 2, smoothly hover-label single node under cursor!
        if (activeCluster.value) {
          const { wx, wy } = screenToWorld(e);
          const hit = findNodeAt(wx, wy);
          if (hit !== hoveredNode.value) {
            hoveredNode.value = hit;
            requestAnimationFrame(draw);
          }
        }
      };
      const onUp = () => { dragging = false; };

      const onClick = (e) => {
        if (moved) return;
        const { wx, wy } = screenToWorld(e);

        // Level 1: Clicking any cluster drills down cleanly into that cluster!
        if (!activeCluster.value) {
          for (const c of visibleClusters.value) {
            const d = Math.hypot(wx - c.cx, wy - c.cy);
            if (d <= c.r + 16) {
              focusCluster(c.name);
              return;
            }
          }
          return;
        }

        // Level 2: Clicking a node selects it in Inspector
        selected.value = findNodeAt(wx, wy);
        requestAnimationFrame(draw);
      };

      const zoomBy = (f) => { cam.zoom = Math.min(8, Math.max(0.05, cam.zoom * f)); requestAnimationFrame(draw); };
      const resetCam = () => focusCluster(activeCluster.value);

      onMounted(() => { nextTick(() => { if (!activeCluster.value) fitAll(); draw(); }); window.addEventListener('resize', draw); });
      watch(() => props.graphData, () => nextTick(() => { if (!activeCluster.value) fitAll(); draw(); }));
      watch(() => [props.onlyHigh, props.dark], () => nextTick(draw));
      onUnmounted(() => window.removeEventListener('resize', draw));

      return {
        canvasRef, activeCluster, visibleClusters, currentClusterObj, namedServerCount, clusterTopHosts,
        selected, cam, focusCluster, onWheel, onDown, onMove, onUp, onClick, zoomBy, resetCam
      };
    },
    template: `
      <div class="canvas-stage select-none">
        <canvas
          ref="canvasRef"
          class="w-full h-full cursor-pointer active:cursor-grabbing block"
          @wheel="onWheel"
          @mousedown="onDown"
          @mousemove="onMove"
          @mouseup="onUp"
          @mouseleave="onUp"
          @click="onClick">
        </canvas>

        <!-- Floating Top-Left: Breadcrumb + Cluster Switcher -->
        <div class="ui-glass absolute top-4 left-4 z-10 rounded-2xl p-3.5 w-76 space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-bold">
              {{ activeCluster ? ('Cụm ' + activeCluster) : ('Toàn cảnh ' + namedServerCount.toLocaleString('vi') + ' server · ' + (graphData.total_nodes || 0).toLocaleString('vi') + ' nút') }}
            </span>
            <button v-if="activeCluster" @click="focusCluster(null)" class="ui-btn !py-0.5 !px-2 !text-[11px] text-[var(--accent)]">
              ← Toàn cảnh {{ visibleClusters.length }} cụm
            </button>
            <span v-else class="ui-badge b-accent font-mono">{{ visibleClusters.length }} cụm</span>
          </div>

          <p class="text-[11px] text-[var(--muted)] leading-relaxed">
            {{ activeCluster
              ? 'Đang xem riêng cụm ' + activeCluster + ' (' + (currentClusterObj?.count || 0).toLocaleString('vi') + ' nút). Rê chuột vào điểm để xem tên mà không bị chồng chữ.'
              : 'Nhấn trực tiếp vào 1 cụm trên bản đồ (hoặc chọn bên dưới) để mở toàn cảnh cụm đó.' }}
          </p>

          <!-- Quick Cluster Pills -->
          <div class="flex flex-wrap gap-1">
            <button
              v-for="c in visibleClusters"
              :key="c.name"
              @click="focusCluster(activeCluster === c.name ? null : c.name)"
              class="query-chip !text-[11px]"
              :class="{ '!bg-[var(--accent)] !text-[var(--accent-fg)] !border-transparent': activeCluster === c.name }">
              {{ c.name }} ({{ c.count }} nút · {{ c.highCount }} High)
            </button>
          </div>

          <div class="flex gap-1.5 pt-1">
            <button @click="$emit('update:onlyHigh', !onlyHigh)" class="ui-btn flex-1 !py-1 !text-[11px]" :class="{ 'ui-btn-primary': onlyHigh }">Chỉ High/Crit</button>
            <button v-if="canRelayout" @click="$emit('relayout')" class="ui-btn flex-1 !py-1 !text-[11px]">
              <app-icon name="refresh-cw" :size="12"></app-icon> Dựng lại
            </button>
          </div>
        </div>

        <!-- Zoom Controls -->
        <div class="ui-glass absolute bottom-4 left-4 z-10 rounded-xl p-1 flex items-center gap-1">
          <button @click="zoomBy(1.35)" class="ui-btn !p-1.5 !border-0"><app-icon name="zoom-in" :size="15"></app-icon></button>
          <button @click="zoomBy(0.74)" class="ui-btn !p-1.5 !border-0"><app-icon name="zoom-out" :size="15"></app-icon></button>
          <button @click="resetCam" class="ui-btn !p-1.5 !border-0"><app-icon name="maximize-2" :size="15"></app-icon></button>
          <span class="px-2 font-mono text-[10px] text-[var(--muted)]">{{ cam.zoom.toFixed(1) }}x</span>
        </div>

        <!-- Right Panel: Selected Node Inspector OR Cluster Top Hosts List -->
        <div v-if="selected" class="ui-glass absolute top-4 right-4 z-10 rounded-2xl p-4 w-72 space-y-3">
          <div class="flex justify-between items-start">
            <div>
              <div class="font-bold text-sm">{{ selected.id }}</div>
              <div class="font-mono text-xs text-[var(--muted)]">{{ selected.ip }} · {{ (selected.labels || []).join(', ') }}</div>
            </div>
            <button @click="selected = null" class="ui-btn !p-1"><app-icon name="x" :size="13"></app-icon></button>
          </div>
          <div class="grid grid-cols-3 gap-2 text-center text-xs">
            <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">High</div><div class="font-bold text-rose-500">{{ selected.high }}</div></div>
            <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">Med</div><div class="font-bold text-amber-500">{{ selected.med }}</div></div>
            <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">Rules</div><div class="font-bold">{{ selected.rules }}</div></div>
          </div>
          <div class="flex gap-2">
            <button @click="$emit('open-neighborhood', selected.id)" class="ui-btn ui-btn-primary flex-1">
              Mở lân cận
            </button>
            <button @click="$emit('open-host', selected.id)" class="ui-btn">Chi tiết</button>
          </div>
        </div>

        <div v-else-if="activeCluster && clusterTopHosts.length" class="ui-glass absolute top-4 right-4 z-10 rounded-2xl p-3.5 w-72 space-y-2">
          <div class="text-xs font-bold">Host tiêu biểu trong cụm {{ activeCluster }}</div>
          <div class="space-y-1 max-h-64 overflow-y-auto">
            <button
              v-for="h in clusterTopHosts"
              :key="h.id"
              @click="selected = h"
              class="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg hover:bg-[var(--surface-2)] text-xs text-left cursor-pointer transition">
              <span class="font-mono font-semibold truncate">{{ h.id }}</span>
              <span v-if="h.high" class="ui-badge b-high !py-0 !text-[10px]">{{ h.high }} High</span>
              <span v-else class="ui-badge b-ok !py-0 !text-[10px]">OK</span>
            </button>
          </div>
        </div>
      </div>
    `
  };

  return {
    AppIcon, SeverityPill, StatusPill, ErrorState, EmptyState, Pager,
    QueryBox, HistoryStrip, EvidenceView, ExceptionModal, FindingInspector,
    EChartBox, NeighborhoodGraph, OverviewGraph20k
  };
})();
