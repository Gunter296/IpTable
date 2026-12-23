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
      <div class="px-4 py-2.5 border-t border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-sm">
        <span class="text-[var(--muted)] tabular-nums">{{ from.toLocaleString('vi') }}–{{ to.toLocaleString('vi') }} trên {{ total.toLocaleString('vi') }}</span>
        <div class="flex items-center gap-1.5">
          <button class="ui-btn !py-1 !px-2.5" :disabled="page <= 1" @click="$emit('update:page', page - 1)" aria-label="Trang trước"><app-icon name="chevron-left" :size="15"></app-icon></button>
          <span class="px-2 tabular-nums">Trang {{ page.toLocaleString('vi') }} / {{ totalPages.toLocaleString('vi') }}</span>
          <button class="ui-btn !py-1 !px-2.5" :disabled="page >= totalPages" @click="$emit('update:page', page + 1)" aria-label="Trang sau"><app-icon name="chevron-right" :size="15"></app-icon></button>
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
            class="flex-1 bg-transparent border-0 outline-none font-mono text-sm text-[var(--text)]">
          <button v-if="modelValue" type="button" @click="$emit('update:modelValue', ''); $emit('submit')" class="ui-btn !py-1 !px-2 text-sm">Xoá</button>
          <button type="submit" class="ui-btn ui-btn-primary !py-1.5">{{ buttonText }}</button>
        </form>

        <!-- Highlighted Token Preview / Exact Error Character Underline (Review Focus 3!) -->
        <div v-if="modelValue && error" class="px-3 py-1.5 rounded-lg bg-[var(--surface-2)] border border-[var(--border)] font-mono text-xs flex flex-wrap items-center gap-2">
          <span class="text-sm font-sans text-[var(--muted)]">Vị trí lỗi:</span>
          <span v-html="previewHtml" class="break-all"></span>
        </div>

        <div v-if="error" class="px-3 py-2 rounded-lg b-high text-sm flex items-center gap-2">
          <app-icon name="alert-circle" :size="14"></app-icon>
          <span><strong>Lỗi cú pháp<template v-if="error.pos !== null && error.pos !== undefined"> (ký tự {{ error.pos + 1 }})</template>:</strong> {{ error.message }}</span>
        </div>

        <div v-if="presets.length" class="flex flex-wrap items-center gap-1.5">
          <span class="text-sm text-[var(--muted)] mr-1">Mẫu:</span>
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
        <div class="flex items-center justify-between text-sm">
          <span class="font-semibold">8 đợt gần nhất</span>
          <div class="flex items-center gap-3 text-sm text-[var(--muted)]">
            <span class="inline-flex items-center gap-1"><span class="w-2 h-2 rounded-xs bg-rose-500"></span>Mở</span>
            <span class="inline-flex items-center gap-1"><span class="w-2 h-2 rounded-xs bg-emerald-500/50"></span>Đóng</span>
            <span class="inline-flex items-center gap-1"><span class="w-2 h-2 rounded-xs bg-amber-500"></span>Ngoại lệ</span>
          </div>
        </div>
        <div class="grid grid-cols-8 gap-1.5">
          <div
            v-for="(c, idx) in cells.slice(0, 8)"
            :key="idx"
            class="h-8 rounded-md flex items-center justify-center text-xs tabular-nums font-medium"
            :class="cellClass(c)"
            :title="batchLabels[idx] + ': ' + cellTitle(c)">
            {{ batchLabels[idx] }}
          </div>
        </div>
        <ul v-if="events && events.length" class="space-y-1 text-sm text-[var(--muted)] pt-1">
          <li v-for="(ev, i) in events.slice(0, 3)" :key="i" class="flex items-start gap-2">
            <span class="tabular-nums text-[var(--text-2)] shrink-0">{{ ev.at }}</span>
            <span>{{ ev.text }}</span>
          </li>
        </ul>
      </div>
    `
  };

  /* ---------- 9. EvidenceView (D-111: Auto-renders by keys in `data`) ---------- */
  // EVIDENCE_ROLE là nhãn tiếng Việt của vai trò bằng chứng; vai trò lạ giữ nguyên mã.
  const EVIDENCE_ROLE = { primary_cover: 'Rule che', covered_rule: 'Rule bị che', address: 'Địa chỉ', port: 'Cổng', rule: 'Rule' };
  const EvidenceView = {
    components: { StatusPill },
    props: { items: { type: Array, default: () => [] } },
    setup() { return { EVIDENCE_ROLE }; },
    template: `
      <div class="space-y-3.5">
        <div v-for="(ev, idx) in items" :key="idx" class="p-3.5 rounded-lg border border-[var(--border)] bg-[var(--surface-2)] space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-sm font-medium font-mono break-all">{{ ev.label }}</span>
            <span class="ui-badge b-info shrink-0">{{ EVIDENCE_ROLE[ev.role] || ev.role }}</span>
          </div>

          <!-- 1) data.step -> Step list -->
          <ol v-if="ev.data && Array.isArray(ev.data.step)" class="relative border-l-2 border-[var(--border-strong)] ml-2 pl-4 space-y-2">
            <li v-for="(st, sIdx) in ev.data.step" :key="sIdx" class="relative">
              <span class="absolute -left-[21px] top-1 w-2.5 h-2.5 rounded-full bg-[var(--accent)]"></span>
              <div class="flex items-center gap-1.5 mb-0.5">
                <span class="font-mono text-[11px] font-bold">{{ st.chain }}</span>
                <status-pill :value="st.action" :dot="false"></status-pill>
              </div>
              <div class="code-box !py-1.5 !px-2.5 !text-[11px]">{{ st.raw }}</div>
            </li>
          </ol>

          <!-- 1b) data.step là số: vị trí của rule trong chain (vd rule che ở SHADOWED) -->
          <div v-else-if="ev.data && typeof ev.data.step === 'number'" class="text-sm text-[var(--muted)]">Rule thứ {{ ev.data.step }} trong chain</div>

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
              <dt class="text-sm text-[var(--muted)]">{{ k }}</dt>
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

  /* ---------- 12. NeighborhoodGraph: luồng 3 cột cố định (nguồn đã gộp → host → cổng đích) ---------- */
  const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };
  // sevColor đổi severity của cạnh sang màu: đỏ = Critical/High, cam = Medium, xám xanh = bình thường.
  const sevColor = (s) => SEV_RANK[s] >= 3 ? '#C62828' : s === 'Medium' ? '#D9760B' : '#7C9AA0';
  // worst trả severity nặng nhất của một tập cạnh.
  const worst = (edges) => edges.reduce((w, e) => (SEV_RANK[e.severity] || 0) > (SEV_RANK[w] || 0) ? e.severity : w, '');
  // net16 gộp địa chỉ IPv4 theo /16; dải rộng hơn /16 giữ nguyên.
  const net16 = (cidr) => {
    const [ip, len] = String(cidr).split('/');
    const p = ip.split('.');
    if (p.length !== 4 || (len !== undefined && Number(len) < 16)) return cidr;
    return `${p[0]}.${p[1]}.0.0/16`;
  };
  // ipNum đổi IPv4 sang số để so khớp danh bạ với dải mạng.
  const ipNum = (ip) => ip.split('.').reduce((a, x) => a * 256 + Number(x), 0);
  // serviceOf tìm tên service của một IP hoặc dải theo danh bạ /api/assets.
  const serviceOf = (cidr, assets) => {
    const [ip, len = '32'] = String(cidr).split('/');
    const size = 2 ** (32 - Number(len)), base = Math.floor(ipNum(ip) / size) * size;
    const names = new Set((assets || []).filter(a => { const n = ipNum(a.ip); return n >= base && n < base + size; }).map(a => a.service_name || a.service_code));
    return names.size === 1 ? [...names][0] : names.size ? 'Multiple services' : 'Not in directory';
  };

  const NeighborhoodGraph = {
    components: { AppIcon, SeverityPill },
    props: {
      nodes: { type: Array, default: () => [] }, edges: { type: Array, default: () => [] },
      truncated: Boolean, hostList: { type: Array, default: () => [] }, assets: { type: Array, default: () => [] },
      centerInfo: { type: Object, default: null }, centerHost: { type: String, default: '' },
      depth: { type: Number, default: 1 }, onlyHigh: Boolean, onlyNat: Boolean, dark: Boolean
    },
    emits: ['update:centerHost', 'update:depth', 'update:onlyHigh', 'update:onlyNat', 'open-host'],
    setup(props) {
      const groupBy = ref('net');
      const opened = ref(null);
      const picked = ref(null); // { type: 'group'|'member'|'port', key }
      const name = (n) => n ? String(n.label || n.id).split('\n')[0] : '';
      const center = computed(() => props.nodes.find(n => n.kind === 'host' && (n.ip === props.centerHost || name(n) === props.centerHost)) || null);
      const centerValue = computed(() => center.value ? name(center.value) : props.centerHost);
      const hostChoices = computed(() => !centerValue.value || props.hostList.some(h => h.host === centerValue.value)
        ? props.hostList : [{ host: centerValue.value }, ...props.hostList]);
      const nodeById = computed(() => new Map(props.nodes.map(n => [n.id, n])));
      const inbound = computed(() => center.value ? props.edges.filter(e => e.target === center.value.id) : []);
      const outbound = computed(() => center.value ? props.edges.filter(e => e.source === center.value.id) : []);
      const further = computed(() => props.edges.length - inbound.value.length - outbound.value.length);

      // collect gom cạnh theo khoá và sắp theo severity rồi số cạnh.
      const collect = (edges, keyOf) => {
        const map = new Map();
        edges.forEach(e => { const k = keyOf(e); if (!map.has(k)) map.set(k, []); map.get(k).push(e); });
        return [...map].map(([key, list]) => ({
          key, edges: list, sev: worst(list), nat: list.some(e => e.nat),
          members: [...new Set(list.map(e => e.source))], ports: [...new Set(list.map(e => e.label))]
        })).sort((a, b) => (SEV_RANK[b.sev] || 0) - (SEV_RANK[a.sev] || 0) || b.edges.length - a.edges.length);
      };
      const groups = computed(() => collect(inbound.value, e => {
        const n = nodeById.value.get(e.source), cidr = n && n.kind === 'host' ? n.ip : e.source;
        return groupBy.value === 'net' ? net16(cidr) : serviceOf(cidr, props.assets);
      }));
      const MAX_PORTS = 14;
      const allPorts = computed(() => [
        ...collect(inbound.value, e => e.label),
        ...collect(outbound.value, e => '→ ' + name(nodeById.value.get(e.target)) + ' ' + e.label)
      ]);
      const ports = computed(() => {
        const top = allPorts.value.slice(0, MAX_PORTS), rest = allPorts.value.slice(MAX_PORTS);
        if (rest.length) {
          const edges = rest.flatMap(p => p.edges);
          top.push({ key: `Other ports (${rest.length})`, edges, sev: worst(edges), nat: edges.some(e => e.nat), rest: rest.map(p => p.key) });
        }
        return top;
      });

      // rows là cột trái: nhóm, và các địa chỉ con khi nhóm đang mở.
      const rows = computed(() => groups.value.flatMap(g => {
        const head = { type: 'group', key: g.key, g, edges: g.edges, sev: g.sev };
        if (opened.value !== g.key) return [head];
        return [head, ...collect(g.edges, e => e.source).map(m => ({ type: 'member', key: m.key, g: m, edges: m.edges, sev: m.sev }))];
      }));
      const ROW = 54;
      const height = computed(() => Math.max(560, Math.max(rows.value.length, ports.value.length) * ROW + 20));
      const centerY = computed(() => Math.min(height.value / 2, 300));
      // links nối mỗi dòng trái vào host và host sang mỗi cổng đích.
      const links = computed(() => {
        const curve = (x1, y1, x2, y2) => `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`;
        const left = rows.value.map((r, i) => opened.value === r.key && r.type === 'group' ? null : {
          d: curve(290, i * ROW + 32, 400, centerY.value), color: sevColor(r.sev), nat: r.edges.some(e => e.nat),
          on: picked.value && picked.value.key === r.key, w: 1.2 + Math.min(4, Math.log2(r.edges.length + 1) / 1.6)
        }).filter(Boolean);
        const right = ports.value.map((p, i) => ({
          d: curve(600, centerY.value, 710, i * ROW + 32), color: sevColor(p.sev), nat: p.nat,
          on: picked.value && picked.value.key === p.key, w: 1.2 + Math.min(4, Math.log2(p.edges.length + 1) / 1.6)
        }));
        return [...left, ...right];
      });
      const selected = computed(() => {
        const p = picked.value;
        if (!p) return null;
        const list = p.type === 'port' ? ports.value : rows.value;
        const hit = list.find(x => x.key === p.key);
        if (!hit) return null;
        const edges = hit.edges;
        return { type: p.type, key: p.key, sev: worst(edges), edges,
          sources: [...new Set(edges.map(e => e.source))], ports: [...new Set(edges.map(e => e.label))] };
      });
      const pickRow = (r) => { picked.value = { type: r.type, key: r.key }; if (r.type === 'group') opened.value = opened.value === r.key ? null : r.key; };
      const reset = () => { picked.value = null; opened.value = null; };
      watch(() => [props.nodes, groupBy.value], reset);
      return { groupBy, opened, picked, center, centerValue, hostChoices, rows, ports, links, height, centerY, ROW, further, inbound, selected, pickRow, reset, sevColor, name };
    },
    template: `
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-3 items-start">
        <aside class="lg:col-span-2 ui-card p-4 space-y-4 text-sm">
          <label class="block space-y-1"><span class="text-[var(--muted)]">Center host</span>
            <select :value="centerValue" @change="$emit('update:centerHost', $event.target.value)" class="ui-input w-full">
              <option v-for="h in hostChoices" :key="h.host" :value="h.host">{{ h.host }}</option>
            </select></label>
          <label class="block space-y-1"><span class="text-[var(--muted)]">Depth</span>
            <select :value="depth" @change="$emit('update:depth', Number($event.target.value))" class="ui-input w-full">
              <option v-for="d in [1,2,3,4,5,6]" :key="d" :value="d">{{ d }}</option>
            </select></label>
          <label class="flex items-center gap-2"><input type="checkbox" :checked="onlyHigh" @change="$emit('update:onlyHigh', !onlyHigh)"> High and Critical only</label>
          <label class="flex items-center gap-2"><input type="checkbox" :checked="onlyNat" @change="$emit('update:onlyNat', !onlyNat)"> DNAT only</label>
          <div class="space-y-1"><div class="text-[var(--muted)]">Group sources by</div>
            <div class="seg-tabs"><button class="seg-tab" :class="{ active: groupBy === 'net' }" @click="groupBy = 'net'">/16 network</button>
              <button class="seg-tab" :class="{ active: groupBy === 'service' }" @click="groupBy = 'service'">Service</button></div></div>
          <button class="ui-btn w-full" @click="reset">Reset selection</button>
          <div class="space-y-1.5 pt-3 border-t border-[var(--border)]">
            <div class="flex items-center gap-2"><span class="w-5 h-1" style="background:#C62828"></span>Critical / High</div>
            <div class="flex items-center gap-2"><span class="w-5 h-1" style="background:#D9760B"></span>Medium</div>
            <div class="flex items-center gap-2"><span class="w-5 h-1" style="background:#7C9AA0"></span>Normal</div>
            <div class="flex items-center gap-2"><span class="w-5 border-t-2 border-dashed border-[var(--text)]"></span>Through NAT</div>
          </div>
        </aside>

        <div class="lg:col-span-7 ui-card overflow-auto" style="height:640px">
          <div v-if="truncated" class="p-2 b-med text-sm">Graph was truncated. Reduce depth or filter.</div>
          <div v-if="!inbound.length && !ports.length" class="p-8 text-center text-[var(--muted)]">No connections match these filters.</div>
          <svg v-else :viewBox="'0 0 1000 ' + height" width="100%" style="display:block" role="img" aria-label="Traffic flow into the center host">
            <path v-for="(l, i) in links" :key="i" :d="l.d" fill="none" :stroke="l.color" :stroke-width="l.on ? l.w + 2 : l.w" :stroke-dasharray="l.nat ? '7 5' : null" :opacity="picked && !l.on ? 0.25 : 0.85"></path>
            <g v-for="(r, i) in rows" :key="r.type + r.key" :transform="'translate(' + (r.type === 'member' ? 34 : 10) + ',' + (i * ROW + 10) + ')'" @click="pickRow(r)" style="cursor:pointer">
              <rect :width="r.type === 'member' ? 256 : 280" height="44" rx="4" :style="{ fill: picked && picked.key === r.key ? 'var(--accent-soft)' : 'var(--surface)', stroke: 'var(--border-strong)' }"></rect>
              <rect width="5" height="44" :fill="sevColor(r.sev)"></rect>
              <text x="14" y="19" style="fill:var(--text);font-size:15px;font-weight:600">{{ r.type === 'group' ? (opened === r.key ? '▾ ' : '▸ ') : '' }}{{ r.key }}</text>
              <text x="14" y="36" style="fill:var(--muted);font-size:13px">{{ r.type === 'group' ? 'Sources: ' + r.g.members.length + '. ' : '' }}{{ r.g.ports.slice(0, 2).join(', ') }}{{ r.g.ports.length > 2 ? ' +' + (r.g.ports.length - 2) : '' }}</text>
            </g>
            <g v-if="center" :transform="'translate(400,' + (centerY - 44) + ')'" @click="reset" style="cursor:pointer">
              <rect width="200" height="88" rx="6" style="fill:var(--surface);stroke:var(--accent);stroke-width:2.5"></rect>
              <text x="100" y="36" text-anchor="middle" style="fill:var(--text);font-size:19px;font-weight:700">{{ centerValue }}</text>
              <text x="100" y="62" text-anchor="middle" style="fill:var(--muted);font-size:14px">{{ center.ip }}</text>
            </g>
            <g v-for="(p, i) in ports" :key="p.key" :transform="'translate(710,' + (i * ROW + 10) + ')'" @click="picked = { type: 'port', key: p.key }" style="cursor:pointer">
              <rect width="280" height="44" rx="4" :style="{ fill: picked && picked.key === p.key ? 'var(--accent-soft)' : 'var(--surface)', stroke: 'var(--border-strong)' }"></rect>
              <rect x="275" width="5" height="44" :fill="sevColor(p.sev)"></rect>
              <text x="12" y="19" style="fill:var(--text);font-size:15px;font-weight:600">{{ p.key }}</text>
              <text x="12" y="36" style="fill:var(--muted);font-size:13px">Connections: {{ p.edges.length }}{{ p.nat ? ', NAT' : '' }}</text>
            </g>
          </svg>
        </div>

        <aside class="lg:col-span-3 ui-card p-4 space-y-3 text-sm" style="max-height:640px;overflow:auto">
          <template v-if="selected">
            <div class="font-semibold text-base break-all">{{ selected.key }}</div>
            <severity-pill v-if="selected.sev" :value="selected.sev"></severity-pill>
            <div>Connections: {{ selected.edges.length }}. Sources: {{ selected.sources.length }}.</div>
            <div><div class="text-[var(--muted)]">Ports</div><div class="font-mono break-all">{{ selected.ports.slice(0, 12).join(', ') }}<span v-if="selected.ports.length > 12"> +{{ selected.ports.length - 12 }}</span></div></div>
            <div><div class="text-[var(--muted)]">Source addresses</div>
              <div v-for="s in selected.sources.slice(0, 40)" :key="s" class="font-mono">{{ s }}</div>
              <div v-if="selected.sources.length > 40">+{{ selected.sources.length - 40 }} more</div></div>
          </template>
          <template v-else-if="center">
            <div class="font-semibold text-base">{{ centerValue }}</div>
            <div class="font-mono text-[var(--muted)]">{{ center.ip }}</div>
            <dl class="grid grid-cols-3 gap-2">
              <div><dt class="text-[var(--muted)]">Critical</dt><dd class="text-xl font-bold" style="color:var(--crit-fg)">{{ centerInfo ? centerInfo.critical : '—' }}</dd></div>
              <div><dt class="text-[var(--muted)]">High</dt><dd class="text-xl font-bold">{{ centerInfo ? centerInfo.high : '—' }}</dd></div>
              <div><dt class="text-[var(--muted)]">Rules</dt><dd class="text-xl font-bold">{{ center.rules }}</dd></div>
            </dl>
            <div>Data: {{ center.data === 'full' ? 'Full' : 'Partial' }}</div>
            <div v-if="further" class="text-[var(--muted)]">{{ further }} connections between other nodes at this depth are not drawn.</div>
          </template>
          <button v-if="center" class="ui-btn ui-btn-primary w-full" @click="$emit('open-host', centerValue)">Open host details</button>
        </aside>
      </div>
    `
  };

  /* ---------- 13. OverviewGraph20k: tầng 1 là các vòng cụm tách rời, tầng 2 là một cụm ---------- */
  const OverviewGraph20k = {
    components: { AppIcon },
    props: { graphData: { type: Object, required: true }, onlyHigh: Boolean, canRelayout: Boolean, dark: Boolean },
    emits: ['update:onlyHigh', 'relayout', 'open-neighborhood', 'open-host'],
    setup(props) {
      const canvasRef = ref(null);
      const active = ref(null);
      const hovered = ref(null);
      const selected = ref(null);
      const cam = reactive({ x: 0, y: 0, zoom: 1 });
      let drag = null, moved = false, shown = [], circles = [];
      // Tên nhóm backend trả bằng tiếng Việt.
      const LABEL = { 'Dải mạng': 'External ranges', 'Khác': 'Monitored servers' };
      const label = (n) => LABEL[n] || n;
      // clusters tự đếm lại theo từng cụm, không tin tổng số nút backend gắn vào cụm.
      const clusters = computed(() => (props.graphData.clusters || []).map(c => {
        const members = (props.graphData.nodes || []).filter(n => n.cluster === c.name);
        return { name: c.name, members, total: members.length, high: members.filter(n => n.high > 0).length };
      }));
      const current = computed(() => clusters.value.find(c => c.name === active.value) || null);
      const topHosts = computed(() => current.value ? current.value.members.filter(n => n.named || n.high > 0).sort((a, b) => b.high - a.high).slice(0, 12) : []);

      // draw vẽ tầng 1 bằng toạ độ màn hình (không chồng nhau), tầng 2 co toạ độ cụm vừa khung.
      const draw = () => {
        const cvs = canvasRef.value;
        if (!cvs) return;
        const rect = cvs.parentElement.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
        if (rect.width < 200 || rect.height < 200) return; // khung đang ẩn
        cvs.width = rect.width * dpr; cvs.height = rect.height * dpr;
        const ctx = cvs.getContext('2d'), css = getComputedStyle(document.documentElement);
        const color = (v) => css.getPropertyValue(v).trim();
        ctx.scale(dpr, dpr);
        const font = (px, w = 600) => `${w} ${px}px "Source Sans 3", sans-serif`;
        ctx.textAlign = 'center';
        if (!current.value) {
          const list = clusters.value, max = Math.max(1, ...list.map(c => c.total)), slot = rect.width / Math.max(1, list.length);
          const rMax = Math.min(slot / 2 - 30, rect.height / 2 - 50);
          circles = list.map((c, i) => ({ name: c.name, x: slot * (i + 0.5), y: rect.height / 2, r: rMax * (0.55 + 0.45 * Math.sqrt(c.total / max)), c }));
          for (const k of circles) {
            ctx.beginPath(); ctx.arc(k.x, k.y, k.r, 0, Math.PI * 2);
            ctx.fillStyle = color('--accent-softer'); ctx.fill();
            ctx.lineWidth = 2; ctx.strokeStyle = color('--accent'); ctx.stroke();
            ctx.fillStyle = color('--text'); ctx.font = font(18, 700); ctx.fillText(label(k.name), k.x, k.y - 18);
            ctx.font = font(32, 700); ctx.fillText(k.c.total.toLocaleString('en-US'), k.x, k.y + 18);
            ctx.font = font(15); ctx.fillStyle = k.c.high ? '#C62828' : color('--muted');
            ctx.fillText(`${k.c.high.toLocaleString('en-US')} with High or Critical`, k.x, k.y + 44);
          }
          return;
        }
        const nodes = current.value.members.filter(n => !props.onlyHigh || n.high > 0);
        let x0, x1, y0, y1;
        // Khung nhìn lấy phân vị 1–99% để vài nút lạc xa không ép cụm thành một chấm.
        const span = (k) => { const v = current.value.members.map(n => n[k]).sort((a, b) => a - b); return [v[Math.floor(v.length * 0.01)], v[Math.ceil(v.length * 0.99) - 1]]; };
        [x0, x1] = span('x'); [y0, y1] = span('y');
        const s = Math.min((rect.width - 60) / (x1 - x0 || 1), (rect.height - 60) / (y1 - y0 || 1)) * 0.86 * cam.zoom;
        shown = nodes.map(n => ({ n, x: rect.width / 2 + cam.x + (n.x - (x0 + x1) / 2) * s, y: rect.height / 2 + cam.y + (n.y - (y0 + y1) / 2) * s }));
        const r = current.value.total > 5000 ? 1.6 : 4;
        for (const p of shown) {
          ctx.fillStyle = p.n.high > 0 ? '#C62828' : color('--accent');
          ctx.beginPath(); ctx.arc(p.x, p.y, p.n.high > 0 ? r : r * 0.8, 0, Math.PI * 2); ctx.fill();
        }
        ctx.textAlign = 'left'; ctx.font = font(14);
        for (const n of new Set([selected.value, hovered.value])) {
          const p = n && shown.find(q => q.n === n);
          if (!p) continue;
          const w = ctx.measureText(n.id).width + 16;
          ctx.fillStyle = color('--surface'); ctx.strokeStyle = color('--accent'); ctx.lineWidth = 1.5;
          ctx.fillRect(p.x + 9, p.y - 13, w, 26); ctx.strokeRect(p.x + 9, p.y - 13, w, 26);
          ctx.fillStyle = color('--text'); ctx.fillText(n.id, p.x + 17, p.y + 5);
          ctx.beginPath(); ctx.arc(p.x, p.y, 8, 0, Math.PI * 2); ctx.stroke();
        }
      };
      const redraw = () => requestAnimationFrame(draw);
      const focus = (name) => { active.value = name; selected.value = hovered.value = null; cam.x = cam.y = 0; cam.zoom = 1; redraw(); };
      const at = (ev) => { const b = canvasRef.value.getBoundingClientRect(); return { x: ev.clientX - b.left, y: ev.clientY - b.top }; };
      const hit = (pt) => shown.reduce((best, p) => { const d = (p.x - pt.x) ** 2 + (p.y - pt.y) ** 2; return d < best.d ? { d, n: p.n } : best; }, { d: 64, n: null }).n;
      const onDown = (ev) => { drag = { x: ev.clientX, y: ev.clientY }; moved = false; };
      const onMove = (ev) => {
        if (!active.value) return;
        if (drag) {
          const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
          if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
          cam.x += dx; cam.y += dy; drag = { x: ev.clientX, y: ev.clientY }; redraw(); return;
        }
        const n = hit(at(ev));
        if (n !== hovered.value) { hovered.value = n; redraw(); }
      };
      const onUp = () => { drag = null; };
      const onClick = (ev) => {
        if (moved) return;
        const pt = at(ev);
        if (!active.value) {
          const c = circles.find(k => (k.x - pt.x) ** 2 + (k.y - pt.y) ** 2 <= k.r ** 2);
          if (c) focus(c.name);
          return;
        }
        selected.value = hit(pt); redraw();
      };
      const zoomBy = (f) => { cam.zoom = Math.max(0.5, Math.min(12, cam.zoom * f)); redraw(); };
      const onWheel = (ev) => { if (active.value) { ev.preventDefault(); zoomBy(ev.deltaY < 0 ? 1.15 : 0.87); } };
      watch(() => [props.graphData, props.onlyHigh, props.dark], () => nextTick(redraw));
      onMounted(() => { nextTick(redraw); document.fonts.ready.then(redraw); window.addEventListener('resize', redraw); });
      onUnmounted(() => window.removeEventListener('resize', redraw));
      return { canvasRef, active, selected, clusters, current, topHosts, focus, label, zoomBy, onDown, onMove, onUp, onClick, onWheel, pick: (h) => { selected.value = h; redraw(); } };
    },
    template: `
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-3 items-start">
        <aside class="lg:col-span-3 ui-card p-4 space-y-3 text-sm" style="max-height:640px;overflow:auto">
          <button v-if="active" class="ui-btn w-full" @click="focus(null)">← Back to full map</button>
          <button v-for="c in clusters" :key="c.name" @click="focus(c.name)" class="w-full text-left p-3 border rounded"
                  :class="active === c.name ? 'border-[var(--accent)] bg-[var(--accent-soft)]' : 'border-[var(--border)]'">
            <div class="font-semibold">{{ label(c.name) }}</div>
            <div class="flex justify-between"><span>{{ c.total.toLocaleString('en-US') }} {{ c.name === 'Dải mạng' ? 'ranges' : 'nodes' }}</span><span style="color:var(--crit-fg)">{{ c.high.toLocaleString('en-US') }} High/Crit</span></div>
          </button>
          <div class="flex gap-2">
            <button class="ui-btn flex-1" :class="{ 'ui-btn-primary': onlyHigh }" @click="$emit('update:onlyHigh', !onlyHigh)">High/Crit only</button>
            <button v-if="canRelayout" class="ui-btn flex-1" @click="$emit('relayout')">Rebuild</button>
          </div>
          <div v-if="selected" class="pt-3 border-t border-[var(--border)] space-y-2">
            <div class="font-mono font-semibold break-all">{{ selected.id }}</div>
            <div>{{ selected.high }} High/Crit, {{ selected.rules }} rules</div>
            <div v-if="selected.named" class="flex gap-2">
              <button class="ui-btn ui-btn-primary flex-1" @click="$emit('open-neighborhood', selected.ip)">Open neighborhood</button>
              <button class="ui-btn" @click="$emit('open-host', selected.id)">Details</button>
            </div>
            <div v-else class="text-[var(--muted)]">External range, no host page.</div>
          </div>
          <div v-if="current && topHosts.length" class="pt-3 border-t border-[var(--border)]">
            <div class="text-[var(--muted)] mb-1">Highest-risk hosts</div>
            <button v-for="h in topHosts" :key="h.id" @click="pick(h)" class="w-full flex justify-between py-1.5 px-2 rounded hover:bg-[var(--surface-2)]">
              <span class="font-mono">{{ h.id }}</span><span>{{ h.high }} High/Crit</span></button>
          </div>
        </aside>
        <div class="lg:col-span-9 ui-card relative overflow-hidden" style="height:640px">
          <canvas ref="canvasRef" class="w-full h-full cursor-pointer" @wheel="onWheel" @mousedown="onDown" @mousemove="onMove" @mouseup="onUp" @mouseleave="onUp" @click="onClick"></canvas>
          <div v-if="active" class="ui-card absolute bottom-3 left-3 p-1 flex gap-1">
            <button class="ui-btn !p-2" aria-label="Zoom in" @click="zoomBy(1.3)"><app-icon name="zoom-in" :size="15"></app-icon></button>
            <button class="ui-btn !p-2" aria-label="Zoom out" @click="zoomBy(0.76)"><app-icon name="zoom-out" :size="15"></app-icon></button>
            <button class="ui-btn !p-2" aria-label="Fit" @click="focus(active)"><app-icon name="maximize-2" :size="15"></app-icon></button>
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
