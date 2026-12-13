/* ==========================================================================
   FW Analyzer (test3.1) — Reusable Data UI Kit with Silky Hover-Reveal
   Includes: Lucide Icons, Tremor CategoryBar (smooth hover popover),
             MiniSparkline, Apache ECharts 5, Cytoscape.js (smooth hover preview)
   ========================================================================== */
window.FWA_COMPONENTS = (function () {
  const { ref, computed, watch, onMounted, onUnmounted, nextTick } = Vue;

  function toPascal(str) {
    return String(str || 'circle')
      .split('-')
      .map(s => s.charAt(0).toUpperCase() + s.slice(1))
      .join('');
  }

  /* ---------- 1. AppIcon (VDOM-safe Lucide Icon) ---------- */
  const AppIcon = {
    props: {
      name: { type: String, required: true },
      size: { type: [Number, String], default: 17 },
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

  /* ---------- 2. StatusPill ---------- */
  const StatusPill = {
    props: {
      value: { type: String, required: true },
      label: { type: String, default: '' },
      dot: { type: Boolean, default: true }
    },
    computed: {
      cls() {
        const v = (this.value || '').toUpperCase();
        if (['CRITICAL', 'HIGH', 'ERROR', 'FAILED', 'LOCKED', 'FAILED_PERMANENT'].includes(v)) return 'b-high';
        if (['MEDIUM', 'PARTIAL', 'UNKNOWN', 'ALLOW', 'DNAT', 'RULES_PARSED', 'PARSED', 'RECEIVED'].includes(v)) return 'b-med';
        if (['LOW'].includes(v)) return 'b-low';
        if (['OK', 'DONE', 'DENY', 'ALLOW_OK', 'UP', 'ACTIVE'].includes(v)) return 'b-ok';
        return 'b-info';
      }
    },
    template: `<span class="ui-badge" :class="cls"><span v-if="dot" class="ui-dot"></span>{{ label || value }}</span>`
  };

  /* ---------- 3. MiniSparkline ---------- */
  const MiniSparkline = {
    props: {
      data: { type: Array, required: true },
      color: { type: String, default: '#4F46E5' },
      width: { type: Number, default: 76 },
      height: { type: Number, default: 26 }
    },
    setup(props) {
      const points = computed(() => {
        const arr = props.data || [];
        if (arr.length < 2) return '';
        const min = Math.min(...arr);
        const max = Math.max(...arr);
        const span = max - min || 1;
        return arr.map((v, i) => {
          const x = (i / (arr.length - 1)) * (props.width - 4) + 2;
          const y = props.height - 3 - ((v - min) / span) * (props.height - 6);
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        }).join(' ');
      });
      const areaPath = computed(() => {
        if (!points.value) return '';
        return `M 2,${props.height} L ${points.value.replace(/ /g, ' L ')} L ${props.width - 2},${props.height} Z`;
      });
      return { points, areaPath };
    },
    template: `
      <svg :width="width" :height="height" class="overflow-visible shrink-0" aria-hidden="true">
        <path :d="areaPath" :fill="color" fill-opacity="0.12"></path>
        <polyline :points="points" fill="none" :stroke="color" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"></polyline>
      </svg>
    `
  };

  /* ---------- 4. CategoryBar (Tremor-style + Smooth Floating Hover Info Card) ---------- */
  const CategoryBar = {
    props: {
      segments: { type: Array, required: true }
    },
    setup(props) {
      const total = computed(() => props.segments.reduce((s, x) => s + x.value, 0) || 1);
      const hovered = ref(null);
      return { total, hovered };
    },
    template: `
      <div class="space-y-3 relative">
        <!-- Smooth Floating Hover Info Strip -->
        <div class="min-h-[30px] flex items-center">
          <transition name="hover-card" mode="out-in">
            <div v-if="hovered" :key="hovered.label" class="inline-flex flex-wrap items-center gap-2 px-3 py-1 rounded-xl bg-[var(--surface-2)] border border-[var(--border-strong)] text-xs">
              <span class="w-2.5 h-2.5 rounded-full shrink-0" :style="{ backgroundColor: hovered.color }"></span>
              <span class="font-bold">{{ hovered.label }}: {{ hovered.value }} finding ({{ Math.round(hovered.value / total * 100) }}%)</span>
              <span class="text-[var(--muted)]">— {{ hovered.desc }}</span>
            </div>
            <div v-else key="idle" class="text-xs text-[var(--muted)]">
              Di chuột vào từng đoạn màu bên dưới để xem mô tả chi tiết từng mức độ rủi ro.
            </div>
          </transition>
        </div>

        <!-- Segmented Bar -->
        <div class="flex h-3.5 w-full rounded-full overflow-hidden gap-1 bg-[var(--surface-2)] p-0.5" @mouseleave="hovered = null">
          <div
            v-for="seg in segments"
            :key="seg.label"
            @mouseenter="hovered = seg"
            class="h-full first:rounded-l-full last:rounded-r-full cursor-pointer transition-all duration-300"
            :style="{
              width: (seg.value / total * 100) + '%',
              backgroundColor: seg.color,
              opacity: !hovered || hovered.label === seg.label ? 1 : 0.35,
              transform: hovered && hovered.label === seg.label ? 'scaleY(1.18)' : 'scaleY(1)'
            }">
          </div>
        </div>

        <!-- Interactive Legend Pills -->
        <div class="flex flex-wrap items-center gap-2 text-xs">
          <div
            v-for="seg in segments"
            :key="seg.label"
            @mouseenter="hovered = seg"
            @mouseleave="hovered = null"
            class="flex items-center gap-1.5 px-2.5 py-1 rounded-lg border transition-all duration-200 cursor-pointer"
            :class="hovered && hovered.label === seg.label ? 'bg-[var(--surface-2)] border-[var(--border-strong)] -translate-y-0.5' : 'border-transparent hover:bg-[var(--surface-2)]'">
            <span class="w-2.5 h-2.5 rounded-sm shrink-0" :style="{ backgroundColor: seg.color }"></span>
            <span class="text-[var(--muted)]">{{ seg.label }}</span>
            <span class="font-bold tabular-nums">{{ seg.value }}</span>
            <span class="text-[11px] text-[var(--muted)] tabular-nums">({{ Math.round(seg.value / total * 100) }}%)</span>
          </div>
        </div>
      </div>
    `
  };

  /* ---------- 5. EChartBox (Apache ECharts 5 with Smooth Tooltip Physics) ---------- */
  const EChartBox = {
    props: {
      option: { type: Object, required: true },
      height: { type: String, default: '240px' }
    },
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
      watch(() => props.option, (opt) => {
        if (chart && opt) chart.setOption(opt, true);
      }, { deep: true });

      onUnmounted(() => {
        if (ro) ro.disconnect();
        if (chart) chart.dispose();
      });

      return { el };
    }
  };

  /* isHighSev cho biết mức severity của cạnh có tính là High (gồm Critical, D-207) không. */
  const isHighSev = (v) => v === 'High' || v === 'Critical';

  /* ---------- 6. CytoGraph (Cytoscape.js + Smooth Hover Preview & Neighborhood Focus) ---------- */
  const CytoGraph = {
    components: { AppIcon, StatusPill },
    props: {
      hosts: { type: Array, required: true },
      edges: { type: Array, required: true },
      dark: { type: Boolean, default: false }
    },
    emits: ['open-host', 'rebuild'],
    template: `
      <div class="canvas-stage">
        <div ref="cyRef" class="w-full h-full"></div>

        <!-- Floating Top-Left Control & Filter Card -->
        <div class="ui-glass absolute top-4 left-4 z-10 rounded-2xl p-3.5 w-64 space-y-3">
          <div class="flex items-center justify-between">
            <span class="text-xs font-bold tracking-tight flex items-center gap-1.5">
              <app-icon name="network" :size="14" class="text-[var(--accent)]"></app-icon>
              Cilium-style Topology
            </span>
            <span class="ui-badge b-pattern">Cytoscape.js</span>
          </div>
          <div class="space-y-1.5">
            <div class="text-[11px] font-semibold text-[var(--muted)]">Bố cục đồ thị</div>
            <div class="grid grid-cols-3 gap-1">
              <button v-for="l in ['circle','breadthfirst','concentric']" :key="l" @click="setLayout(l)" class="ui-btn !py-1 !px-2 !text-[11px]" :class="{ 'ui-btn-primary': layoutName === l }">
                {{ l === 'circle' ? 'Vòng' : l === 'breadthfirst' ? 'Phân cấp' : 'Đồng tâm' }}
              </button>
            </div>
          </div>
          <div class="space-y-1.5">
            <div class="text-[11px] font-semibold text-[var(--muted)]">Lọc cạnh kết nối</div>
            <div class="flex gap-1.5">
              <button @click="onlyHigh = !onlyHigh" class="ui-btn flex-1 !py-1 !text-[11px]" :class="{ 'ui-btn-primary': onlyHigh }">Chỉ High</button>
              <button @click="onlyNat = !onlyNat" class="ui-btn flex-1 !py-1 !text-[11px]" :class="{ 'ui-btn-primary': onlyNat }">Qua DNAT</button>
            </div>
          </div>
          <div class="flex items-center justify-between pt-2 border-t border-[var(--border)] text-[11px] text-[var(--muted)]">
            <span class="flex items-center gap-1"><span class="w-2.5 h-2.5 rounded-full bg-rose-500"></span> High</span>
            <span class="flex items-center gap-1"><span class="w-2.5 h-2.5 rounded-full bg-indigo-500"></span> OK</span>
            <button @click="$emit('rebuild')" class="text-[var(--accent)] font-semibold hover:underline cursor-pointer">Dựng lại</button>
          </div>
        </div>

        <!-- Floating Bottom-Left Zoom Controls -->
        <div class="ui-glass absolute bottom-4 left-4 z-10 rounded-xl p-1 flex items-center gap-1">
          <button @click="zoomBy(1.2)" class="ui-btn !p-1.5 !border-0"><app-icon name="zoom-in" :size="15"></app-icon></button>
          <button @click="zoomBy(0.82)" class="ui-btn !p-1.5 !border-0"><app-icon name="zoom-out" :size="15"></app-icon></button>
          <button @click="fitGraph" class="ui-btn !p-1.5 !border-0"><app-icon name="maximize-2" :size="15"></app-icon></button>
        </div>

        <!-- Smooth Floating Top-Right Inspector (Updates smoothly on HOVER or CLICK-PIN!) -->
        <transition name="hover-card" mode="out-in">
          <div v-if="activeInspector" :key="activeInspector.id" class="ui-glass absolute top-4 right-4 z-10 rounded-2xl p-4 w-72 space-y-3">
            <div class="flex items-start justify-between gap-2">
              <div>
                <div class="flex items-center gap-1.5">
                  <span class="text-[10px] font-bold uppercase tracking-wider text-[var(--muted)]">
                    {{ activeInspector.kind === 'node' ? 'Host Inspector' : 'Edge Flow Inspector' }}
                  </span>
                  <span class="ui-badge b-info !py-0 !text-[10px]">{{ pinned ? 'Đã ghim' : 'Xem nhanh' }}</span>
                </div>
                <div class="font-bold text-sm mt-0.5">{{ activeInspector.title }}</div>
                <div class="font-mono text-xs text-[var(--muted)]">{{ activeInspector.sub }}</div>
              </div>
              <button v-if="pinned" @click="pinned = null" class="ui-btn !p-1"><app-icon name="x" :size="14"></app-icon></button>
            </div>

            <template v-if="activeInspector.kind === 'node'">
              <div class="grid grid-cols-3 gap-2 text-center text-xs">
                <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">High</div><div class="font-bold text-rose-500">{{ activeInspector.data.high }}</div></div>
                <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">Med</div><div class="font-bold text-amber-500">{{ activeInspector.data.med }}</div></div>
                <div class="p-2 rounded-xl bg-[var(--surface-2)]"><div class="text-[var(--muted)]">Rules</div><div class="font-bold">{{ activeInspector.data.rules }}</div></div>
              </div>
              <div class="flex items-center justify-between text-xs">
                <span class="text-[var(--muted)]">Coverage</span>
                <status-pill :value="activeInspector.data.status"></status-pill>
              </div>
              <button @click="$emit('open-host', activeInspector.data)" :disabled="activeInspector.data.kind === 'range'" class="ui-btn ui-btn-primary w-full">
                Mở chi tiết host <app-icon name="arrow-right" :size="14"></app-icon>
              </button>
            </template>

            <template v-else>
              <div class="space-y-2 text-xs">
                <div class="flex justify-between"><span class="text-[var(--muted)]">Cổng ALLOW</span><span class="font-mono font-bold">{{ activeInspector.data.label }}</span></div>
                <div class="flex justify-between"><span class="text-[var(--muted)]">Mức rủi ro</span><status-pill :value="activeInspector.data.risk"></status-pill></div>
                <div class="flex justify-between"><span class="text-[var(--muted)]">Qua DNAT</span><span class="font-semibold">{{ activeInspector.data.nat ? 'Có' : 'Không' }}</span></div>
              </div>
            </template>
          </div>
          <div v-else key="hint" class="ui-glass absolute bottom-4 right-4 z-10 rounded-xl px-3.5 py-2 text-xs text-[var(--muted)]">
            Di chuột vào nút/cạnh để xem nhanh mượt mà · Nhấn để ghim Inspector
          </div>
        </transition>
      </div>
    `,
    setup(props) {
      const cyRef = ref(null);
      const layoutName = ref('circle');
      const onlyHigh = ref(false);
      const onlyNat = ref(false);
      const hovered = ref(null);
      const pinned = ref(null);
      const activeInspector = computed(() => hovered.value || pinned.value);
      let cy = null;

      const buildElements = () => {
        const nodes = props.hosts.map(h => ({
          data: { id: h.ip, label: `${h.name}\n${h.ip}`, high: h.high, hostObj: h }
        }));
        const shown = props.edges.filter(e => (!onlyHigh.value || isHighSev(e.risk)) && (!onlyNat.value || e.nat));
        // Đầu cạnh không phải host của đợt (dải mạng) vẫn cần nút, nếu không Cytoscape báo lỗi.
        const known = new Set(props.hosts.map(h => h.ip));
        shown.forEach(e => [e.source, e.target].forEach(id => {
          if (known.has(id)) return;
          known.add(id);
          nodes.push({ data: { id, label: id, high: 0, hostObj: { name: id, ip: id, role: 'dải mạng', kind: 'range', high: 0, med: 0, rules: 0, status: 'OK' } } });
        }));
        return [...nodes, ...shown.map(e => ({ data: { ...e } }))];
      };

      const buildStyle = () => {
        const txt = props.dark ? '#F1F5F9' : '#0F172A';
        const edgeDef = props.dark ? '#475569' : '#CBD5E1';
        const bgLbl = props.dark ? '#121826' : '#FFFFFF';
        return [
          {
            selector: 'node',
            style: {
              'background-color': ele => ele.data('high') > 0 ? '#E11D48' : (props.dark ? '#38BDF8' : '#4F46E5'),
              'width': ele => 34 + ele.data('high') * 6,
              'height': ele => 34 + ele.data('high') * 6,
              'label': 'data(label)',
              'color': txt,
              'font-family': 'Plus Jakarta Sans, sans-serif',
              'font-size': 11,
              'font-weight': 600,
              'text-valign': 'bottom',
              'text-margin-y': 7,
              'text-wrap': 'wrap',
              'border-width': 3,
              'border-color': bgLbl,
              'transition-property': 'opacity, width, height, border-color',
              'transition-duration': '0.22s'
            }
          },
          {
            selector: 'edge',
            style: {
              'width': ele => isHighSev(ele.data('risk')) ? 2.8 : 1.7,
              'line-color': ele => isHighSev(ele.data('risk')) ? '#E11D48' : edgeDef,
              'target-arrow-color': ele => isHighSev(ele.data('risk')) ? '#E11D48' : edgeDef,
              'target-arrow-shape': 'triangle',
              'curve-style': 'bezier',
              'label': 'data(label)',
              'font-family': 'JetBrains Mono, monospace',
              'font-size': 9.5,
              'color': txt,
              'text-background-color': bgLbl,
              'text-background-opacity': 0.88,
              'text-background-padding': 3,
              'line-style': ele => ele.data('nat') ? 'dashed' : 'solid',
              'transition-property': 'opacity, width',
              'transition-duration': '0.22s'
            }
          },
          {
            selector: '.faded',
            style: { 'opacity': 0.25 }
          },
          {
            selector: '.highlighted',
            style: { 'border-width': 4, 'border-color': '#38BDF8' }
          }
        ];
      };

      const mountCy = () => {
        if (!cyRef.value || !window.cytoscape) return;
        if (cy) cy.destroy();
        cy = window.cytoscape({
          container: cyRef.value,
          elements: buildElements(),
          style: buildStyle(),
          layout: { name: layoutName.value, padding: 56, animate: true, animationDuration: 350 }
        });

        /* Smooth Hover Highlight & Preview (like test2) */
        cy.on('mouseover', 'node', (evt) => {
          const node = evt.target;
          const h = node.data('hostObj');
          cy.elements().addClass('faded');
          node.closedNeighborhood().removeClass('faded');
          node.addClass('highlighted');
          hovered.value = { id: 'n-' + h.ip, kind: 'node', title: h.name, sub: `${h.ip} · ${h.role || '—'}`, data: h };
        });
        cy.on('mouseout', 'node', () => {
          cy.elements().removeClass('faded highlighted');
          hovered.value = null;
        });

        cy.on('mouseover', 'edge', (evt) => {
          const edge = evt.target;
          const d = edge.data();
          cy.elements().addClass('faded');
          edge.connectedNodes().union(edge).removeClass('faded');
          hovered.value = { id: 'e-' + d.id, kind: 'edge', title: `${d.source} → ${d.target}`, sub: 'host_edge (ALLOW)', data: d };
        });
        cy.on('mouseout', 'edge', () => {
          cy.elements().removeClass('faded highlighted');
          hovered.value = null;
        });

        cy.on('tap', 'node', (evt) => {
          const h = evt.target.data('hostObj');
          pinned.value = { id: 'n-' + h.ip, kind: 'node', title: h.name, sub: `${h.ip} · ${h.role || '—'}`, data: h };
        });
        cy.on('tap', 'edge', (evt) => {
          const d = evt.target.data();
          pinned.value = { id: 'e-' + d.id, kind: 'edge', title: `${d.source} → ${d.target}`, sub: 'host_edge (ALLOW)', data: d };
        });
        cy.on('tap', (evt) => { if (evt.target === cy) pinned.value = null; });
      };

      const setLayout = (name) => {
        layoutName.value = name;
        if (cy) cy.layout({ name, padding: 56, animate: true, animationDuration: 380 }).run();
      };
      const zoomBy = (factor) => {
        if (!cy) return;
        cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
      };
      const fitGraph = () => cy && cy.fit(undefined, 50);

      onMounted(() => nextTick(mountCy));
      watch([() => props.dark, () => props.hosts, () => props.edges, onlyHigh, onlyNat], () => nextTick(mountCy));
      onUnmounted(() => cy && cy.destroy());

      return { cyRef, layoutName, onlyHigh, onlyNat, pinned, activeInspector, setLayout, zoomBy, fitGraph };
    }
  };

  return { AppIcon, StatusPill, MiniSparkline, CategoryBar, EChartBox, CytoGraph };
})();
