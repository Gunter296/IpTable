/* ==========================================================================
   ItableV2 (007-web) — Comprehensive Multi-Batch Mock Dataset (~20,000 servers)
   Supports all 17 screens, 3 roles, 3 batches, 9 host tabs, 5 evidence shapes
   ========================================================================== */
window.FWA_MOCK_DB = (function () {
  const BATCHES = [
    { id: 'B-20261208', name: 'Đợt 2026-12-08 06:00', completed_at: '08/12/2026 06:18', host_count: 19840, is_latest: true, risk_version: 2 },
    { id: 'B-20261201', name: 'Đợt 2026-12-01 06:00', completed_at: '01/12/2026 06:14', host_count: 19790, is_latest: false, risk_version: 2 },
    { id: 'B-20261124', name: 'Đợt 24/11/2026 06:00', completed_at: '24/11/2026 06:11', host_count: 19612, is_latest: false, risk_version: 1 }
  ];

  function bandOf(score) {
    if (score >= 70) return 'Critical';
    if (score >= 40) return 'High';
    if (score >= 20) return 'Medium';
    return 'Low';
  }

  const HOSTS = [
    { host: 'ctl-hn-01', ip: '10.254.171.20', score: 88, critical: 2, high: 3, med: 2, rules: 412, labels: ['controller', 'hn-core'], snapshot_at: '08/12 06:04', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'dock-hn-07', ip: '10.20.4.27', score: 79, critical: 1, high: 3, med: 3, rules: 1288, labels: ['compute', 'docker', 'hn-compute'], snapshot_at: '08/12 06:05', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'db-hn-master-01', ip: '10.254.18.10', score: 74, critical: 1, high: 2, med: 1, rules: 294, labels: ['db', 'hn-core'], snapshot_at: '08/12 06:03', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'gw-edge-dn-01', ip: '10.30.0.4', score: 71, critical: 1, high: 2, med: 2, rules: 640, labels: ['edge', 'dn-edge'], snapshot_at: '08/12 06:06', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'cmp-hn-12', ip: '10.20.5.3', score: 62, critical: 0, high: 3, med: 4, rules: 1190, labels: ['compute', 'k8s-worker'], snapshot_at: '08/12 06:07', data: 'partial', reanalyzed_at: null, reanalyzing: false },
    { host: 'net-dn-02', ip: '10.30.1.9', score: 54, critical: 0, high: 2, med: 2, rules: 305, labels: ['network', 'dn-edge'], snapshot_at: '08/12 06:02', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'k8s-hcm-node-04', ip: '10.40.12.14', score: 49, critical: 0, high: 2, med: 3, rules: 1840, labels: ['k8s-worker', 'hcm-core'], snapshot_at: '08/12 06:09', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'vpn-gw-hn-02', ip: '10.254.1.12', score: 45, critical: 0, high: 1, med: 3, rules: 520, labels: ['edge', 'vpn'], snapshot_at: '08/12 06:05', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'dock-hcm-11', ip: '10.40.8.31', score: 42, critical: 0, high: 1, med: 2, rules: 910, labels: ['compute', 'docker'], snapshot_at: '08/12 06:10', data: 'partial', reanalyzed_at: null, reanalyzing: false },
    { host: 'sto-dn-04', ip: '10.30.1.14', score: 34, critical: 0, high: 0, med: 3, rules: 188, labels: ['storage', 'dn-edge'], snapshot_at: '08/12 06:04', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'cache-hn-03', ip: '10.20.9.55', score: 28, critical: 0, high: 0, med: 2, rules: 215, labels: ['db', 'redis'], snapshot_at: '08/12 06:05', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'cmp-dn-03', ip: '10.30.2.5', score: 24, critical: 0, high: 0, med: 1, rules: 960, labels: ['compute', 'dn-edge'], snapshot_at: '06/12 13:10', data: 'partial', reanalyzed_at: null, reanalyzing: false },
    { host: 'app-hcm-09', ip: '10.40.20.9', score: 21, critical: 0, high: 0, med: 1, rules: 340, labels: ['compute', 'hcm-core'], snapshot_at: '08/12 06:08', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'ctl-hcm-01', ip: '10.40.0.8', score: 12, critical: 0, high: 0, med: 0, rules: 377, labels: ['controller', 'hcm-core'], snapshot_at: '08/12 06:03', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'mon-hn-01', ip: '10.254.90.5', score: 8, critical: 0, high: 0, med: 0, rules: 145, labels: ['ops', 'hn-core'], snapshot_at: '08/12 06:01', data: 'full', reanalyzed_at: null, reanalyzing: false },
    { host: 'backup-hn-02', ip: '10.254.88.14', score: 18, critical: 0, high: 0, med: 1, rules: 210, labels: ['storage', 'hn-core'], snapshot_at: '01/12 06:04 (vắng đợt này)', data: 'absent', reanalyzed_at: null, reanalyzing: false },
    { host: 'edge-hcm-05', ip: '10.40.1.55', score: 31, critical: 0, high: 0, med: 2, rules: 480, labels: ['edge', 'hcm-core'], snapshot_at: '01/12 06:09 (vắng đợt này)', data: 'absent', reanalyzed_at: null, reanalyzing: false },
    { host: 'worker-dn-19', ip: '10.30.9.19', score: 15, critical: 0, high: 0, med: 0, rules: 620, labels: ['compute', 'dn-edge'], snapshot_at: '24/11 06:02 (vắng 2 đợt)', data: 'absent', reanalyzed_at: null, reanalyzing: false }
  ].map(h => ({ ...h, band: bandOf(h.score) }));

  /* Findings with all 5 EvidenceView shapes, lifecycles, 8-cell histories, past_note */
  const FINDINGS = [
    {
      key: 'F-9101', host: 'ctl-hn-01', ip: '10.254.171.20', policy: 'NO-DEFAULT-DENY', severity: 'Critical', group: 'chain_host',
      subject: 'HOOK filter:INPUT', rule_fp: 'fp_in_01', lifecycle: 'open_n', open_batches: 4, whitelisted: false,
      title: 'Hook filter:INPUT để policy mặc định ACCEPT trên host điều khiển',
      past_note: 'Chưa xử lý qua 4 đợt liên tiếp (từ B-20261117)',
      evidence: [
        {
          role: 'hook_state', label: 'Trạng thái chain gốc',
          data: { key: { hook: 'ipv4 / filter:INPUT', default_policy: 'ACCEPT', redundant_accept_rules: '6 rules', listening_public_sockets: 'sshd:22, mysqld:3306, kube-apiserver:6443' } }
        }
      ],
      secondary: [{ key: 'F-9190', policy: 'REDUNDANT-BY-POLICY', severity: 'Info', summary: '6 rule ACCEPT dư thừa do policy mặc định đã là ACCEPT' }],
      history: {
        cells: ['closed', 'closed', 'closed', 'closed', 'open', 'open', 'open', 'open'],
        events: [
          { at: '17/11/2026', text: 'Xuất hiện lần đầu ở đợt B-20261117 sau thay đổi cấu hình iptables' },
          { at: '01/12/2026', text: 'Vẫn mở ở đợt B-20261201 (4 đợt liên tiếp)' }
        ]
      }
    },
    {
      key: 'F-9102', host: 'dock-hn-07', ip: '10.20.4.27', policy: 'PUB-DNAT-SENSITIVE', severity: 'Critical', group: 'exposure',
      subject: 'RULE nat:DOCKER#3 (tcp/8022→22)', rule_fp: 'fp_dock_03', lifecycle: 'new', open_batches: 1, whitelisted: false,
      title: 'Nguồn ANY (0.0.0.0/0) đi qua DNAT 8022 vào thẳng SSH container 172.17.0.4:22',
      past_note: 'Đã xử lý ở đợt B-20261208 (mẫu chú thích khi xem đợt cũ)',
      evidence: [
        {
          role: 'nat_path', label: 'Chuỗi biến đổi gói tin qua NAT & FORWARD',
          data: {
            step: [
              { chain: 'nat:PREROUTING#1', action: 'JUMP', raw: '-m addrtype --dst-type LOCAL -j DOCKER' },
              { chain: 'nat:DOCKER#3', action: 'DNAT', raw: '-p tcp --dport 8022 -j DNAT --to-destination 172.17.0.4:22' },
              { chain: 'filter:FORWARD#1', action: 'JUMP', raw: '-j DOCKER' },
              { chain: 'filter:DOCKER#3', action: 'ACCEPT', raw: '-d 172.17.0.4/32 -p tcp --dport 22 -j ACCEPT' }
            ]
          }
        },
        {
          role: 'exposed_sources', label: 'Tập nguồn có thể truy cập',
          data: { src: ['0.0.0.0/0 (Mọi địa chỉ IPv4 ngoài mạng)', 'Không giới hạn interface vào (-i any)'] }
        }
      ],
      secondary: [],
      history: {
        cells: ['absent', 'closed', 'closed', 'closed', 'closed', 'closed', 'closed', 'open'],
        events: [{ at: '08/12/2026', text: 'Phát hiện mới ở đợt B-20261208 khi container ssh-bastion được tạo' }]
      }
    },
    {
      key: 'F-9103', host: 'ctl-hn-01', ip: '10.254.171.20', policy: 'PUB-SVC', severity: 'High', group: 'exposure',
      subject: 'RULE filter:INPUT#1 (tcp/22,3306)', rule_fp: 'fp_in_01', lifecycle: 'recurring', open_batches: 2, whitelisted: false,
      title: 'Mở trực tiếp cổng nhạy cảm tcp/22 và tcp/3306 cho nguồn ANY',
      past_note: 'Tái phát ở đợt B-20261201 sau khi từng đóng ở B-20261124',
      evidence: [
        {
          role: 'broad_threshold', label: 'Độ rộng tập nguồn so với ngưỡng cho phép',
          data: { label: 'Số lượng IP nguồn mở tới cổng MySQL (3306)', value: 65536, limit: 256, unit: 'IP' }
        },
        {
          role: 'sources', label: 'Danh sách khối nguồn khớp',
          data: { src: ['0.0.0.0/0 → tcp/22 (sshd đang lắng nghe 0.0.0.0:22)', '0.0.0.0/0 → tcp/3306 (mysqld đang lắng nghe 0.0.0.0:3306)'] }
        }
      ],
      secondary: [],
      history: {
        cells: ['open', 'open', 'closed', 'closed', 'open', 'closed', 'open', 'open'],
        events: [
          { at: '24/11/2026', text: 'Đã đóng ở đợt B-20261124' },
          { at: '01/12/2026', text: 'Tái phát ở đợt B-20261201 với cùng fingerprint fp_in_01' }
        ]
      }
    },
    {
      key: 'F-9104', host: 'db-hn-master-01', ip: '10.254.18.10', policy: 'DB-PORT-BROAD', severity: 'Critical', group: 'exposure',
      subject: 'RULE filter:INPUT#2 (tcp/5432)', rule_fp: 'fp_db_02', lifecycle: 'open_n', open_batches: 3, whitelisted: false,
      title: 'PostgreSQL tcp/5432 mở cho toàn bộ dải /16 thay vì subnet ứng dụng',
      evidence: [
        {
          role: 'threshold', label: 'So sánh kích thước mạng nguồn',
          data: { label: 'Kích thước subnet 10.20.0.0/16', value: 65536, limit: 256, unit: 'IP' }
        }
      ],
      secondary: [],
      history: {
        cells: ['closed', 'closed', 'closed', 'closed', 'closed', 'open', 'open', 'open'],
        events: [{ at: '24/11/2026', text: 'Mở liên tiếp 3 đợt gần nhất' }]
      }
    },
    {
      key: 'F-9105', host: 'cmp-hn-12', ip: '10.20.5.3', policy: 'SHADOWED-DROP', severity: 'High', group: 'anomaly',
      subject: 'RULE filter:FORWARD#31', rule_fp: 'fp_fwd_31', shadower_fp: 'fp_fwd_14', lifecycle: 'open_n', open_batches: 5, whitelisted: false,
      title: 'Rule DROP bảo vệ tcp/443 bị vô hiệu hoàn toàn bởi rule ACCEPT đứng trước (#14)',
      evidence: [
        {
          role: 'primary_cover', label: 'Đối chiếu Rule che chính và Rule bị vô hiệu',
          data: {
            side: {
              leftTitle: 'Rule che chính (filter:FORWARD#14 — fp_fwd_14)',
              left: '-A FORWARD -s 172.16.0.0/12 -p tcp -j ACCEPT\n(Khớp toàn bộ lưu lượng TCP từ 172.16.0.0/12, quyết định ACCEPT trước)',
              rightTitle: 'Rule bị che hoàn toàn (filter:FORWARD#31 — fp_fwd_31)',
              right: '-A FORWARD -s 172.16.8.0/24 -p tcp --dport 443 -j DROP\n(0 packets khớp — không bao giờ được thực thi)'
            }
          }
        }
      ],
      secondary: [],
      history: {
        cells: ['open', 'open', 'open', 'open', 'open', 'open', 'open', 'open'],
        events: [{ at: '05/11/2026', text: 'Tồn tại từ đợt đầu tiên ghi nhận' }]
      }
    },
    {
      key: 'F-9106', host: 'cmp-hn-12', ip: '10.20.5.3', policy: 'SHADOWED-RULE', severity: 'Medium', group: 'anomaly',
      subject: 'RULE filter:FORWARD#35', rule_fp: 'fp_fwd_35', shadower_fp: 'fp_fwd_14', lifecycle: 'open_n', open_batches: 3, whitelisted: false,
      title: 'Rule giới hạn tcp/8443 cũng bị che bởi cùng rule filter:FORWARD#14',
      evidence: [
        {
          role: 'primary_cover', label: 'Đối chiếu hai rule',
          data: {
            side: {
              leftTitle: 'Rule che chính (filter:FORWARD#14)',
              left: '-A FORWARD -s 172.16.0.0/12 -p tcp -j ACCEPT',
              rightTitle: 'Rule bị che (filter:FORWARD#35)',
              right: '-A FORWARD -s 172.16.9.0/24 -p tcp --dport 8443 -j REJECT'
            }
          }
        }
      ],
      secondary: [],
      history: { cells: ['closed', 'closed', 'closed', 'closed', 'closed', 'open', 'open', 'open'], events: [] }
    },
    {
      key: 'F-9107', host: 'cmp-hn-12', ip: '10.20.5.3', policy: 'UNKNOWN-PHYSDEV', severity: 'Medium', group: 'ops',
      subject: 'RULE filter:neutron-openvswi-FORWARD#2', rule_fp: 'fp_ovs_02', lifecycle: 'open_n', open_batches: 2, whitelisted: false,
      title: 'Đường tới tcp/6443 dùng match physdev chưa đủ dữ liệu bridge để kết luận',
      evidence: [
        {
          role: 'opaque_match', label: 'Chi tiết match không xác định',
          data: { key: { chain: 'neutron-openvswi-FORWARD#2', match: '-m physdev --physdev-out tap9f1c --physdev-is-bridged', certainty: 'PARTIAL', missing_section: 'bridge fdb / ovs-vsctl show' } }
        }
      ],
      secondary: [],
      history: { cells: ['closed', 'closed', 'closed', 'closed', 'closed', 'closed', 'open', 'open'], events: [] }
    },
    {
      key: 'F-9108', host: 'dock-hn-07', ip: '10.20.4.27', policy: 'REDUNDANT-RULE', severity: 'Low', group: 'anomaly',
      subject: 'RULE filter:INPUT#8', rule_fp: 'fp_in_08', shadower_fp: 'fp_in_05', lifecycle: 'open_n', open_batches: 4, whitelisted: false,
      title: 'Rule ACCEPT trùng phạm vi với filter:INPUT#5 đứng trước (cùng action)',
      evidence: [
        {
          role: 'primary_cover', label: 'Hai rule cùng action ACCEPT',
          data: {
            side: {
              leftTitle: 'Rule bao phủ (filter:INPUT#5)',
              left: '-A INPUT -s 10.20.0.0/16 -p tcp --dport 22 -j ACCEPT',
              rightTitle: 'Rule dư thừa (filter:INPUT#8)',
              right: '-A INPUT -s 10.20.4.0/24 -p tcp --dport 22 -j ACCEPT'
            }
          }
        }
      ],
      secondary: [],
      history: { cells: ['closed', 'closed', 'closed', 'closed', 'open', 'open', 'open', 'open'], events: [] }
    },
    {
      key: 'F-9109', host: 'ctl-hn-01', ip: '10.254.171.20', policy: 'DUPLICATE-RULE', severity: 'Info', group: 'anomaly',
      subject: 'RULE nat:OUTPUT#6', rule_fp: 'fp_nat_06', shadower_fp: 'fp_nat_02', lifecycle: 'new', open_batches: 1, whitelisted: false,
      title: 'Rule trùng hoàn toàn fingerprint với nat:OUTPUT#2',
      evidence: [
        { role: 'duplicate_of', label: 'Thông tin trùng lặp', data: { key: { duplicate_of: 'nat:OUTPUT#2 (fp_nat_02)', raw: '-A OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -j DNAT --to-destination 127.0.0.1:8775' } } }
      ],
      secondary: [],
      history: { cells: ['closed', 'closed', 'closed', 'closed', 'closed', 'closed', 'closed', 'open'], events: [] }
    },
    {
      key: 'F-9110', host: 'sto-dn-04', ip: '10.30.1.14', policy: 'PUB-SVC', severity: 'High', group: 'exposure',
      subject: 'RULE filter:INPUT#5 (tcp/6789)', rule_fp: 'fp_sto_05', lifecycle: 'open_n', open_batches: 6, whitelisted: true,
      title: 'Ceph monitor tcp/6789 mở cho toàn dải cụm lưu trữ 10.30.0.0/16 (Đã có ngoại lệ)',
      evidence: [
        { role: 'whitelist_info', label: 'Phạm vi được chấp nhận rủi ro', data: { src: ['10.30.0.0/16 → tcp/6789 (Ceph MON cluster nội bộ Đà Nẵng)'] } }
      ],
      secondary: [],
      history: {
        cells: ['open', 'open', 'whitelisted', 'whitelisted', 'whitelisted', 'whitelisted', 'whitelisted', 'whitelisted'],
        events: [{ at: '12/11/2026', text: 'Admin chấp nhận rủi ro (EX-101), hiệu lực đến 12/11/2027' }]
      }
    }
  ];

  const EXCEPTIONS = [
    { id: 'EX-101', finding_keys: ['F-9110'], host: 'sto-dn-04', policy: 'PUB-SVC', reason: 'Mạng lưu trữ Ceph nội bộ vùng Đà Nẵng đã cô lập ở switch ToR', created_by: 'admin', valid_from_batch: 'B-20261124', expires_at: '2027-11-12', revoked_at: null, revoked_by: null },
    { id: 'EX-102', finding_keys: ['F-9088'], host: 'vpn-gw-hn-02', policy: 'TUNNEL-WIDE', reason: 'Cổng WireGuard đối tác bảo trì định kỳ — sắp hết hạn trong 9 ngày', created_by: 'admin', valid_from_batch: 'B-20261124', expires_at: '2026-12-17', revoked_at: null, revoked_by: null },
    { id: 'EX-099', finding_keys: ['F-9012'], host: 'ctl-hn-01', policy: 'PUB-SVC', reason: 'Mở tạm phục vụ nâng cấp Ansible', created_by: 'admin', valid_from_batch: 'B-20261124', expires_at: '2027-03-01', revoked_at: '02/12/2026 14:20', revoked_by: 'admin' }
  ];

  /* 24 Rules so RuleSearch pagination (10 rows/page) has 3 real pages */
  const BASE_RULES = [
    { fp: 'fp_in_01', host: 'ctl-hn-01', table: 'filter', chain: 'INPUT', pos: 1, raw: '-A INPUT -p tcp -m multiport --dports 22,3306 -j ACCEPT', understood: 'proto tcp, dport {22, 3306}, src 0.0.0.0/0, action ACCEPT', action: 'ACCEPT', severity: 'High', policy: 'PUB-SVC', packets: 18204, bytes: '2,4 MB', ports: [22, 3306], src: '0.0.0.0/0', dst: '0.0.0.0/0', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [], jump_path: ['HOOK filter:INPUT → rule #1'] },
    { fp: 'fp_dock_03', host: 'dock-hn-07', table: 'nat', chain: 'DOCKER', pos: 3, raw: '-A DOCKER -p tcp --dport 8022 -j DNAT --to-destination 172.17.0.4:22', understood: 'proto tcp, dport 8022, DNAT → 172.17.0.4:22', action: 'DNAT', severity: 'Critical', policy: 'PUB-DNAT-SENSITIVE', packets: 9412, bytes: '1,1 MB', ports: [8022, 22], src: '0.0.0.0/0', dst: '0.0.0.0/0', proto: 'tcp', origin: 'docker', disables_count: 0, shadowed_by: [], jump_path: ['HOOK nat:PREROUTING', 'nat:PREROUTING#1 (-j DOCKER)', 'nat:DOCKER#3'] },
    { fp: 'fp_db_02', host: 'db-hn-master-01', table: 'filter', chain: 'INPUT', pos: 2, raw: '-A INPUT -s 10.20.0.0/16 -p tcp --dport 5432 -j ACCEPT', understood: 'proto tcp, src 10.20.0.0/16, dport 5432, action ACCEPT', action: 'ACCEPT', severity: 'Critical', policy: 'DB-PORT-BROAD', packets: 442910, bytes: '128 MB', ports: [5432], src: '10.20.0.0/16', dst: '10.254.18.10', proto: 'tcp', origin: 'host', disables_count: 1, shadowed_by: [], jump_path: ['HOOK filter:INPUT → rule #2'] },
    { fp: 'fp_fwd_14', host: 'cmp-hn-12', table: 'filter', chain: 'FORWARD', pos: 14, raw: '-A FORWARD -s 172.16.0.0/12 -p tcp -j ACCEPT', understood: 'proto tcp, src 172.16.0.0/12, mọi port, action ACCEPT', action: 'ACCEPT', severity: 'High', policy: 'BROAD-FORWARD', packets: 1204500, bytes: '890 MB', ports: ['all'], src: '172.16.0.0/12', dst: '0.0.0.0/0', proto: 'tcp', origin: 'neutron', disables_count: 2, shadowed_by: [], jump_path: ['HOOK filter:FORWARD → rule #14'] },
    { fp: 'fp_fwd_31', host: 'cmp-hn-12', table: 'filter', chain: 'FORWARD', pos: 31, raw: '-A FORWARD -s 172.16.8.0/24 -p tcp --dport 443 -j DROP', understood: 'proto tcp, src 172.16.8.0/24, dport 443, action DROP (BỊ CHE)', action: 'DROP', severity: 'High', policy: 'SHADOWED-DROP', packets: 0, bytes: '0 B', ports: [443], src: '172.16.8.0/24', dst: '0.0.0.0/0', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [{ fp: 'fp_fwd_14', chain: 'filter:FORWARD#14', raw: '-A FORWARD -s 172.16.0.0/12 -p tcp -j ACCEPT' }], jump_path: ['HOOK filter:FORWARD → rule #31 (không bao giờ tới)'] },
    { fp: 'fp_fwd_35', host: 'cmp-hn-12', table: 'filter', chain: 'FORWARD', pos: 35, raw: '-A FORWARD -s 172.16.9.0/24 -p tcp --dport 8443 -j REJECT', understood: 'proto tcp, src 172.16.9.0/24, dport 8443, action REJECT (BỊ CHE)', action: 'REJECT', severity: 'Medium', policy: 'SHADOWED-RULE', packets: 0, bytes: '0 B', ports: [8443], src: '172.16.9.0/24', dst: '0.0.0.0/0', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [{ fp: 'fp_fwd_14', chain: 'filter:FORWARD#14', raw: '-A FORWARD -s 172.16.0.0/12 -p tcp -j ACCEPT' }], jump_path: ['HOOK filter:FORWARD → rule #35'] },
    { fp: 'fp_ovs_02', host: 'cmp-hn-12', table: 'filter', chain: 'neutron-openvswi-FORWARD', pos: 2, raw: '-A neutron-openvswi-FORWARD -m physdev --physdev-out tap9f1c --physdev-is-bridged -j ACCEPT', understood: 'physdev bridged out tap9f1c → UNKNOWN', action: 'ACCEPT', severity: 'Medium', policy: 'UNKNOWN-PHYSDEV', packets: 55310, bytes: '19 MB', ports: [6443], src: '172.16.8.0/24', dst: '0.0.0.0/0', proto: 'tcp', origin: 'neutron', disables_count: 0, shadowed_by: [], jump_path: ['HOOK filter:FORWARD', 'filter:FORWARD#2 (-j neutron-openvswi-FORWARD)', 'neutron-openvswi-FORWARD#2'] },
    { fp: 'fp_in_04', host: 'ctl-hn-01', table: 'filter', chain: 'INPUT', pos: 4, raw: '-A INPUT -s 10.254.0.0/16 -p tcp --dport 22 -j ACCEPT', understood: 'proto tcp, src 10.254.0.0/16, dport 22, action ACCEPT', action: 'ACCEPT', severity: 'Medium', policy: 'PUB-SVC', packets: 4120, bytes: '510 KB', ports: [22], src: '10.254.0.0/16', dst: '10.254.171.20', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [], jump_path: ['HOOK filter:INPUT → rule #4'] },
    { fp: 'fp_in_05', host: 'dock-hn-07', table: 'filter', chain: 'INPUT', pos: 5, raw: '-A INPUT -s 10.20.0.0/16 -p tcp --dport 22 -j ACCEPT', understood: 'proto tcp, src 10.20.0.0/16, dport 22, action ACCEPT', action: 'ACCEPT', severity: 'Medium', policy: 'PUB-SVC', packets: 8930, bytes: '1,2 MB', ports: [22], src: '10.20.0.0/16', dst: '10.20.4.27', proto: 'tcp', origin: 'host', disables_count: 1, shadowed_by: [], jump_path: ['HOOK filter:INPUT → rule #5'] },
    { fp: 'fp_in_08', host: 'dock-hn-07', table: 'filter', chain: 'INPUT', pos: 8, raw: '-A INPUT -s 10.20.4.0/24 -p tcp --dport 22 -j ACCEPT', understood: 'proto tcp, src 10.20.4.0/24, dport 22 (Dư thừa do #5)', action: 'ACCEPT', severity: 'Low', policy: 'REDUNDANT-RULE', packets: 0, bytes: '0 B', ports: [22], src: '10.20.4.0/24', dst: '10.20.4.27', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [{ fp: 'fp_in_05', chain: 'filter:INPUT#5', raw: '-A INPUT -s 10.20.0.0/16 -p tcp --dport 22 -j ACCEPT' }], jump_path: ['HOOK filter:INPUT → rule #8'] },
    { fp: 'fp_sto_05', host: 'sto-dn-04', table: 'filter', chain: 'INPUT', pos: 5, raw: '-A INPUT -s 10.30.0.0/16 -p tcp --dport 6789 -j ACCEPT', understood: 'proto tcp, src 10.30.0.0/16, dport 6789, action ACCEPT', action: 'ACCEPT', severity: 'Low', policy: 'PUB-SVC', packets: 91200, bytes: '34 MB', ports: [6789], src: '10.30.0.0/16', dst: '10.30.1.14', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [], jump_path: ['HOOK filter:INPUT → rule #5'] },
    { fp: 'fp_gw_01', host: 'gw-edge-dn-01', table: 'filter', chain: 'INPUT', pos: 1, raw: '-A INPUT -p tcp --dport 22 -j ACCEPT', understood: 'proto tcp, src 0.0.0.0/0, dport 22, action ACCEPT', action: 'ACCEPT', severity: 'Critical', policy: 'PUB-SVC', packets: 33210, bytes: '4,8 MB', ports: [22], src: '0.0.0.0/0', dst: '10.30.0.4', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [], jump_path: ['HOOK filter:INPUT → rule #1'] },
    { fp: 'fp_nat_02', host: 'ctl-hn-01', table: 'nat', chain: 'OUTPUT', pos: 2, raw: '-A OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -j DNAT --to-destination 127.0.0.1:8775', understood: 'proto tcp, dst 169.254.169.254:80, DNAT → 127.0.0.1:8775', action: 'DNAT', severity: null, policy: null, packets: 6410, bytes: '810 KB', ports: [80], src: '0.0.0.0/0', dst: '169.254.169.254/32', proto: 'tcp', origin: 'host', disables_count: 1, shadowed_by: [], jump_path: ['HOOK nat:OUTPUT → rule #2'] },
    { fp: 'fp_nat_06', host: 'ctl-hn-01', table: 'nat', chain: 'OUTPUT', pos: 6, raw: '-A OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -j DNAT --to-destination 127.0.0.1:8775', understood: 'Trùng hoàn toàn với nat:OUTPUT#2 (DUPLICATE)', action: 'DNAT', severity: 'Info', policy: 'DUPLICATE-RULE', packets: 0, bytes: '0 B', ports: [80], src: '0.0.0.0/0', dst: '169.254.169.254/32', proto: 'tcp', origin: 'host', disables_count: 0, shadowed_by: [{ fp: 'fp_nat_02', chain: 'nat:OUTPUT#2', raw: '-A OUTPUT -d 169.254.169.254/32 -p tcp --dport 80 -j DNAT --to-destination 127.0.0.1:8775' }], jump_path: ['HOOK nat:OUTPUT → rule #6'] }
  ];

  // Expand to 24 rules for multi-page 10-row pagination testing
  const RULES = [...BASE_RULES];
  for (let i = 1; i <= 12; i++) {
    const h = HOSTS[i % HOSTS.length];
    RULES.push({
      fp: `fp_gen_${i}`,
      host: h.host,
      table: 'filter',
      chain: i % 3 === 0 ? 'FORWARD' : 'INPUT',
      pos: 10 + i,
      raw: i % 2 === 0
        ? `-A INPUT -s 10.${20 + i}.0.0/16 -p tcp --dport ${i % 4 === 0 ? 22 : 443} -j ACCEPT`
        : `-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT`,
      understood: i % 2 === 0 ? `proto tcp, src 10.${20 + i}.0.0/16, dport ${i % 4 === 0 ? 22 : 443}` : 'ctstate {RELATED, ESTABLISHED}',
      action: 'ACCEPT',
      severity: i % 4 === 0 ? 'High' : i % 2 === 0 ? 'Low' : null,
      policy: i % 4 === 0 ? 'PUB-SVC' : null,
      packets: 1200 * i + 45,
      bytes: `${i * 2} MB`,
      ports: i % 2 === 0 ? [i % 4 === 0 ? 22 : 443] : [],
      src: i % 2 === 0 ? `10.${20 + i}.0.0/16` : '0.0.0.0/0',
      dst: h.ip,
      proto: 'tcp',
      origin: 'host',
      disables_count: 0,
      shadowed_by: [],
      jump_path: [`HOOK filter:INPUT → rule #${10 + i}`]
    });
  }

  /* Batch Ingestion Files (Task 10: default status=error, requeueable=false for duplicate_server) */
  const BATCH_FILES = [
    { id: 'BF-01', server: 'cmp-hn-19 (10.20.5.19)', status: 'error', attempts: 3, error_type: 'parse_error', last_error: 'Dòng 2214: biểu thức nftables json thiếu khóa expr', requeueable: true },
    { id: 'BF-02', server: 'dock-hcm-22 (10.40.8.99)', status: 'error', attempts: 2, error_type: 'timeout', last_error: 'Giải nén gói snapshot vượt quá 30s (tar stream truncated)', requeueable: true },
    { id: 'BF-03', server: 'ctl-hn-01-dup (10.254.171.20)', status: 'error', attempts: 1, error_type: 'duplicate_server', last_error: 'Trùng IP/machine-id với ctl-hn-01 trong cùng đợt — không thể requeue tự động', requeueable: false },
    { id: 'BF-04', server: 'k8s-dn-08 (10.30.14.8)', status: 'error', attempts: 2, error_type: 'parse_error', last_error: 'Section [ip6tables-save] bị cắt giữa chừng ở dòng 812', requeueable: true },
    { id: 'BF-05', server: 'sto-hn-09 (10.254.44.9)', status: 'error', attempts: 3, error_type: 'timeout', last_error: 'Worker eval_queue timeout khi dựng đồ thị local 14.000 rule', requeueable: true },
    { id: 'BF-06', server: 'ctl-hn-01 (10.254.171.20)', status: 'done', attempts: 1, error_type: null, last_error: '', requeueable: false },
    { id: 'BF-07', server: 'dock-hn-07 (10.20.4.27)', status: 'done', attempts: 1, error_type: null, last_error: '', requeueable: false },
    { id: 'BF-08', server: 'db-hn-master-01 (10.254.18.10)', status: 'done', attempts: 1, error_type: null, last_error: '', requeueable: false }
  ];

  const OPS_EVENTS = [
    { id: 'EV-301', level: 'High', message: '5 file snapshot lỗi trong đợt B-20261208 chưa xử lý xong', at: '08/12 06:19', ack_by: null, ack_at: null },
    { id: 'EV-302', level: 'Medium', message: 'Host cmp-dn-03 vắng mặt snapshot mới hơn 36 giờ (dùng lại bản 06/12)', at: '08/12 06:15', ack_by: null, ack_at: null },
    { id: 'EV-303', level: 'Medium', message: 'trace_budget vượt ngưỡng trên k8s-hcm-node-04 (1.840 rules), 2 vùng chuyển sang PARTIAL', at: '08/12 06:12', ack_by: null, ack_at: null },
    { id: 'EV-300', level: 'Low', message: 'Tác vụ dọn dẹp retention hoàn tất, giải phóng 14,2 GB', at: '08/12 03:00', ack_by: 'lam.hoang', ack_at: '08/12 07:45' }
  ];

  const RISK_CONFIG = {
    active: {
      version: 2,
      updated_by: 'admin',
      updated_at: '01/12/2026 09:00',
      content: {
        policy_severities: [
          { code: 'NO-DEFAULT-DENY', group: 'chain_host', severity: 'Critical' },
          { code: 'PUB-DNAT-SENSITIVE', group: 'exposure', severity: 'Critical' },
          { code: 'DB-PORT-BROAD', group: 'exposure', severity: 'Critical' },
          { code: 'PUB-SVC', group: 'exposure', severity: 'High' },
          { code: 'SHADOWED-DROP', group: 'anomaly', severity: 'High' },
          { code: 'UNKNOWN-PHYSDEV', group: 'ops', severity: 'Medium' },
          { code: 'REDUNDANT-RULE', group: 'anomaly', severity: 'Low' }
        ],
        sensitive_ports: '22, 23, 135, 139, 445, 1433, 1521, 2375, 2376, 2379, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 10250, 27017, udp/161',
        tunnel_controlled: '10.250.0.0/16, 10.251.128.0/18, wg-corp0, tun-ops',
        thresholds: { broad_ipv4_hosts: 256, broad_ipv6_prefix: 64, wide_port_span: 2000, stale_snapshot_hours: 36 },
        weights: { Critical: 35, High: 15, Medium: 5, Low: 1, Info: 0 },
        bands: { medium_min: 20, high_min: 40, critical_min: 70 }
      }
    },
    draft: null
  };

  const USERS = [
    { id: 'u1', username: 'admin', full_name: 'Hoàng Lâm (Quản trị)', role: 'admin', last_login: '08/12/2026 08:12', status: 'active', must_change: false, locked_minutes: 0, disabled: false },
    { id: 'u2', username: 'operator.linh', full_name: 'Trần Khánh Linh', role: 'operator', last_login: '08/12/2026 07:50', status: 'active', must_change: false, locked_minutes: 0, disabled: false },
    { id: 'u3', username: 'viewer.thu', full_name: 'Nguyễn Minh Thư', role: 'viewer', last_login: '07/12/2026 17:20', status: 'active', must_change: false, locked_minutes: 0, disabled: false },
    { id: 'u4', username: 'temp.hieu', full_name: 'Lê Trung Hiếu', role: 'operator', last_login: 'Chưa đăng nhập', status: 'must_change', must_change: true, locked_minutes: 0, disabled: false },
    { id: 'u5', username: 'khoa.pham', full_name: 'Phạm Đăng Khoa', role: 'viewer', last_login: '08/12/2026 08:01', status: 'temp_locked', must_change: false, locked_minutes: 12, disabled: false },
    { id: 'u6', username: 'cuong.old', full_name: 'Vũ Mạnh Cường', role: 'viewer', last_login: '10/10/2026 09:15', status: 'disabled', must_change: false, locked_minutes: 0, disabled: true }
  ];

  const AUDIT_LOGS = [
    { id: 108, at: '08/12/2026 08:12:04', actor: 'admin', role: 'admin', action: 'login', object: 'session:admin', result: 'ok', ip: '10.250.1.18' },
    { id: 107, at: '08/12/2026 08:05:19', actor: 'viewer.thu', role: 'viewer', action: 'create_exception', object: 'finding:F-9103', result: 'denied', ip: '10.250.4.77' },
    { id: 106, at: '08/12/2026 07:52:41', actor: 'operator.linh', role: 'operator', action: 'reveal_secret', object: 'host:ctl-hn-01/ssh_key:root', result: 'ok', ip: '10.250.2.11' },
    { id: 105, at: '08/12/2026 07:45:10', actor: 'operator.linh', role: 'operator', action: 'ack_ops_event', object: 'ops_event:EV-300', result: 'ok', ip: '10.250.2.11' },
    { id: 104, at: '08/12/2026 06:22:00', actor: 'khoa.pham', role: 'viewer', action: 'login', object: 'session:khoa.pham (locked 15m)', result: 'error', ip: '10.250.9.30' },
    { id: 103, at: '07/12/2026 16:30:12', actor: 'admin', role: 'admin', action: 'apply_risk_config', object: 'risk_config:v2', result: 'ok', ip: '10.250.1.18' }
  ];

  /* Neighborhood Graph Edges (severity computed from open un-whitelisted findings!) */
  const GRAPH_NEIGHBORS = [
    { id: 'ge1', source: 'ctl-hn-01', target: 'dock-hn-07', label: 'tcp/8022→22', nat: true, rule_fp: 'fp_dock_03', effectiveness: 'ALLOW' },
    { id: 'ge2', source: 'ctl-hn-01', target: 'db-hn-master-01', label: 'tcp/5432', nat: false, rule_fp: 'fp_db_02', effectiveness: 'ALLOW' },
    { id: 'ge3', source: '0.0.0.0/0', target: 'ctl-hn-01', label: 'tcp/22,3306', nat: false, rule_fp: 'fp_in_01', effectiveness: 'ALLOW' },
    { id: 'ge4', source: '0.0.0.0/0', target: 'dock-hn-07', label: 'tcp/8022', nat: true, rule_fp: 'fp_dock_03', effectiveness: 'ALLOW' },
    { id: 'ge5', source: 'dock-hn-07', target: 'cmp-hn-12', label: 'tcp/6443', nat: false, rule_fp: 'fp_ovs_02', effectiveness: 'PARTIAL' },
    { id: 'ge6', source: '10.30.0.0/16', target: 'sto-dn-04', label: 'tcp/6789', nat: false, rule_fp: 'fp_sto_05', effectiveness: 'ALLOW' },
    { id: 'ge7', source: 'gw-edge-dn-01', target: 'net-dn-02', label: 'tcp/443', nat: false, rule_fp: null, effectiveness: 'ALLOW' },
    { id: 'ge8', source: 'net-dn-02', target: 'sto-dn-04', label: 'tcp/6789', nat: false, rule_fp: 'fp_sto_05', effectiveness: 'ALLOW' },
    { id: 'ge9', source: 'vpn-gw-hn-02', target: 'ctl-hn-01', label: 'tcp/22', nat: false, rule_fp: 'fp_in_04', effectiveness: 'ALLOW' },
    { id: 'ge10', source: 'k8s-hcm-node-04', target: 'ctl-hcm-01', label: 'tcp/6443', nat: false, rule_fp: null, effectiveness: 'ALLOW' }
  ];

  /* Deterministic 20,000-node Overview Layout Generator (ForceAtlas2-style clusters) */
  let cached20k = null;
  function getOverview20k(seedOffset = 0) {
    if (cached20k && seedOffset === 0) return cached20k;
    let seed = 1337 + seedOffset * 97;
    const rand = () => { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; };

    const clusters = [
      { cx: -320, cy: -180, r: 190, name: 'hn-compute', count: 5400 },
      { cx: 280, cy: -150, r: 175, name: 'hcm-compute', count: 4800 },
      { cx: -80, cy: 210, r: 165, name: 'dn-edge', count: 3600 },
      { cx: 340, cy: 200, r: 150, name: 'k8s-prod', count: 3800 },
      { cx: -350, cy: 170, r: 120, name: 'db-storage', count: 2240 }
    ];

    const nodes = [];
    const clusterStats = clusters.map(c => ({ ...c, highCount: 0, totalNodes: 0 }));
    // First place our 15 real named hosts prominently
    HOSTS.forEach((h, idx) => {
      const c = clusterStats[idx % clusterStats.length];
      const ang = (idx / HOSTS.length) * Math.PI * 2;
      const hi = h.critical + h.high;
      c.totalNodes++;
      if (hi > 0) c.highCount++;
      nodes.push({
        id: h.host,
        ip: h.ip,
        cluster: c.name,
        x: c.cx + Math.cos(ang) * 48,
        y: c.cy + Math.sin(ang) * 48,
        high: hi,
        med: h.med,
        rules: h.rules,
        data: h.data,
        labels: h.labels,
        named: true
      });
    });

    // Generate remaining nodes up to 19,840 (~20,000 servers)
    let idSeq = 16;
    clusterStats.forEach(c => {
      for (let i = 0; i < c.count; i++) {
        const angle = rand() * Math.PI * 2;
        const dist = Math.sqrt(rand()) * c.r;
        const isHigh = rand() < 0.032;
        c.totalNodes++;
        if (isHigh) c.highCount++;
        nodes.push({
          id: `srv-${c.name}-${idSeq++}`,
          ip: `10.${20 + (idSeq % 200)}.${(idSeq >> 4) & 255}.${idSeq & 255}`,
          cluster: c.name,
          x: c.cx + Math.cos(angle) * dist,
          y: c.cy + Math.sin(angle) * dist,
          high: isHigh ? (1 + (idSeq % 3)) : 0,
          med: idSeq % 4,
          rules: 120 + (idSeq % 600),
          data: rand() < 0.96 ? 'full' : 'partial',
          labels: [c.name],
          named: false
        });
      }
    });

    const edges = [];
    for (let i = 0; i < 420; i++) {
      const a = nodes[i % 90];
      const b = nodes[(i * 17 + 5) % 600];
      edges.push({ source: a.id, target: b.id, severity: a.high > 0 && i % 5 === 0 ? 'High' : null, nat: i % 6 === 0 });
    }

    const out = { total_nodes: nodes.length, clusters: clusterStats, nodes, edges };
    if (seedOffset === 0) cached20k = out;
    return out;
  }

  return {
    BATCHES, HOSTS, FINDINGS, EXCEPTIONS, RULES, BATCH_FILES,
    OPS_EVENTS, RISK_CONFIG, USERS, AUDIT_LOGS, GRAPH_NEIGHBORS,
    bandOf, getOverview20k
  };
})();
