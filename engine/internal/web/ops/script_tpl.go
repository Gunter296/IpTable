package ops

// scriptHead là phần đầu script thu thập (ssh chạy ở máy người vận hành, không phải máy chủ Web — D-201).
const scriptHead = `#!/bin/bash
# ItableV2 - script thu thập snapshot, sinh bởi Web (D-201).
# Web KHÔNG chạy script này và KHÔNG kết nối SSH. Người vận hành chạy trên máy quản trị có SSH tới các server,
# rồi nộp thư mục kết quả qua trang "Nạp dữ liệu" (hoặc đặt file READY trong thư mục nhận).
# Cần: ssh (khoá của người vận hành), quyền đọc iptables/ip/ss trên server đích. Mẫu cần đối chiếu với script thu thập thật.
set -u
OUT="${OUT:-./snapshots-$(date -u +%Y%m%dT%H%MZ)}"
SSH_USER="${SSH_USER:-root}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes)
mkdir -p "$OUT"
IPS=(
`

// scriptTail là phần cuối: hàm thu thập một server và vòng lặp.
const scriptTail = `)

collect_one() {
  local ip="$1" file="$OUT/$1.txt"
  {
    echo "# IP : $ip"
    echo "# Status : COLLECTED"
    echo "===== COLLECTED_AT_UTC ====="
    date -u +%Y-%m-%dT%H:%M:%SZ
    ssh "${SSH_OPTS[@]}" "$SSH_USER@$ip" 'bash -s' <<'REMOTE'
echo "===== OS RELEASE (/etc/os-release) ====="; cat /etc/os-release 2>/dev/null
echo "===== KERNEL (uname -a) ====="; uname -a
echo "===== IPTABLES BACKEND (iptables --version) ====="; iptables --version 2>/dev/null
echo "===== IPTABLES-SAVE (backend mac dinh, filter/nat/mangle, co counter) ====="; iptables-save -c 2>/dev/null
echo "===== IP6TABLES (backend mac dinh) ====="; ip6tables-save -c 2>/dev/null
echo "===== SYSCTL NET SECURITY ====="; sysctl -a 2>/dev/null | grep -E '^net\.(ipv4\.ip_forward|ipv6\.conf\.all\.forwarding|bridge\.bridge-nf-call)'
echo "===== LISTENING SOCKETS (ss -tulnp) ====="; ss -tulnp 2>/dev/null
echo "===== ROUTES (ip route) ====="; ip route 2>/dev/null
echo "===== END ====="
REMOTE
  } >"$file" 2>"$file.err" || { echo "LỖI thu thập $ip (xem $file.err)" >&2; return 1; }
  [ -s "$file.err" ] || rm -f "$file.err"
}

fail=0
for ip in "${IPS[@]}"; do
  echo "Thu thập $ip ..."
  collect_one "$ip" || fail=$((fail+1))
done
echo "Xong. Thư mục kết quả: $OUT (lỗi: $fail)"
exit $((fail > 0))
`
