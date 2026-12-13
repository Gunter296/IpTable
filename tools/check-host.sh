#!/usr/bin/env bash
# Kiểm tra máy có đủ requirement để build và chạy demo ItableV2 bằng Docker Compose.
# Chỉ ĐỌC thông tin máy (phiên bản, RAM, đĩa, cổng); không cài gì, không sửa gì.
# Dùng: bash tools/check-host.sh        (Linux/macOS/WSL/Git Bash)
set -u
ok=0; warn=0; bad=0
pass() { printf '  [OK]   %s\n' "$1"; ok=$((ok+1)); }
note() { printf '  [WARN] %s\n' "$1"; warn=$((warn+1)); }
fail() { printf '  [THIẾU] %s\n' "$1"; bad=$((bad+1)); }

# Kiểm một lệnh có tồn tại không; in phiên bản nếu có.
need() { # need <lệnh> <tên> <bắt buộc: 1|0> <lệnh lấy phiên bản>
  if command -v "$1" >/dev/null 2>&1; then pass "$2: $(eval "$4" 2>&1 | head -1)"
  elif [ "$3" = 1 ]; then fail "$2 chưa cài"; else note "$2 chưa cài (chỉ cần nếu build tại máy này)"; fi
}

echo "== Chạy demo (bắt buộc) =="
need docker "Docker" 1 "docker --version"
if command -v docker >/dev/null 2>&1; then
  docker info >/dev/null 2>&1 && pass "Docker daemon đang chạy" || fail "Docker daemon không chạy hoặc user không có quyền (thử: sudo usermod -aG docker \$USER, hoặc mở Docker Desktop)"
  docker compose version >/dev/null 2>&1 && pass "Docker Compose v2: $(docker compose version --short 2>/dev/null)" || fail "thiếu Docker Compose v2 (lệnh 'docker compose')"
fi

echo "== Tài nguyên =="
mem_mb=0
if [ -r /proc/meminfo ]; then mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
elif command -v sysctl >/dev/null 2>&1; then mem_mb=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1048576 )); fi
if [ "$mem_mb" -ge 7500 ]; then pass "RAM ${mem_mb} MB (khuyến nghị ≥ 7500 MB, tổng giới hạn container ~6,5 GB)"
elif [ "$mem_mb" -ge 4096 ]; then note "RAM ${mem_mb} MB: chạy được ở quy mô nhỏ nhưng hạ mem_limit/shared_buffers trong compose"
elif [ "$mem_mb" -gt 0 ]; then fail "RAM ${mem_mb} MB: quá ít"
else note "không đọc được RAM; tự kiểm (Docker Desktop: Settings > Resources)"; fi
disk_gb=$(df -Pk . 2>/dev/null | awk 'NR==2 {print int($4/1048576)}')
[ "${disk_gb:-0}" -ge 20 ] && pass "Đĩa trống ${disk_gb} GB tại thư mục hiện tại (khuyến nghị ≥ 20 GB cho demo)" || note "Đĩa trống ${disk_gb:-?} GB (khuyến nghị ≥ 20 GB)"
cpus=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 0)
[ "$cpus" -ge 4 ] && pass "CPU: $cpus nhân" || note "CPU: $cpus nhân (khuyến nghị ≥ 4)"

echo "== Cổng =="
port_busy() { # 0 nếu cổng đang bị chiếm
  if command -v ss >/dev/null 2>&1; then ss -ltn 2>/dev/null | awk '{print $4}' | grep -q "[:.]$1\$"
  elif command -v lsof >/dev/null 2>&1; then lsof -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
  else return 1; fi
}
for p in 8080 5432 80 443; do
  if port_busy "$p"; then note "cổng $p đang bị chiếm (8080 cần cho Web; đổi ITABLE_WEB_PUBLISH trong .env nếu trùng)"; else pass "cổng $p trống"; fi
done

echo "== Build tại máy này (tuỳ chọn; bỏ qua nếu chỉ docker load) =="
need git "git" 0 "git --version"
need go "Go (cần 1.24)" 0 "go version"
need python3 "Python (cần ≥ 3.11)" 0 "python3 --version"
need node "Node.js (test frontend, tuỳ chọn)" 0 "node --version"
need curl "curl (tools/vendor.sh tải thư viện JS)" 0 "curl --version"
need gh "GitHub CLI (tuỳ chọn)" 0 "gh --version"

echo "== Mạng (cần khi build/pull image lần đầu) =="
for h in https://registry-1.docker.io/v2/ https://proxy.golang.org https://pypi.org; do
  if command -v curl >/dev/null 2>&1 && curl -sS -m 6 -o /dev/null "$h" 2>/dev/null; then pass "truy cập được $h"; else note "không truy cập được $h (cần nếu build tại máy này)"; fi
done

echo
echo "Tổng kết: $ok đạt, $warn cảnh báo, $bad thiếu."
[ "$bad" -eq 0 ] && echo "Đủ điều kiện chạy demo." || echo "Cần cài/sửa các mục [THIẾU] trước khi deploy."
exit $((bad>0))
