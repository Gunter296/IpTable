#!/usr/bin/env bash
# Dựng web/static từ prototype: chép (không di chuyển) nguồn, bỏ CDN, thay data.js/mock bằng api-client.js.
# Dùng: tools/build_static.sh [thư_mục_nguồn] [thư_mục_đích]
#   Nguồn mặc định web/frontend-v1 (giao diện v1, D-261); bản prototype nối API ở web/frontend dựng vào web/static/proto (xem deploy/web.Dockerfile). Nguồn chứa index.html, css/, js/. Có thể trỏ tới nguồn khác. Bản chép không được commit.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${1:-$ROOT/web/frontend-v1}"
DST="${2:-$ROOT/web/static}"
[ -f "$SRC/index.html" ] || { echo "không thấy $SRC/index.html" >&2; exit 1; }
mkdir -p "$DST/js" "$DST/css"

cp "$SRC/index.html" "$DST/index.html"
cp -r "$SRC/css/." "$DST/css/"
for f in "$SRC"/js/*.js; do
  case "$(basename "$f")" in mock-api.js|mock-data.js|data.js) continue ;; esac
  cp "$f" "$DST/js/"
done

# Đường dẫn vendor/ để TƯƠNG ĐỐI (không có '/' đầu) để chạy được dưới base path (M10).
# Thay thẻ CDN bằng bản tự host (tools/vendor.sh); index.html đã nạp js/api-client.js. Nguồn cũ dùng data.js/mock-api.js thì thay bằng api-client.js.
python3 - "$DST/index.html" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p, encoding='utf-8').read()
s = re.sub(r'\s*<link rel="preconnect"[^>]*>', '', s)
s = re.sub(r'<link href="https://fonts\.googleapis\.com[^>]*>', '<link rel="stylesheet" href="vendor/fonts/fonts.css">', s)
rep = {
  r'https://cdn\.jsdelivr\.net/npm/@tailwindcss/browser@4': 'vendor/tailwindcss-browser.js',
  r'https://unpkg\.com/vue@[\d.]+/dist/vue\.global\.prod\.js': 'vendor/vue.global.prod.js',
  r'https://cdn\.jsdelivr\.net/npm/echarts@[\d.]+/dist/echarts\.min\.js': 'vendor/echarts.min.js',
  r'https://cdn\.jsdelivr\.net/npm/cytoscape@[\d.]+/dist/cytoscape\.min\.js': 'vendor/cytoscape.min.js',
  r'https://unpkg\.com/lucide@latest/dist/umd/lucide\.min\.js': 'vendor/lucide.min.js',
  r'js/(mock-api|data)\.js': 'js/api-client.js',
}
for a, b in rep.items():
    s = re.sub(a, b, s)
open(p, 'w', encoding='utf-8').write(s)
PY
if grep -nE '(src|href)=["'"'"']?https?://' "$DST/index.html"; then echo "còn URL ngoài" >&2; exit 1; fi
echo "build_static xong: $DST (chạy tools/vendor.sh để có vendor/)"
