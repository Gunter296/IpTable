#!/usr/bin/env bash
# Tải thư viện frontend đã ghim phiên bản vào web/static/vendor/ (chạy ở máy build có mạng, D-102).
# Dùng: tools/vendor.sh [thư_mục_đích]   (mặc định web/static/vendor)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/web/static/vendor}"
VUE=3.5.13 ECHARTS=5.6.0 CYTO=3.30.4 TAILWIND=4.1.4 LUCIDE=0.468.0
mkdir -p "$OUT/fonts"

# fetch tải một URL về file đích, dừng nếu lỗi.
fetch() { curl -fsSL --retry 3 "$1" -o "$2"; }

fetch "https://cdn.jsdelivr.net/npm/vue@$VUE/dist/vue.global.prod.js" "$OUT/vue.global.prod.js"
fetch "https://cdn.jsdelivr.net/npm/echarts@$ECHARTS/dist/echarts.min.js" "$OUT/echarts.min.js"
fetch "https://cdn.jsdelivr.net/npm/cytoscape@$CYTO/dist/cytoscape.min.js" "$OUT/cytoscape.min.js"
fetch "https://cdn.jsdelivr.net/npm/@tailwindcss/browser@$TAILWIND/dist/index.global.js" "$OUT/tailwindcss-browser.js"
fetch "https://cdn.jsdelivr.net/npm/lucide@$LUCIDE/dist/umd/lucide.min.js" "$OUT/lucide.min.js"

# Font: tải CSS Google Fonts (UA trình duyệt để nhận woff2), tải từng file font và viết lại url().
CSS="$OUT/fonts/fonts.css"
curl -fsSL -A "Mozilla/5.0 (X11; Linux x86_64) Chrome/120 Safari/537.36" \
  "https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=Source+Code+Pro:wght@400;500;600&family=Source+Sans+3:wght@400;500;600;700&display=swap" -o "$CSS"
n=0
for u in $(grep -o 'https://fonts.gstatic.com[^)]*' "$CSS" | sort -u); do
  n=$((n+1)); f="font$n.woff2"
  fetch "$u" "$OUT/fonts/$f"
  sed -i "s|$u|$f|g" "$CSS"   # tương đối: fonts.css nằm cùng thư mục với file font (chạy được dưới base path)
done
echo "vendor xong: $OUT"
