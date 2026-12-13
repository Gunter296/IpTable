"""Lấy supercronic: ưu tiên file có sẵn, nếu không thì tải có retry; luôn kiểm SHA256 (Theo D-252)."""
import hashlib
import os
import shutil
import sys
import time
import urllib.request


def sha256_of(path):
    """Tính SHA256 của file theo từng khối."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest, attempts=5, timeout=60):
    """Tải url về dest, thử lại với backoff tăng dần; ném lỗi nếu hết lượt."""
    for i in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r, open(dest, "wb") as out:
                shutil.copyfileobj(r, out)
            return
        except Exception as exc:  # mạng chập chờn: thử lại
            print(f"tải lần {i}/{attempts} lỗi: {exc}", file=sys.stderr)
            if i == attempts:
                raise
            time.sleep(2 * i)


def main(url, sha256, local, dest):
    """Dùng file local nếu có, ngược lại tải; sau đó kiểm checksum và chmod 0755."""
    if os.path.isfile(local):
        print(f"dùng file có sẵn: {local}")
        shutil.copyfile(local, dest)
    else:
        download(url, dest)
    got = sha256_of(dest)
    if got != sha256:
        sys.exit(f"SHA256 không khớp: mong đợi {sha256}, nhận {got}")
    os.chmod(dest, 0o755)


if __name__ == "__main__":
    main(*sys.argv[1:5])
