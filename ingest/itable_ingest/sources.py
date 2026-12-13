"""Nguồn file snapshot: thư mục cục bộ, upload Web (một request nhiều file, D-216), nguồn tự kéo (chỉ interface)."""
from __future__ import annotations

import hashlib
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Protocol

READY_NAME = "READY"


class UploadTooLarge(Exception):
    """Request upload vượt giới hạn số file/dung lượng -> Web trả HTTP 413 (D-216)."""


# Danh sách file snapshot trực tiếp trong thư mục: bỏ READY, file ẩn, thư mục con, file không phải .txt (D-077).
def list_snapshot_files(folder: Path) -> list[Path]:
    return sorted(p for p in Path(folder).iterdir()
                  if p.is_file() and p.suffix == ".txt" and not p.name.startswith(".") and p.name != READY_NAME)


# SHA-256 (hex) của nội dung file, đọc theo khối.
def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class FileSource(Protocol):
    """Nguồn cung cấp các thư mục đã đủ file để nộp thành đợt."""
    kind: str

    # Các thư mục sẵn sàng nộp.
    def ready_folders(self) -> list[Path]: ...


class LocalFolderSource:
    """Một thư mục trên máy (CLI/kiểm thử); sẵn sàng khi có file snapshot."""
    kind = "local"

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    # Thư mục này nếu có ít nhất một file snapshot.
    def ready_folders(self) -> list[Path]:
        return [self.path] if self.path.is_dir() and list_snapshot_files(self.path) else []


@dataclass(frozen=True)
class StagedUpload:
    """Một lần tải lên đã ghi vào thư mục tạm riêng: thư mục và số file nhận được."""
    folder: Path
    files: int


class WebUploadSource:
    """Nhận cả thư mục trong một request, ghi vào thư mục tạm riêng mỗi lần tải (D-216)."""
    kind = "web"

    def __init__(self, tmp_root: Path, max_files: int = 500, max_bytes: int = 1 << 30) -> None:
        self.tmp_root = Path(tmp_root)
        self.max_files = max_files
        self.max_bytes = max_bytes
        self._staged: list[Path] = []

    # Ghi các file (tên, nội dung) vào thư mục tạm mới; vượt giới hạn hoặc lỗi -> xoá thư mục tạm, không nộp.
    def stage(self, files: Iterable[tuple[str, bytes]]) -> StagedUpload:
        items = [(Path(name).name, data) for name, data in files]
        if len(items) > self.max_files or sum(len(d) for _, d in items) > self.max_bytes:
            raise UploadTooLarge(f"{len(items)} file vượt giới hạn upload")
        folder = self.tmp_root / uuid.uuid4().hex
        folder.mkdir(parents=True)
        try:
            for name, data in items:
                (folder / name).write_bytes(data)
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        self._staged.append(folder)
        return StagedUpload(folder, len(items))

    # Các thư mục tạm đã nhận đủ (nộp ngay sau khi nhận).
    def ready_folders(self) -> list[Path]:
        return [p for p in self._staged if p.is_dir()]


class PullSource:
    """Chỗ cắm nguồn tự kéo (D-065): chỉ trả thư mục có file `READY`, không tự kéo file."""
    kind = "pull"

    def __init__(self, inbox: Path) -> None:
        self.inbox = Path(inbox)

    # Thư mục (inbox hoặc con trực tiếp) có file READY.
    def ready_folders(self) -> list[Path]:
        if not self.inbox.is_dir():
            return []
        candidates = [self.inbox] + sorted(p for p in self.inbox.iterdir() if p.is_dir())
        return [p for p in candidates if (p / READY_NAME).is_file()]
