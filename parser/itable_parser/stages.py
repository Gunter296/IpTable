"""Gắn tên bước parse vào exception (thuộc tính `itable_stage`, cùng quy ước với nhật ký lỗi của Loader — D-281)."""
from __future__ import annotations

import traceback
from contextlib import contextmanager
from typing import Iterator

STAGE_ATTR = "itable_stage"


# Exception đi qua khối được gắn `name` nếu chưa có bước cụ thể hơn; exception vẫn ném tiếp nguyên kiểu.
@contextmanager
def stage(name: str) -> Iterator[None]:
    try:
        yield
    except BaseException as exc:
        if getattr(exc, STAGE_ATTR, None) is None:
            try:
                setattr(exc, STAGE_ATTR, name)
            except AttributeError:
                pass
        raise


# Mô tả ngắn một exception kèm vị trí trong code nơi nó xảy ra (khung cuối của traceback).
def describe(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)
    where = f" (tại {frames[-1].filename.rsplit('/', 1)[-1]}:{frames[-1].lineno} {frames[-1].name})" if frames else ""
    return f"{type(exc).__name__}: {exc}{where}"
