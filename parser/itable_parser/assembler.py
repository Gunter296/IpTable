"""SnapshotAssembler: ghép reader, registry, parser section, rule, hash thành SnapshotDoc (hai lượt)."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from .handlers import DEPENDENT, SectionContext, handler_for
from .hashing import SectionHasher, manifest_hash
from .models import Deferred, Meta, ParseWarning, SectionInfo, SnapshotDoc
from .reader import RawSection, RawSnapshot, SnapshotReader
from .registry import SectionDef, SectionRegistry
from .rules.source_selector import SourceSelector, capture_by_table
from .sections import host
from .stages import describe, stage

_OK = ("ok", "truncated")


class SnapshotAssembler:
    """Dựng SnapshotDoc từ một file snapshot; không giữ trạng thái giữa các lần build."""

    def __init__(self, registry: SectionRegistry) -> None:
        self.registry = registry
        self.hasher = SectionHasher()
        self.selector = SourceSelector(registry)

    # Dựng SnapshotDoc; snapshot COLLECTION_FAILED chỉ có meta. Mỗi bước gắn tên vào lỗi để biết file hỏng ở đâu (D-281).
    def build(self, path: Path) -> SnapshotDoc:
        with stage("parse.read"):
            snap = SnapshotReader(self.registry).read(path)
        if snap.header.status == "COLLECTION_FAILED":
            with stage("parse.meta"):
                return SnapshotDoc(meta=self._meta(snap, SectionContext()))
        ctx, deferred = SectionContext(), []
        with stage("parse.classify"):
            entries = self._classify(snap, ctx, deferred)
            ctx.tz = self._tz(ctx)
        infos: dict[int, SectionInfo] = {}
        for dependent in (False, True):
            for idx, (sec, sdef) in entries.items():
                if (sdef.code in DEPENDENT) == dependent:
                    with stage(f"parse.section:{sdef.code}"):
                        infos[idx] = self._run(sec, sdef, ctx, deferred)
        sections = [infos[i] for i in sorted(infos)]
        hashes = {s.code: s.content_hash for s in sections}
        with stage("parse.rulesets"):
            rulesets = self.selector.build(snap)
        sections += self._absent(sections)
        with stage("parse.meta"):
            meta = self._meta(snap, ctx)
        warnings = [ParseWarning(code=c, section_code=s, detail=d) for c, s, d in ctx.warnings]
        with stage("parse.assemble"):
            return SnapshotDoc(meta=meta, warnings=warnings, manifest_hash=manifest_hash(hashes), sections=sections,
                               rulesets=rulesets, capture=capture_by_table(snap, rulesets), records=ctx.records,
                               deferred=deferred)

    # Section có trong contract (tier != skip) mà file không có -> status absent (không có hash).
    def _absent(self, present: list[SectionInfo]) -> list[SectionInfo]:
        have = {s.code for s in present}
        return [SectionInfo(code=d.code, status="absent", tier=d.tier)
                for d in self.registry.defs if d.tier != "skip" and d.code not in have]

    # Khớp từng section với registry; lạ -> deferred; ghi trạng thái vào ngữ cảnh.
    def _classify(self, snap: RawSnapshot, ctx: SectionContext, deferred: list[Deferred]) -> dict[int, tuple]:
        entries: dict[int, tuple[RawSection, SectionDef]] = {}
        for idx, sec in enumerate(snap.sections):
            sdef = self.registry.match(sec.title)
            if sdef is None:
                deferred.append(Deferred(title=sec.title, file_line=sec.line_start - 1, reason="unknown_section"))
                continue
            entries[idx] = (sec, sdef)
            ctx.sections.setdefault(sdef.code, sec)
            ctx.statuses.setdefault(sdef.code, self.registry.status(sdef, sec))
        return entries

    # Parse một section; lỗi -> parse_error + deferred, không ảnh hưởng section khác.
    def _run(self, sec: RawSection, sdef: SectionDef, ctx: SectionContext, deferred: list[Deferred]) -> SectionInfo:
        status = self.registry.status(sdef, sec)
        info = SectionInfo(code=sdef.code, title=sec.title, status=status, tier=sdef.tier,
                           line_start=sec.line_start, line_end=sec.line_end)
        if sdef.tier == "skip":
            return info
        records, handler = None, handler_for(sdef)
        if handler is not None and status in _OK:
            try:
                records = handler(sdef, ctx, sec)
            except Exception as exc:  # một section lỗi không dừng các section khác
                info.status = ctx.statuses[sdef.code] = "parse_error"
                deferred.append(Deferred(section_code=sdef.code, title=sec.title, file_line=sec.line_start,
                                         reason="parse_error", raw=describe(exc)))
                return info
        if records is not None:
            ctx.records[sdef.code] = records
        info.content_hash = self._hash(sdef, sec, records)
        info.note = self._note(sdef, status, ctx)
        return info

    # tier3 có bản ghi -> hash bản ghi; còn lại hash theo dòng.
    def _hash(self, sdef: SectionDef, sec: RawSection, records) -> str:
        if sdef.tier == "tier3" and isinstance(records, list):
            return self.hasher.hash_records(sdef, records)
        return self.hasher.hash_lines(sdef, sec.lines)

    # Ghi chú keepalived đang chạy nhưng không có cấu hình (D-045).
    def _note(self, sdef: SectionDef, status: str, ctx: SectionContext) -> str | None:
        if sdef.code != "KEEPALIVED_CONFIG":
            return None
        exes = [p["exe"] for p in ctx.records.get("PROCESSES", [])]
        return "keepalived_running_without_config" if host.keepalived_gap(status, exes) else None

    # Độ lệch giờ máy: giờ trong header `# Generated by iptables-save ... on <ngày giờ>` trừ COLLECTED_AT_UTC.
    def _tz(self, ctx: SectionContext) -> timedelta | None:
        collected = next((l.strip() for l in ctx.lines("COLLECTED_AT") if l.strip()), "")
        for code in ("IPTABLES_SAVE", "NF_TABLES_CONTAINER", "IP6TABLES_SAVE"):
            header = next((l for l in ctx.lines(code) if l.startswith("# Generated by")), None)
            if header:
                return host.host_tz_offset(collected, header)
        return None

    # Meta từ header, OS/kernel và COLLECTED_AT; OS rỗng -> lấy từ header `# OS (DCIM)` + cảnh báo.
    def _meta(self, snap: RawSnapshot, ctx: SectionContext) -> Meta:
        h = snap.header
        osk = host.parse_os_kernel(ctx.lines("OS_RELEASE"), ctx.lines("KERNEL"))
        guess = host.os_from_dcim(h.os_dcim) if not osk["os_name"] else None
        if guess:
            osk["os_name"], osk["os_version"] = guess
            ctx.warnings.append(("os_from_header", "OS_RELEASE", h.os_dcim))
        collected = next((l.strip() for l in ctx.lines("COLLECTED_AT") if l.strip()), None)
        return Meta(server_ip=h.ip, dcim_name=h.dcim_name, manager=h.manager, os_dcim=h.os_dcim, status=h.status,
                    error=h.error, collected_at=collected, file_sha256=snap.file_sha256,
                    file_complete=snap.file_complete, **osk)
