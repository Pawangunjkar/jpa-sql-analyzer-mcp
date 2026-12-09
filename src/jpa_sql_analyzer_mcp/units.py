"""
Unit-of-work grouping for SQL statements (Session Metrics, explicit markers/MDC,
thread + time gap, and low-confidence adjacency fallback).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from jpa_sql_analyzer_mcp.sqllog import SqlStatement
    from jpa_sql_analyzer_mcp.stats import SessionMetricBlock

_HTTP_REQ_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE)\s+(/\S*)")
_SCENARIO_START_RE = re.compile(r"SCENARIO START\s+(\S+)")


@dataclass(frozen=True)
class UnitMarker:
    line_no: int
    ts: Optional[datetime]
    thread: str
    label: str


@dataclass
class UnitOfWork:
    unit_id: str
    thread: str
    origin: str
    start_ts: Optional[datetime]
    end_ts: Optional[datetime]
    statements: list["SqlStatement"] = field(default_factory=list)
    kinds: dict[str, int] = field(default_factory=dict)
    total_time_ms: Optional[float] = None
    boundary_kind: str = "thread_gap"
    confidence: str = "medium"
    warnings: list[str] = field(default_factory=list)

    @property
    def statement_count(self) -> int:
        return len(self.statements)


@dataclass
class UnitGroupingResult:
    units: list[UnitOfWork]
    boundary_kind: str
    boundary_description: str
    confidence: str
    noise_count: int
    noise_reasons: dict[str, int]


def extract_unit_markers(lines, marker_regex: str = "") -> tuple[list[UnitMarker], list[UnitMarker]]:
    """Return (explicit_markers, hint_origins) from parsed TimestampedLine records."""
    explicit: list[UnitMarker] = []
    hints: list[UnitMarker] = []
    compiled = None
    if marker_regex.strip():
        try:
            compiled = re.compile(marker_regex.strip())
        except re.error:
            compiled = None

    for ln in lines:
        if ln.is_access_log:
            continue
        txt = ln.message or ln.text
        if compiled is not None and compiled.search(ln.text):
            label = txt.strip()
            sm = _SCENARIO_START_RE.search(txt)
            hm = _HTTP_REQ_RE.search(txt)
            if sm:
                label = sm.group(1)
            elif hm:
                label = f"{hm.group(1)} {hm.group(2)}"
            explicit.append(UnitMarker(line_no=ln.line_no, ts=ln.ts, thread=ln.thread, label=label[:80]))
            continue

        sm = _SCENARIO_START_RE.search(txt)
        if sm:
            hints.append(UnitMarker(line_no=ln.line_no, ts=ln.ts, thread=ln.thread, label=sm.group(1)))
            continue
        hm = _HTTP_REQ_RE.search(txt)
        if hm:
            hints.append(UnitMarker(line_no=ln.line_no, ts=ln.ts, thread=ln.thread, label=f"{hm.group(1)} {hm.group(2)}"))

    return explicit, hints


def _pick_origin(stmts: list["SqlStatement"], hints: list[UnitMarker], thread: str) -> str:
    if not stmts:
        return ""
    first_ln = stmts[0].line_no
    last_ln = stmts[-1].line_no
    # Check hints on same thread just before or inside the unit
    labels: list[str] = []
    for h in hints:
        if thread and h.thread and h.thread != thread:
            continue
        if h.line_no <= last_ln and h.line_no >= max(1, first_ln - 5) and h.label not in labels:
            labels.append(h.label)
    if len(labels) == 1:
        return labels[0]
    if labels:
        # One unit spanning several markers (e.g. show-sql with no thread names): do not pretend it is the last one.
        return f"{len(labels)} log markers ({labels[0]} … {labels[-1]})"
    for st in stmts:
        if st.mdc_id:
            return f"mdc:{st.mdc_id}"
        if st.origin:
            return st.origin[:80]
        if st.norm.origin_comment:
            return st.norm.origin_comment[:80]
    return ""


def _finalize_unit(
    idx: int,
    thread: str,
    stmts: list["SqlStatement"],
    origin: str,
    boundary_kind: str,
    confidence: str,
    hints: list[UnitMarker],
    warnings: Optional[list[str]] = None,
) -> UnitOfWork:
    times = [s.duration_ms for s in stmts if s.duration_ms is not None]
    ts_list = [s.ts for s in stmts if s.ts is not None]
    kinds_counter = Counter(s.norm.kind for s in stmts)
    resolved_origin = origin or _pick_origin(stmts, hints, thread)
    return UnitOfWork(
        unit_id=f"U{idx}",
        thread=thread,
        origin=resolved_origin,
        start_ts=min(ts_list) if ts_list else None,
        end_ts=max(ts_list) if ts_list else None,
        statements=stmts,
        kinds=dict(kinds_counter),
        total_time_ms=round(sum(times), 3) if times else None,
        boundary_kind=boundary_kind,
        confidence=confidence,
        warnings=list(warnings or []),
    )


def group_units_of_work(
    statements: list["SqlStatement"],
    *,
    session_metrics: Optional[list["SessionMetricBlock"]] = None,
    explicit_markers: Optional[list[UnitMarker]] = None,
    hint_origins: Optional[list[UnitMarker]] = None,
    unit_gap_ms: int = 1000,
    has_threads: bool = True,
) -> UnitGroupingResult:
    """Group non-noise SQL statements into units of work using the strongest available boundary."""
    noise_reasons: Counter[str] = Counter()
    active: list["SqlStatement"] = []
    for st in statements:
        if st.norm.is_noise:
            noise_reasons[st.norm.noise_reason or "noise"] += 1
        else:
            active.append(st)

    noise_count = sum(noise_reasons.values())
    hints = hint_origins or []
    if not active:
        return UnitGroupingResult(
            units=[],
            boundary_kind="none",
            boundary_description="No application SQL statements found",
            confidence="low",
            noise_count=noise_count,
            noise_reasons=dict(noise_reasons),
        )

    # 1. Session Metrics blocks (strongest boundary when non-empty blocks align with statements)
    metrics_blocks = [b for b in (session_metrics or []) if b.statements_executed > 0]
    if metrics_blocks and has_threads:
        units: list[UnitOfWork] = []
        by_thread: dict[str, list["SqlStatement"]] = {}
        for st in active:
            by_thread.setdefault(st.thread or "main", []).append(st)

        metrics_by_thread: dict[str, list["SessionMetricBlock"]] = {}
        for mb in metrics_blocks:
            metrics_by_thread.setdefault(mb.thread or "main", []).append(mb)

        raw_chunks: list[tuple[int, str, list["SqlStatement"], str]] = []
        for thr, thr_stmts in by_thread.items():
            thr_stmts.sort(key=lambda s: s.line_no)
            mbs = sorted(metrics_by_thread.get(thr, []), key=lambda m: m.line_no)
            if not mbs:
                raw_chunks.append((thr_stmts[0].line_no, thr, thr_stmts, ""))
                continue
            prev_ln = 0
            for mb in mbs:
                chunk = [s for s in thr_stmts if prev_ln < s.line_no <= mb.line_no]
                if chunk:
                    raw_chunks.append((chunk[0].line_no, thr, chunk, ""))
                prev_ln = mb.line_no
            tail = [s for s in thr_stmts if s.line_no > prev_ln]
            if tail:
                raw_chunks.append((tail[0].line_no, thr, tail, ""))

        raw_chunks.sort(key=lambda c: c[0])
        for idx, (_, thr, chunk, org) in enumerate(raw_chunks, 1):
            units.append(_finalize_unit(idx, thr, chunk, org, "session_metrics", "high", hints))

        return UnitGroupingResult(
            units=units,
            boundary_kind="session_metrics",
            boundary_description="Session Metrics blocks per thread",
            confidence="high",
            noise_count=noise_count,
            noise_reasons=dict(noise_reasons),
        )

    # 2a. Explicit markers from JPA_UNIT_MARKER
    markers = explicit_markers or []
    if markers:
        units = []
        by_thread: dict[str, list["SqlStatement"]] = {}
        for st in active:
            by_thread.setdefault(st.thread or "", []).append(st)

        markers_by_thread: dict[str, list[UnitMarker]] = {}
        for mk in markers:
            markers_by_thread.setdefault(mk.thread or "", []).append(mk)

        raw_chunks: list[tuple[int, str, list["SqlStatement"], str]] = []
        for thr, thr_stmts in by_thread.items():
            thr_stmts.sort(key=lambda s: s.line_no)
            mks = sorted(markers_by_thread.get(thr, []) or markers_by_thread.get("", []), key=lambda m: m.line_no)
            if not mks:
                raw_chunks.append((thr_stmts[0].line_no, thr, thr_stmts, ""))
                continue
            for i, mk in enumerate(mks):
                nxt_ln = mks[i + 1].line_no if i + 1 < len(mks) else 10**12
                chunk = [s for s in thr_stmts if mk.line_no <= s.line_no < nxt_ln]
                if chunk:
                    raw_chunks.append((chunk[0].line_no, thr, chunk, mk.label))
            before_first = [s for s in thr_stmts if s.line_no < mks[0].line_no]
            if before_first:
                raw_chunks.append((before_first[0].line_no, thr, before_first, ""))

        raw_chunks.sort(key=lambda c: c[0])
        for idx, (_, thr, chunk, org) in enumerate(raw_chunks, 1):
            units.append(_finalize_unit(idx, thr, chunk, org, "marker", "high", hints))
        return UnitGroupingResult(
            units=units,
            boundary_kind="marker",
            boundary_description="Explicit JPA_UNIT_MARKER log boundaries",
            confidence="high",
            noise_count=noise_count,
            noise_reasons=dict(noise_reasons),
        )

    # 2b. MDC field ([traceId,spanId] or requestId=...)
    if any(s.mdc_id for s in active):
        units = []
        by_mdc: dict[str, list["SqlStatement"]] = {}
        for st in active:
            key = st.mdc_id or f"thread:{st.thread or 'main'}"
            by_mdc.setdefault(key, []).append(st)
        ordered = sorted(by_mdc.items(), key=lambda kv: kv[1][0].line_no)
        for idx, (key, chunk) in enumerate(ordered, 1):
            thr = chunk[0].thread or ""
            org = key if not key.startswith("thread:") else ""
            units.append(_finalize_unit(idx, thr, chunk, org, "mdc", "high", hints))
        return UnitGroupingResult(
            units=units,
            boundary_kind="mdc",
            boundary_description="MDC traceId / requestId grouping",
            confidence="high",
            noise_count=noise_count,
            noise_reasons=dict(noise_reasons),
        )

    # 3. Same thread with time gaps (JPA_UNIT_GAP_MS)
    if has_threads and any(s.thread for s in active):
        units = []
        by_thread: dict[str, list["SqlStatement"]] = {}
        for st in active:
            by_thread.setdefault(st.thread or "main", []).append(st)

        raw_chunks = []
        for thr, thr_stmts in by_thread.items():
            thr_stmts.sort(key=lambda s: s.line_no)
            cur_chunk: list["SqlStatement"] = []
            for st in thr_stmts:
                if not cur_chunk:
                    cur_chunk.append(st)
                    continue
                prev = cur_chunk[-1]
                gap_exceeded = False
                if st.ts is not None and prev.ts is not None:
                    delta_ms = (st.ts - prev.ts).total_seconds() * 1000.0
                    if delta_ms > unit_gap_ms:
                        gap_exceeded = True
                if gap_exceeded:
                    raw_chunks.append((cur_chunk[0].line_no, thr, cur_chunk, ""))
                    cur_chunk = [st]
                else:
                    cur_chunk.append(st)
            if cur_chunk:
                raw_chunks.append((cur_chunk[0].line_no, thr, cur_chunk, ""))

        raw_chunks.sort(key=lambda c: c[0])
        for idx, (_, thr, chunk, org) in enumerate(raw_chunks, 1):
            units.append(_finalize_unit(idx, thr, chunk, org, "thread_gap", "medium", hints))
        return UnitGroupingResult(
            units=units,
            boundary_kind="thread_gap",
            boundary_description=f"Same thread within {unit_gap_ms} ms gap",
            confidence="medium",
            noise_count=noise_count,
            noise_reasons=dict(noise_reasons),
        )

    # 4. Adjacency only (show-sql / no threads) -> low confidence
    # If timestamps exist on some statements, split by gap; otherwise one unit
    chunks: list[list["SqlStatement"]] = []
    cur: list["SqlStatement"] = []
    for st in active:
        if cur and st.ts is not None and cur[-1].ts is not None:
            if (st.ts - cur[-1].ts).total_seconds() * 1000.0 > unit_gap_ms:
                chunks.append(cur)
                cur = [st]
                continue
        cur.append(st)
    if cur:
        chunks.append(cur)

    units = [
        _finalize_unit(
            idx,
            "",
            chunk,
            "",
            "adjacency",
            "low",
            hints,
            warnings=["No thread or session boundary in log (adjacency only, low confidence)"],
        )
        for idx, chunk in enumerate(chunks, 1)
    ]
    return UnitGroupingResult(
        units=units,
        boundary_kind="adjacency",
        boundary_description="Adjacency only (no thread names or timestamps; low confidence)",
        confidence="low",
        noise_count=noise_count,
        noise_reasons=dict(noise_reasons),
    )
