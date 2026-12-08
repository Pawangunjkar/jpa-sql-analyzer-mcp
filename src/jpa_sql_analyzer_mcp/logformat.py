"""
Multi-format Java log line parser: timestamps, log levels, thread names, logger names,
MDC context fields, continuation lines, and time-window filtering.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Ported from java-incident-triage-mcp.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# 1. Tomcat JULI: 07-Dec-2026 10:15:30.123
_TS_TOMCAT_RE = re.compile(
    r"^(\d{2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?"
)

# 2. WebLogic .log / .out: ####<Dec 7, 2026 10:15:30,123 AM IST> or <Dec 7, 2026, 10:15:30,123 AM IST>
_TS_WEBLOGIC_RE = re.compile(
    r"^(?:####)?<([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?(?:\s+(AM|PM))?(?:\s+[A-Za-z0-9_+-]+)?>"
)

# 3/4. WebSphere SystemOut / Liberty messages.log: [12/7/26 10:15:30:123 IST] or [12/7/26, 10:15:30:123 IST]
_TS_WAS_RE = re.compile(
    r"^\[(\d{1,2})/(\d{1,2})/(\d{2,4}),?\s+(\d{1,2}):(\d{2}):(\d{2})[:.](\d{1,3})(?:\s+[A-Za-z0-9_+-]+)?\]"
)

# 5/6. ISO & space-separated (Spring Boot, Logback, Log4j2, JBoss):
# 2026-12-07T10:15:30.123+05:30 or 2026-12-07 10:15:30,123
_TS_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?(Z|[+-]\d{2}:?\d{2})?"
)

# 7. Log4j2 time-only default pattern: 10:15:30.123 [main] ERROR ...
_TS_TIMEONLY_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?\s+\[")

# PostgreSQL log prefix: 2026-12-08 10:15:30.123 UTC [1234]
_TS_PG_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?\s+([A-Z]{2,5})\s+\["
)

# Tomcat access-log pattern (ignored)
_ACCESS_LOG_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]\s+"[A-Z]+\s+'
)

# Spring Boot standard line structure after timestamp:
# <LEVEL> <PID?> --- [<app?>] [<thread>] <logger> : <message>
# Also handles classic Logback/Log4j2: <LEVEL> [<thread>] <logger> - <message>
_LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\b")
_THREAD_BRACKET_RE = re.compile(r"\[([A-Za-z0-9_.$/: -]{1,80})\]")
_SPRING_BOOT_HEAD_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+"
    r"(?P<pid>\d+)\s+---\s+"
    r"(?:\[(?P<app>[^\]]*)\]\s+)?"
    r"\[(?P<thread>[^\]]+)\]\s+"
    r"(?:\[(?P<mdc>[^\]]+)\]\s+)?"
    r"(?P<logger>\S+)\s+:\s*(?P<msg>.*)$"
)
_LOGBACK_HEAD_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?|"
    r"\d{2}:\d{2}:\d{2}(?:[.,]\d{1,3})?)\s+"
    r"(?:\[(?P<thread>[^\]]+)\]\s+)?(?P<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+"
    r"(?:\[(?P<thread2>[^\]]+)\]\s+)?(?P<logger>[A-Za-z0-9_.$]+)\s+[:-]\s*(?P<msg>.*)$"
)

# MDC patterns: [traceId,spanId] (Micrometer/Sleuth) or requestId=abc123
_MDC_TRACE_RE = re.compile(r"\[([0-9a-fA-F]{16,32}),([0-9a-fA-F]{16})\]")
_MDC_REQ_RE = re.compile(r"\b(?:requestId|reqId|traceId|correlationId)=([A-Za-z0-9._-]+)")

_REL_DURATION_RE = re.compile(r"^(\d+)([smhd])$", re.IGNORECASE)


def parse_tz_offset(raw: str) -> timezone:
    """Parse `+0530` or `-04:00` into a datetime.timezone, defaulting to UTC."""
    m = re.search(r"([+-])(\d{2}):?(\d{2})", raw or "")
    if not m:
        return timezone.utc
    sign = 1 if m.group(1) == "+" else -1
    return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def parse_log_timestamp(
    line: str,
    default_tz: timezone = timezone.utc,
    fallback_date: Optional[datetime] = None,
) -> Optional[datetime]:
    """Parse a timestamp from supported Java application-server / logging formats."""
    if not line or _ACCESS_LOG_RE.match(line):
        return None

    m = _TS_ISO_RE.match(line)
    if m:
        yr, mo, dy, hr, mn, sc = (int(m.group(i)) for i in range(1, 7))
        frac = m.group(7) or "0"
        us = int(frac.ljust(6, "0")[:6])
        tz_raw = m.group(8)
        if tz_raw == "Z":
            tz = timezone.utc
        elif tz_raw:
            tz = parse_tz_offset(tz_raw)
        else:
            tz = default_tz
        try:
            return datetime(yr, mo, dy, hr, mn, sc, us, tzinfo=tz)
        except ValueError:
            return None

    m = _TS_TOMCAT_RE.match(line)
    if m:
        dy = int(m.group(1))
        mo = _MONTHS.get(m.group(2).title(), 0)
        yr = int(m.group(3))
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        if mo:
            try:
                return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
            except ValueError:
                return None

    m = _TS_WEBLOGIC_RE.match(line)
    if m:
        mo = _MONTHS.get(m.group(1).title(), 0)
        dy, yr = int(m.group(2)), int(m.group(3))
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        ampm = (m.group(8) or "").upper()
        if ampm == "PM" and hr < 12:
            hr += 12
        elif ampm == "AM" and hr == 12:
            hr = 0
        if mo:
            try:
                return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
            except ValueError:
                return None

    m = _TS_WAS_RE.match(line)
    if m:
        mo, dy, yr_raw = int(m.group(1)), int(m.group(2)), int(m.group(3))
        yr = 2000 + yr_raw if yr_raw < 100 else yr_raw
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        try:
            return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
        except ValueError:
            return None

    m = _TS_TIMEONLY_RE.match(line)
    if m:
        base = fallback_date or datetime(2026, 1, 1, tzinfo=default_tz)
        hr, mn, sc = int(m.group(1)), int(m.group(2)), int(m.group(3))
        ms = int((m.group(4) or "0").ljust(3, "0")[:3])
        try:
            return datetime(base.year, base.month, base.day, hr, mn, sc, ms * 1000, tzinfo=base.tzinfo or default_tz)
        except ValueError:
            return None

    return None


@dataclass
class TimestampedLine:
    line_no: int
    text: str
    ts: Optional[datetime]
    thread: str = ""
    level: str = ""
    logger: str = ""
    message: str = ""
    mdc_id: str = ""
    is_continuation: bool = False
    is_access_log: bool = False


def _extract_thread_name(line: str) -> str:
    matches = _THREAD_BRACKET_RE.findall(line)
    for candidate in matches:
        c = candidate.strip()
        # Avoid capturing WebSphere timestamp brackets or Micrometer [app,trace,span]
        if re.match(r"^\d{1,2}/\d{1,2}/\d{2,4}", c):
            continue
        if re.match(r"^[0-9a-fA-F]{16,32},[0-9a-fA-F]{16}$", c):
            continue
        return c
    return ""


def _extract_mdc_id(line: str) -> str:
    m = _MDC_TRACE_RE.search(line)
    if m:
        return m.group(1)
    m2 = _MDC_REQ_RE.search(line)
    if m2:
        return m2.group(1)
    return ""


def _extract_fields_from_line(raw_line: str) -> tuple[str, str, str, str, str]:
    """Return (level, thread, logger, message, mdc_id) from a timestamped log header line."""
    m = _SPRING_BOOT_HEAD_RE.match(raw_line)
    if m:
        thr = (m.group("thread") or "").strip()
        app_or_mdc = (m.group("app") or "").strip()
        mdc = (m.group("mdc") or "").strip() or _extract_mdc_id(f"[{app_or_mdc}] {raw_line}")
        return (
            m.group("level"),
            thr,
            m.group("logger").strip(),
            m.group("msg"),
            mdc,
        )

    m2 = _LOGBACK_HEAD_RE.match(raw_line)
    if m2:
        thr = (m2.group("thread") or m2.group("thread2") or "").strip() or _extract_thread_name(raw_line)
        return (
            m2.group("level"),
            thr,
            m2.group("logger").strip(),
            m2.group("msg"),
            _extract_mdc_id(raw_line),
        )

    lvl_m = _LEVEL_RE.search(raw_line)
    level = lvl_m.group(1) if lvl_m else ""
    thr = _extract_thread_name(raw_line)
    mdc = _extract_mdc_id(raw_line)
    return level, thr, "", raw_line, mdc


def parse_log_lines(raw: str, default_tz: timezone = timezone.utc) -> list[TimestampedLine]:
    """Parse log lines across supported text and JSON-lines formats with timestamp & thread inheritance."""
    out: list[TimestampedLine] = []
    last_ts: Optional[datetime] = None
    last_date: Optional[datetime] = None
    last_thread: str = ""
    last_logger: str = ""
    last_level: str = ""
    last_mdc: str = ""
    line_no = 0

    for raw_line in raw.splitlines():
        line_no += 1
        stripped = raw_line.strip()

        if _ACCESS_LOG_RE.match(stripped):
            out.append(TimestampedLine(line_no=line_no, text=raw_line, ts=last_ts, is_access_log=True))
            continue

        # JSON line (Logstash / ECS)
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
            except ValueError:
                obj = None
            if isinstance(obj, dict) and any(k in obj for k in ("@timestamp", "timestamp", "time", "message")):
                ts_val = str(obj.get("@timestamp") or obj.get("timestamp") or obj.get("time") or "")
                ts = parse_log_timestamp(ts_val, default_tz=default_tz, fallback_date=last_date)
                if ts is not None:
                    last_ts = ts
                    last_date = ts
                lvl = str(
                    obj.get("level")
                    or obj.get("log.level")
                    or (obj.get("log", {}).get("level") if isinstance(obj.get("log"), dict) else "")
                    or "INFO"
                )
                thr = str(
                    obj.get("thread")
                    or obj.get("thread_name")
                    or (obj.get("process", {}).get("thread", {}).get("name") if isinstance(obj.get("process"), dict) else "")
                    or ""
                )
                logger = str(obj.get("logger_name") or obj.get("logger") or "")
                msg = str(obj.get("message") or "")
                mdc = str(obj.get("traceId") or obj.get("requestId") or "")
                head_txt = f"{ts_val} {lvl} [{thr or 'json'}] {logger} : {msg}".strip()
                last_thread = thr
                last_logger = logger
                last_level = lvl
                last_mdc = mdc
                out.append(
                    TimestampedLine(
                        line_no=line_no,
                        text=head_txt,
                        ts=last_ts,
                        thread=thr,
                        level=lvl,
                        logger=logger,
                        message=msg,
                        mdc_id=mdc,
                        is_continuation=False,
                    )
                )
                continue

        ts = parse_log_timestamp(raw_line, default_tz=default_tz, fallback_date=last_date)
        if ts is not None:
            last_ts = ts
            if not _TS_TIMEONLY_RE.match(raw_line):
                last_date = ts
            lvl, thr, logger, msg, mdc = _extract_fields_from_line(raw_line)
            last_thread = thr
            last_logger = logger
            last_level = lvl
            last_mdc = mdc
            out.append(
                TimestampedLine(
                    line_no=line_no,
                    text=raw_line,
                    ts=last_ts,
                    thread=thr,
                    level=lvl,
                    logger=logger,
                    message=msg,
                    mdc_id=mdc,
                    is_continuation=False,
                )
            )
        else:
            # Untimestamped line: could be a continuation line (e.g. format_sql) OR a plain show-sql line
            is_cont = not stripped.startswith("Hibernate:")
            out.append(
                TimestampedLine(
                    line_no=line_no,
                    text=raw_line,
                    ts=last_ts,
                    thread=last_thread if is_cont else "",
                    level=last_level if is_cont else "",
                    logger=last_logger if is_cont else "",
                    message=raw_line,
                    mdc_id=last_mdc if is_cont else "",
                    is_continuation=is_cont,
                )
            )

    return out


def parse_time_bound(spec: str, anchor: Optional[datetime], default_tz: timezone = timezone.utc) -> Optional[datetime]:
    """Parse ISO timestamp or relative duration ('30m', '2h', '1d') relative to `anchor`."""
    cleaned = (spec or "").strip()
    if not cleaned:
        return None
    rm = _REL_DURATION_RE.match(cleaned)
    if rm:
        val = int(rm.group(1))
        unit = rm.group(2).lower()
        delta = {
            "s": timedelta(seconds=val),
            "m": timedelta(minutes=val),
            "h": timedelta(hours=val),
            "d": timedelta(days=val),
        }[unit]
        base = anchor or datetime.now(tz=default_tz)
        return base - delta

    ts = parse_log_timestamp(cleaned, default_tz=default_tz)
    if ts is not None:
        return ts
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=default_tz)
        return dt
    except ValueError:
        return None


def filter_log_window(
    lines: list[TimestampedLine],
    since: str = "",
    until: str = "",
) -> tuple[list[TimestampedLine], Optional[datetime], Optional[datetime]]:
    """Filter parsed lines by `since` and `until` measured against the newest log timestamp."""
    dated = [item.ts for item in lines if item.ts is not None and not item.is_access_log]
    newest = max(dated) if dated else None
    default_tz = newest.tzinfo if newest and newest.tzinfo else timezone.utc

    since_dt = parse_time_bound(since, newest, default_tz=default_tz) if since.strip() else None
    until_dt = parse_time_bound(until, newest, default_tz=default_tz) if until.strip() else None

    if since_dt is None and until_dt is None:
        return [l for l in lines if not l.is_access_log], min(dated) if dated else None, newest

    filtered: list[TimestampedLine] = []
    for item in lines:
        if item.is_access_log or item.ts is None:
            continue
        if since_dt is not None and item.ts < since_dt:
            continue
        if until_dt is not None and item.ts > until_dt:
            continue
        filtered.append(item)

    f_dates = [item.ts for item in filtered if item.ts is not None]
    return filtered, (min(f_dates) if f_dates else None), (max(f_dates) if f_dates else None)
