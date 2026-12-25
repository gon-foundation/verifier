"""The one timestamp format of GEVP, used by the kernel and the registry."""

from __future__ import annotations

from typing import Any, Optional


def parse_utc_timestamp(ts: Any) -> Optional[int]:
    """Seconds since 1970-01-01 for exactly 'YYYY-MM-DDTHH:MM:SSZ', else None.
    Deliberately strict and hand-rolled so the Rust port matches exactly."""
    if not isinstance(ts, str) or len(ts) != 20:
        return None
    if (ts[4], ts[7], ts[10], ts[13], ts[16], ts[19]) != ("-", "-", "T", ":", ":", "Z"):
        return None
    digits = ts[0:4] + ts[5:7] + ts[8:10] + ts[11:13] + ts[14:16] + ts[17:19]
    if any(c not in "0123456789" for c in digits):
        return None
    y, mo, d = int(ts[0:4]), int(ts[5:7]), int(ts[8:10])
    h, mi, s = int(ts[11:13]), int(ts[14:16]), int(ts[17:19])
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    month_days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not (1 <= mo <= 12 and 1 <= d <= month_days[mo - 1] and h <= 23 and mi <= 59 and s <= 59):
        return None
    # days_from_civil (H. Hinnant); y >= 0 here, so // and Rust's / agree.
    yy = y - 1 if mo <= 2 else y
    era = (yy if yy >= 0 else yy - 399) // 400
    yoe = yy - era * 400
    doy = (153 * (mo - 3 if mo > 2 else mo + 9) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    return days * 86400 + h * 3600 + mi * 60 + s
