from datetime import datetime, timedelta, timezone
from typing import Optional

STEP = timedelta(minutes=15)
LIMIT = timedelta(hours=14)


def utc_offset(local: Optional[datetime], utc: Optional[datetime]) -> Optional[timedelta]:
    if local is None or utc is None:
        return None
    offset = round((local - utc.replace(tzinfo=None)) / STEP) * STEP
    return offset if abs(offset) <= LIMIT else None


def to_utc(local: Optional[datetime], offset: Optional[timedelta]) -> Optional[datetime]:
    if local is None or offset is None:
        return local
    return (local - offset).replace(tzinfo=timezone.utc)
