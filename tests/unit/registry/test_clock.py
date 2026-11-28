from datetime import datetime, timedelta, timezone

from volatility3.plugins.windows.wifi.registry import clock

UTC = datetime(2026, 11, 28, 18, 37, 31, tzinfo=timezone.utc)


def test_offset_rounds_to_quarter_hours():
    assert clock.utc_offset(datetime(2026, 11, 28, 10, 37, 29), UTC) == timedelta(hours=-8)
    assert clock.utc_offset(datetime(2026, 11, 29, 0, 7, 31), UTC) == timedelta(hours=5, minutes=30)


def test_offset_rejects_impossible_zones():
    assert clock.utc_offset(datetime(2026, 11, 30, 10, 0, 0), UTC) is None


def test_to_utc():
    assert clock.to_utc(datetime(2026, 11, 28, 10, 37, 31), timedelta(hours=-8)) == UTC


def test_to_utc_keeps_local_time_without_offset():
    local = datetime(2026, 11, 28, 10, 37, 31)
    assert clock.to_utc(local, None) is local
