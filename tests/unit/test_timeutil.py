from datetime import UTC, datetime, timedelta, timezone

import pytest

from seclog.timeutil import SyslogTimeResolver, YearChoice, parse_timezone, resolve_year

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


def make(year=2025, inferred=True, tz=UTC):
    diags = []
    clock = SyslogTimeResolver("auth.log", tz, YearChoice(year, "test", inferred), NOW, diags.append)
    return clock, diags


def test_basic_utc():
    clock, diags = make()
    assert clock(7, 3, 10, 0, 3) == datetime(2025, 7, 3, 10, 0, 3, tzinfo=UTC)
    assert diags == []


def test_configured_timezone_is_converted_to_utc():
    clock, _ = make(tz=timezone(timedelta(hours=2)))
    assert clock(7, 3, 12, 0, 0) == datetime(2025, 7, 3, 10, 0, 0, tzinfo=UTC)


def test_rollover_december_to_january():
    clock, diags = make(year=2024)
    assert clock(12, 31, 23, 59, 59).year == 2024
    assert clock(1, 1, 0, 0, 1).year == 2025
    assert [d.code for d in diags] == ["YEAR-ROLLOVER"]


def test_future_date_uses_previous_year_only_when_inferred():
    clock, diags = make(year=2026)
    assert clock(12, 20, 0, 0, 0).year == 2025
    assert [d.code for d in diags] == ["YEAR-FUTURE"]
    explicit, diags2 = make(year=2026, inferred=False)
    assert explicit(12, 20, 0, 0, 0).year == 2026
    assert diags2 == []


def test_invalid_date_raises_value_error():
    clock, _ = make(year=2025)
    with pytest.raises(ValueError):
        clock(2, 29, 0, 0, 0)


def test_resolve_year_precedence():
    assert resolve_year(2020, [(2025, "w")], NOW)[0] == YearChoice(2020, "--year", False)
    choice, diags = resolve_year(None, [(2025, "a.log"), (2024, "b.log")], NOW)
    assert (choice.year, choice.origin) == (2025, "from a.log")
    assert [d.code for d in diags] == ["YEAR-CONFLICT"]
    assert resolve_year(None, [], NOW)[0] == YearChoice(2026, "current year", True)


@pytest.mark.parametrize(
    ("text", "offset"),
    [("UTC", timedelta(0)), ("+02:00", timedelta(hours=2)), ("-0530", -timedelta(hours=5, minutes=30))],
)
def test_parse_timezone(text, offset):
    assert parse_timezone(text).utcoffset(None) == offset


def test_parse_timezone_iana_and_errors():
    assert parse_timezone("Europe/Warsaw").utcoffset(datetime(2025, 7, 3)) == timedelta(hours=2)
    for bad in ("Mars/Olympus", "+25:00", ""):
        with pytest.raises(ValueError):
            parse_timezone(bad)
