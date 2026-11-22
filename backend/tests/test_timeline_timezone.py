from zoneinfo import ZoneInfoNotFoundError

from backend.services.timeline import timezone
from backend.services.timeline.timezone import canonical_timezone


def test_legacy_browser_timezone_alias_is_canonicalized():
    assert canonical_timezone("Asia/Calcutta") == "Asia/Kolkata"


def test_alias_is_mapped_before_zone_file_validation(monkeypatch):
    monkeypatch.setattr(
        timezone, "_timezone_aliases", lambda: {"Legacy/Browser": "UTC"}
    )

    def zone_info(value: str):
        if value == "Legacy/Browser":
            raise ZoneInfoNotFoundError(value)
        assert value == "UTC"
        return object()

    monkeypatch.setattr(timezone, "ZoneInfo", zone_info)

    assert canonical_timezone("Legacy/Browser") == "UTC"


def test_utc_has_one_key_whatever_the_host_link_table_says(monkeypatch):
    for table in ({}, {"UTC": "Etc/UTC", "Etc/UCT": "Etc/UTC", "Zulu": "Etc/UTC"}):
        monkeypatch.setattr(timezone, "_timezone_aliases", lambda table=table: table)
        assert canonical_timezone("UTC") == "UTC"
        assert canonical_timezone("Etc/UTC") == "UTC"
    assert canonical_timezone("Zulu") == "UTC"
