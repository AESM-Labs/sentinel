"""The notifier telling you when capture stops sending packets, and when it's back."""

import datetime as dt
import json

import pytest

from notifier import capture_watch, config, messages
from notifier.capture_watch import CaptureWatch, packet_age

T0 = dt.datetime(2026, 12, 18, 12, 0, tzinfo=dt.timezone.utc)
ON = config.Settings(enabled=True, channels={"ntfy": {}})


class FakeRedis:
    def __init__(self):
        self.values = {}
        self.stream = []

    def get(self, key):
        return self.values.get(key)

    def set(self, key, value):
        self.values[key] = value

    def xrevrange(self, name, count):
        return self.stream[-1:][::-1]


class Run:
    """A CaptureWatch and what it has queued, checked at given minutes past T0."""

    def __init__(self, r=None, settings=ON):
        self.r = r or FakeRedis()
        self.watch = CaptureWatch(self.r)
        self.settings = settings
        self.sent = []

    def at(self, minute, age_seconds, quiet=False):
        now = T0 + dt.timedelta(minutes=minute)
        self.watch.check(now, age_seconds, self.settings, quiet, self.sent.append)
        return [m["title"] for m in self.sent]


def test_tells_you_once_when_capture_stops_and_again_when_it_is_back():
    run = Run()
    assert run.at(0, 1) == []                      # working
    assert run.at(9, 9 * 60) == []                 # quiet, but not for long enough
    assert run.at(10, 10 * 60) == ["Capture stopped"]
    assert run.at(30, 30 * 60) == ["Capture stopped"]  # not again
    assert run.at(40, 2) == ["Capture stopped", "Capture is back"]
    assert "40 minutes" in run.sent[-1]["body"]
    assert run.at(41, 1) == ["Capture stopped", "Capture is back"]


def test_the_message_says_when_the_last_packet_arrived():
    run = Run(settings=config.Settings(enabled=True, channels={"ntfy": {}}, zone=__import__("zoneinfo").ZoneInfo("Africa/Johannesburg")))
    run.at(0, 1)
    run.at(25, 25 * 60)  # last packet at 12:00 UTC, 14:00 in Johannesburg
    stopped = run.sent[0]
    assert stopped["severity"] == "high" and "since 14:00 (18 Dec)" in stopped["body"]


def test_silent_where_capture_has_never_run():
    run = Run()
    assert run.at(0, None) == []
    assert run.at(600, None) == []


def test_an_empty_stream_after_capture_ran_counts_as_stopped():
    run = Run()
    run.at(0, 1)
    assert run.at(5, None) == ["Capture stopped"]


def test_a_restarted_notifier_neither_forgets_nor_repeats():
    r = FakeRedis()
    first = Run(r)
    first.at(0, 1)
    first.at(10, 600)
    assert [m["title"] for m in first.sent] == ["Capture stopped"]

    second = Run(r)  # the notifier restarted during the outage
    assert second.at(20, 1200) == []
    assert second.at(21, 1) == ["Capture is back"]


def test_notifications_off_sends_nothing_but_says_so_once_they_are_on():
    r = FakeRedis()
    off = Run(r, settings=config.Settings(enabled=False, channels={"ntfy": {}}))
    off.at(0, 1)
    assert off.at(15, 900) == []
    on = Run(r)
    assert on.at(16, 960) == ["Capture stopped"]


def test_quiet_hours_hold_it_unless_high_alerts_get_through():
    held = config.Settings(enabled=True, channels={"ntfy": {}},
                           quiet=config.QuietHours(dt.time(22), dt.time(7), let_high_through=False))
    run = Run(settings=held)
    run.at(0, 1)
    assert run.at(10, 600, quiet=True) == []
    assert run.at(11, 660, quiet=False) == ["Capture stopped"]

    through = config.Settings(enabled=True, channels={"ntfy": {}},
                              quiet=config.QuietHours(dt.time(22), dt.time(7), let_high_through=True))
    run = Run(settings=through)
    run.at(0, 1)
    assert run.at(10, 600, quiet=True) == ["Capture stopped"]
    # "Back" is low severity: it waits for quiet hours to end.
    assert run.at(20, 1, quiet=True) == ["Capture stopped"]
    assert run.at(21, 1, quiet=False) == ["Capture stopped", "Capture is back"]


def test_back_before_anyone_was_told_sends_nothing():
    held = config.Settings(enabled=True, channels={"ntfy": {}},
                           quiet=config.QuietHours(dt.time(22), dt.time(7), let_high_through=False))
    run = Run(settings=held)
    run.at(0, 1)
    run.at(10, 600, quiet=True)
    assert run.at(12, 1, quiet=True) == []
    assert run.at(13, 1, quiet=False) == []
    assert json.loads(run.r.values[capture_watch.STATE_KEY])["down_since"] is None


def test_zero_turns_it_off():
    run = Run(settings=config.Settings(enabled=True, channels={"ntfy": {}}, capture_silent_minutes=0))
    run.at(0, 1)
    assert run.at(600, 36000) == []


def test_packet_age_comes_from_the_newest_stream_entry():
    r = FakeRedis()
    assert packet_age(r, 1000.0) is None
    r.stream = [(b"990000-0", {}), (b"995500-3", {})]
    assert packet_age(r, 1000.0) == pytest.approx(4.5)


def test_the_setting_is_read_and_checked(tmp_path):
    path = tmp_path / "n.toml"
    path.write_text("[notifications]\ncapture_silent_minutes = 30\n")
    assert config.load(str(path), env={}).capture_silent_minutes == 30
    path.write_text("[notifications]\ncapture_silent_minutes = -1\n")
    with pytest.raises(config.ConfigError, match="capture_silent_minutes"):
        config.load(str(path), env={})
    assert config.load(str(tmp_path / "missing.toml"), env={}).capture_silent_minutes == 10


def test_messages_read_well():
    back = messages.capture_back(3 * 3600, "")
    assert "3.0 hours" in back["body"] and back["severity"] == "low"
