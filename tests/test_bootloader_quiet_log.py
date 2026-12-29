"""The vault's log says a repeated line once and then with a count, and callers that come together wait their turn."""

from __future__ import annotations

import logging
import re
import socket
import threading
from http import HTTPStatus
from pathlib import Path

import pytest

from recto.bootloader.server import ROUTINE_LOG_SECONDS, BootloaderHandler, RoutineLog
from tests.test_bootloader_signed_polls import _http, _signed_headers, _spawn

LANE = "recto.bootloader.signed_polls"
PENDING = "/v0.4/pending"


class Interval:
    """The log's clock and its one timer, run by the test."""

    def __init__(self) -> None:
        self.now = 100.0
        self.out: list[tuple[float, object]] = []

    def clock(self) -> float:
        return self.now

    def timer(self, wait, ends):
        class One:
            daemon = False

            def start(one) -> None:
                assert one.daemon, "a timer must never hold the process"
                self.out.append((self.now + wait, ends))
        return One()

    def end(self, seconds: float = 300.0) -> None:
        """The clock goes on, and each timer that falls due runs at its time."""
        until = self.now + seconds
        while self.out and self.out[0][0] <= until:
            self.now, ends = self.out.pop(0)
            ends()
        self.now = until


@pytest.fixture
def interval() -> Interval:
    return Interval()


def _log(interval):
    said: list[tuple[str, int, bool]] = []
    log = RoutineLog(300.0, interval.timer, interval.clock)
    return log, said, lambda what, kind="k": log.note(what, kind, lambda n, last: said.append((what, n, bool(last))))


def test_the_first_is_written_at_once_and_the_rest_with_a_count(interval) -> None:
    _, said, ask = _log(interval)
    for _ in range(100):
        ask("a")
    assert said == [("a", 1, False)]
    interval.end()
    assert said == [("a", 1, False), ("a", 99, True)]


def test_a_phone_that_goes_quiet_leaves_its_last_count_and_is_then_a_first_again(interval) -> None:
    _, said, ask = _log(interval)
    ask("a"), ask("a"), ask("a")
    interval.end()          # it stopped asking: its count is written all the same
    interval.end()          # and nothing more is, with nothing asked
    assert said == [("a", 1, False), ("a", 2, True)]
    ask("a")
    assert said[-1] == ("a", 1, False)


def test_a_phone_that_goes_on_is_one_line_an_interval(interval) -> None:
    _, said, ask = _log(interval)
    ask("a")
    for _ in range(3):
        ask("a"), ask("a")
        interval.end()
    assert said == [("a", 1, False)] + [("a", 2, True)] * 3


def test_a_changed_verdict_is_written_at_once_after_the_count_before_it(interval) -> None:
    log, said, ask = _log(interval)
    ask("a", "valid"), ask("a", "valid"), ask("a", "unsigned")
    assert said == [("a", 1, False), ("a", 1, True), ("a", 1, False)]
    ask("a", "unsigned")
    log.forget("a")
    ask("a", "unsigned")
    assert said[3:] == [("a", 1, True), ("a", 1, False)]


def test_what_is_counted_is_bounded_and_past_it_every_line_is_written(interval) -> None:
    log, said, ask = _log(interval)
    for i in range(RoutineLog._MOST + 50):
        ask(i)
    assert len(log._said) == RoutineLog._MOST
    ask("late"), ask("late")
    assert said[-2:] == [("late", 1, False)] * 2


def test_there_is_one_timer_however_many_phones(interval) -> None:
    _, said, ask = _log(interval)
    for i in range(500):
        ask(i), ask(i)
        interval.now += 0.1
    assert len(interval.out) == 1
    interval.end(400)
    assert len(interval.out) == 1
    assert sorted(what for what, n, counted in said if counted) == list(range(500))


def test_no_thread_to_wait_in_writes_every_line(interval) -> None:
    class Refused:
        def __init__(self, wait, ends) -> None:
            pass

        def start(self) -> None:
            raise RuntimeError("can't start new thread")

    said: list[int] = []
    log = RoutineLog(300.0, Refused, interval.clock)
    for _ in range(3):
        log.note("a", "k", lambda n, last: said.append(n))
    assert said == [1, 1, 1]


def test_the_interval_is_five_minutes_and_a_real_timer_writes_the_count() -> None:
    assert ROUTINE_LOG_SECONDS == 300.0
    written = threading.Event()
    log = RoutineLog(0.01)
    for _ in range(3):
        log.note("a", "k", lambda n, last: written.set() if (n, bool(last)) == (2, True) else None)
    assert written.wait(10)


@pytest.fixture
def advisory(tmp_path: Path, interval):
    ctx = _spawn(tmp_path, "advisory")
    BootloaderHandler.config.routine_log = RoutineLog(300.0, interval.timer, interval.clock)
    yield ctx
    ctx["server"].shutdown()
    ctx["server"].server_close()


def _verdicts(caplog, verdict: str) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == LANE and f"verdict={verdict} " in r.getMessage()]


def test_a_phone_that_polls_is_one_line_then_one_with_its_count_and_last_time(advisory, interval, caplog, capsys) -> None:
    phone = advisory["phone"].phone_id
    url = f"{advisory['base_url']}{PENDING}?phone_id={phone}"
    capsys.readouterr()
    with caplog.at_level(logging.INFO, logger=LANE):
        for _ in range(8):
            assert _http(url, headers=_signed_headers(advisory, PENDING))[0] == 200
        first = f"poll verdict=signed-valid mode=advisory path={PENDING} phone_id={phone}"
        assert _verdicts(caplog, "signed-valid") == [first]
        assert capsys.readouterr().out.splitlines() == [f"[bootloader] GET {PENDING}?phone_id=***"]
        interval.end()
        stamp = r" \(7 more, the last at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\)"
        assert re.fullmatch(re.escape(first) + stamp, _verdicts(caplog, "signed-valid")[1])
        out = capsys.readouterr().out.splitlines()
        assert len(out) == 1 and re.fullmatch(re.escape(f"[bootloader] GET {PENDING}?phone_id=***") + stamp, out[0])


def test_a_bad_signature_is_written_every_time_and_the_next_good_one_at_once(advisory, caplog) -> None:
    url = f"{advisory['base_url']}{PENDING}?phone_id={advisory['phone'].phone_id}"
    with caplog.at_level(logging.INFO, logger=LANE):
        for sig in (None, "AAAA", "AAAA", "AAAA", None):
            _http(url, headers=_signed_headers(advisory, PENDING, sig=sig))
    assert len(_verdicts(caplog, "signed-invalid")) == 3
    assert len(_verdicts(caplog, "signed-valid")) == 2


def test_a_refused_read_is_written_with_its_status_and_names_no_one(advisory, capsys) -> None:
    capsys.readouterr()
    for _ in range(3):
        assert _http(f"{advisory['base_url']}{PENDING}?phone_id=someone-else")[0] >= 400
    out = capsys.readouterr().out
    assert len(re.findall(rf"GET {PENDING} answered 4\d\d", out)) == 3
    assert "someone-else" not in out


def test_an_answer_no_one_took_is_not_written_as_one(advisory, capsys) -> None:
    class Gone:
        def write(self, _data) -> None:
            raise BrokenPipeError

    handler = BootloaderHandler.__new__(BootloaderHandler)
    handler.command, handler.path, handler.wfile = "GET", PENDING, Gone()
    handler.request_version, handler.requestline, handler.close_connection = "HTTP/1.0", "", True
    capsys.readouterr()
    with pytest.raises(BrokenPipeError):
        handler._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal_error"})
    assert "answered" not in capsys.readouterr().out


def test_another_read_is_written_each_time(advisory, capsys) -> None:
    capsys.readouterr()
    for _ in range(3):
        _http(f"{advisory['base_url']}/v0.4/registration_challenge?code=123456")
    out = capsys.readouterr().out
    assert out.count("[bootloader] GET /v0.4/registration_challenge?code=***") == 3


def test_callers_that_come_together_wait_and_are_answered(tmp_path: Path) -> None:
    """A hundred connect while the server takes none, as in a burst; the library's own line holds five."""
    ctx = _spawn(tmp_path, "advisory")
    server = ctx["server"]
    server.shutdown()
    waiting: list[socket.socket] = []
    try:
        for _ in range(100):
            waiting.append(socket.create_connection(server.server_address[:2], timeout=2))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for s in waiting:
            s.settimeout(10)
            s.sendall(b"GET /v0.4/health HTTP/1.0\r\n\r\n")
        assert all(b" 200 " in s.recv(64) for s in waiting)
    finally:
        for s in waiting:
            s.close()
        server.shutdown()
        server.server_close()
