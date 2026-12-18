"""The ctypes libpcap reader that capture uses on Windows (and anywhere with SENTINEL_PCAP=ctypes).

It reads a saved capture file here, which goes through the same calls and the
same packet header layout as a live interface, without needing root.
"""

import pytest
from scapy.all import IP, TCP, UDP, Ether, wrpcap

from capture_service import pcap
from capture_service.frames import parse_frame


def _libpcap_available() -> bool:
    try:
        pcap._load()
    except pcap.PcapError:
        return False
    return True


needs_libpcap = pytest.mark.skipif(not _libpcap_available(), reason="no libpcap or Npcap on this machine")

PACKETS = [
    (1_700_000_000.123456, Ether() / IP(src="192.168.1.10", dst="1.1.1.1") / TCP(sport=50000, dport=443, flags="S")),
    (1_700_000_001.000001, Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=50001, dport=53)),
]


@pytest.fixture
def capture_file(tmp_path):
    pkts = []
    for ts, pkt in PACKETS:
        pkt.time = ts
        pkts.append(pkt)
    path = tmp_path / "two.pcap"
    wrpcap(str(path), pkts)
    return str(path)


@needs_libpcap
def test_reads_packets_with_their_times_lengths_and_bytes(capture_file):
    reader = pcap.CtypesReader.from_file(capture_file)
    assert reader.datalink() == pcap.DLT_EN10MB

    for ts, pkt in PACKETS:
        header, data = reader.next()
        sec, usec = header.getts()
        assert (sec, usec) == (int(ts), round((ts - int(ts)) * 1e6))
        assert header.getlen() == len(pkt) == len(data)
        assert data == bytes(pkt)

    with pytest.raises(EOFError):
        reader.next()
    reader.close()


@needs_libpcap
def test_what_it_reads_parses_like_a_live_packet(capture_file):
    reader = pcap.CtypesReader.from_file(capture_file)
    header, data = reader.next()
    sec, usec = header.getts()
    entry = parse_frame(data, sec + usec / 1e6, header.getlen())
    assert entry["src_ip"] == "192.168.1.10" and entry["dst_ip"] == "1.1.1.1"
    assert entry["dst_port"] == "443" and entry["flags"] == "S"


@needs_libpcap
def test_lists_interfaces(monkeypatch):
    monkeypatch.setenv("SENTINEL_PCAP", "ctypes")
    names = pcap.findalldevs()
    assert names and all(isinstance(n, str) and n for n in names)


@needs_libpcap
def test_a_missing_interface_is_a_clear_error(monkeypatch):
    monkeypatch.setenv("SENTINEL_PCAP", "ctypes")
    reader = pcap.create("no-such-interface-0")
    with pytest.raises(pcap.PcapError, match="activate failed"):
        reader.activate()


def test_uses_pcapy_unless_told_otherwise(monkeypatch):
    if pcap.sys.platform == "win32":
        pytest.skip("Windows always uses the ctypes reader")
    monkeypatch.delenv("SENTINEL_PCAP", raising=False)
    assert not pcap._use_ctypes()
    monkeypatch.setenv("SENTINEL_PCAP", "ctypes")
    assert pcap._use_ctypes()


def test_windows_always_uses_ctypes(monkeypatch):
    monkeypatch.delenv("SENTINEL_PCAP", raising=False)
    monkeypatch.setattr(pcap.sys, "platform", "win32")
    assert pcap._use_ctypes()


class FakeReader:
    """Stands in for a non-blocking libpcap handle: a pipe is its file descriptor,
    and next() returns a packet only once something was written to the pipe."""

    def __init__(self):
        import os

        self.read_end, self.write_end = os.pipe()
        self.nonblock = 0
        self.timeout_ms = None

    def set_timeout(self, ms):
        self.timeout_ms = ms

    def activate(self):
        pass

    def setnonblock(self, on):
        self.nonblock = on

    def getfd(self):
        return self.read_end

    def datalink(self):
        return pcap.DLT_EN10MB

    def next(self):
        import os
        import select

        if select.select([self.read_end], [], [], 0)[0]:
            return pcap.Header(1, 2, 3), os.read(self.read_end, 64)
        return None, b""


unix_only = pytest.mark.skipif(pcap.sys.platform == "win32", reason="select() on a pipe is Unix only")


@unix_only
def test_a_quiet_read_returns_after_the_timeout():
    import time

    fake = FakeReader()
    reader = pcap.TimedReader(fake)
    reader.set_timeout(100)
    reader.activate()
    assert fake.nonblock == 1 and fake.timeout_ms == 100

    started = time.monotonic()
    header, data = reader.next()
    waited = time.monotonic() - started
    assert header is None and data == b""
    assert 0.08 <= waited < 0.5


@unix_only
def test_a_packet_that_arrives_while_waiting_is_returned():
    import os
    import threading
    import time

    fake = FakeReader()
    reader = pcap.TimedReader(fake)
    reader.set_timeout(2000)
    reader.activate()
    threading.Timer(0.05, lambda: os.write(fake.write_end, b"frame")).start()

    started = time.monotonic()
    header, data = reader.next()
    assert data == b"frame" and header.getlen() == 3
    assert time.monotonic() - started < 1.0


@unix_only
def test_passes_everything_else_through():
    reader = pcap.TimedReader(FakeReader())
    assert reader.datalink() == pcap.DLT_EN10MB


def test_only_linux_gets_the_timed_reader(monkeypatch):
    opened = object()
    monkeypatch.setattr(pcap, "_open", lambda name: opened)
    monkeypatch.setattr(pcap.sys, "platform", "darwin")
    assert pcap.create("en0") is opened
    monkeypatch.setattr(pcap.sys, "platform", "win32")
    assert pcap.create("Wi-Fi") is opened
    monkeypatch.setattr(pcap.sys, "platform", "linux")
    assert isinstance(pcap.create("eth0"), pcap.TimedReader)
