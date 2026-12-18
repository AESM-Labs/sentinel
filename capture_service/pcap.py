"""
Opens a network interface for capture.

On macOS and Linux this is pcapy, as before. pcapy has no Windows build, so
on Windows the same libpcap calls go straight to Npcap's wpcap.dll through
ctypes, which needs no compiler: only Npcap, installed from https://npcap.com.

Both give capture.py the same few calls: create() returns a reader with
set_snaplen, set_promisc, set_timeout, set_buffer_size, activate, datalink,
next and stats, and findalldevs() lists the interfaces.

On Linux, libpcap's read timeout only starts once a packet has arrived, so
on a quiet network next() would wait for the next packet however long that
takes, and packets already read would sit unsent until then. There, the
reader is wrapped so next() never waits longer than the timeout (see
TimedReader).

SENTINEL_PCAP=ctypes uses the ctypes reader everywhere, to try it on macOS or
Linux against the system's libpcap.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import select
import sys

DLT_EN10MB = 1

# Npcap installs here, outside the normal DLL search path.
NPCAP_DIR = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
NPCAP_MISSING = "Npcap isn't installed. Install it from https://npcap.com, then try again."


class PcapError(Exception):
    pass


def _use_ctypes() -> bool:
    return sys.platform == "win32" or os.getenv("SENTINEL_PCAP") == "ctypes"


# ── ctypes bindings ─────────────────────────────────────────────────────


class _Timeval(ctypes.Structure):
    # tv_usec is an int on macOS and a long elsewhere (32 bits on Windows,
    # 64 on 64-bit Linux), so the header's layout depends on the platform.
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_int32 if sys.platform == "darwin" else ctypes.c_long),
    ]


class _PktHdr(ctypes.Structure):
    _fields_ = [("ts", _Timeval), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


class _Stat(ctypes.Structure):
    # Npcap adds a fourth counter on Windows; room for it does no harm elsewhere.
    _fields_ = [
        ("ps_recv", ctypes.c_uint),
        ("ps_drop", ctypes.c_uint),
        ("ps_ifdrop", ctypes.c_uint),
        ("ps_capt", ctypes.c_uint),
    ]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint32),
]

_ERRBUF_SIZE = 256
_lib = None


def _load():
    global _lib
    if _lib is not None:
        return _lib
    if sys.platform == "win32":
        if os.path.isdir(NPCAP_DIR):
            os.add_dll_directory(NPCAP_DIR)
        try:
            lib = ctypes.CDLL("wpcap.dll")
        except OSError as exc:
            raise PcapError(NPCAP_MISSING) from exc
    else:
        path = ctypes.util.find_library("pcap")
        if not path:
            raise PcapError("libpcap isn't installed.")
        lib = ctypes.CDLL(path)

    p = ctypes.c_void_p
    lib.pcap_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_create.restype = p
    lib.pcap_open_offline.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_open_offline.restype = p
    for name in ("pcap_set_snaplen", "pcap_set_promisc", "pcap_set_timeout", "pcap_set_buffer_size"):
        getattr(lib, name).argtypes = [p, ctypes.c_int]
        getattr(lib, name).restype = ctypes.c_int
    lib.pcap_activate.argtypes = [p]
    lib.pcap_activate.restype = ctypes.c_int
    lib.pcap_geterr.argtypes = [p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_datalink.argtypes = [p]
    lib.pcap_datalink.restype = ctypes.c_int
    lib.pcap_next_ex.argtypes = [p, ctypes.POINTER(ctypes.POINTER(_PktHdr)), ctypes.POINTER(ctypes.c_void_p)]
    lib.pcap_next_ex.restype = ctypes.c_int
    lib.pcap_stats.argtypes = [p, ctypes.POINTER(_Stat)]
    lib.pcap_stats.restype = ctypes.c_int
    lib.pcap_setnonblock.argtypes = [p, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_setnonblock.restype = ctypes.c_int
    lib.pcap_close.argtypes = [p]
    lib.pcap_close.restype = None
    if sys.platform != "win32":
        lib.pcap_get_selectable_fd.argtypes = [p]
        lib.pcap_get_selectable_fd.restype = ctypes.c_int
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
    lib.pcap_freealldevs.restype = None
    _lib = lib
    return lib


class Header:
    """The two things capture reads from a packet header, as pcapy gives them."""

    __slots__ = ("_sec", "_usec", "_len")

    def __init__(self, sec: int, usec: int, length: int) -> None:
        self._sec, self._usec, self._len = sec, usec, length

    def getts(self) -> tuple[int, int]:
        return self._sec, self._usec

    def getlen(self) -> int:
        return self._len


class CtypesReader:
    def __init__(self, interface: str, *, offline: bool = False) -> None:
        self._lib = _load()
        err = ctypes.create_string_buffer(_ERRBUF_SIZE)
        opener = self._lib.pcap_open_offline if offline else self._lib.pcap_create
        self._p = opener(interface.encode(), err)
        if not self._p:
            raise PcapError(err.value.decode(errors="replace") or f"can't open {interface}")
        self._hdr = ctypes.POINTER(_PktHdr)()
        self._data = ctypes.c_void_p()

    @classmethod
    def from_file(cls, path: str) -> "CtypesReader":
        """Reads a saved .pcap file instead of an interface: for tests, no root needed."""
        return cls(path, offline=True)

    def _check(self, rc: int, what: str) -> None:
        if rc < 0:
            msg = self._lib.pcap_geterr(self._p) or b""
            raise PcapError(f"{what} failed: {msg.decode(errors='replace') or rc}")

    def set_snaplen(self, n: int) -> None:
        self._check(self._lib.pcap_set_snaplen(self._p, n), "set_snaplen")

    def set_promisc(self, on: int) -> None:
        self._check(self._lib.pcap_set_promisc(self._p, on), "set_promisc")

    def set_timeout(self, ms: int) -> None:
        self._check(self._lib.pcap_set_timeout(self._p, ms), "set_timeout")

    def set_buffer_size(self, n: int) -> None:
        self._check(self._lib.pcap_set_buffer_size(self._p, n), "set_buffer_size")

    def activate(self) -> None:
        # Above zero is a warning (promiscuous mode not supported, say): carry on.
        self._check(self._lib.pcap_activate(self._p), "activate")

    def datalink(self) -> int:
        return self._lib.pcap_datalink(self._p)

    def next(self) -> tuple[Header | None, bytes]:
        """(header, bytes) for a packet, or (None, b"") when the timeout passes first."""
        rc = self._lib.pcap_next_ex(self._p, ctypes.byref(self._hdr), ctypes.byref(self._data))
        if rc == 1:
            h = self._hdr.contents
            data = ctypes.string_at(self._data, h.caplen)
            return Header(h.ts.tv_sec, h.ts.tv_usec, h.len), data
        if rc == 0:
            return None, b""
        if rc == -2:
            raise EOFError("end of capture file")
        self._check(rc, "next")
        return None, b""

    def setnonblock(self, on: int) -> None:
        err = ctypes.create_string_buffer(_ERRBUF_SIZE)
        if self._lib.pcap_setnonblock(self._p, on, err) < 0:
            raise PcapError(f"setnonblock failed: {err.value.decode(errors='replace')}")

    def getfd(self) -> int:
        return self._lib.pcap_get_selectable_fd(self._p)

    def stats(self) -> tuple[int, int, int]:
        s = _Stat()
        self._check(self._lib.pcap_stats(self._p, ctypes.byref(s)), "stats")
        return s.ps_recv, s.ps_drop, s.ps_ifdrop

    def close(self) -> None:
        if self._p:
            self._lib.pcap_close(self._p)
            self._p = None

    def __del__(self) -> None:
        self.close()


class TimedReader:
    """A reader whose next() returns within the timeout, packet or not.

    After activate() the reader is made non-blocking, so next() returns at
    once when nothing is waiting; then this waits on its file descriptor for
    at most the timeout and tries once more. Everything else goes straight
    to the reader underneath.
    """

    def __init__(self, reader) -> None:
        self._reader = reader
        self._wait = 0.1
        self._fd = -1

    def __getattr__(self, name):
        return getattr(self._reader, name)

    def set_timeout(self, ms: int) -> None:
        self._reader.set_timeout(ms)
        self._wait = ms / 1000

    def activate(self) -> None:
        self._reader.activate()
        self._reader.setnonblock(1)
        self._fd = self._reader.getfd()

    def next(self):
        header, data = self._reader.next()
        if header is not None or self._fd < 0:
            return header, data
        select.select([self._fd], [], [], self._wait)
        return self._reader.next()


def _ctypes_devices() -> list[tuple[str, str]]:
    lib = _load()
    head = ctypes.POINTER(_PcapIf)()
    err = ctypes.create_string_buffer(_ERRBUF_SIZE)
    if lib.pcap_findalldevs(ctypes.byref(head), err) != 0:
        raise PcapError(err.value.decode(errors="replace"))
    found = []
    node = head
    while node:
        dev = node.contents
        found.append(((dev.name or b"").decode(errors="replace"), (dev.description or b"").decode(errors="replace")))
        node = dev.next
    if head:
        lib.pcap_freealldevs(head)
    return found


# ── What capture.py calls ───────────────────────────────────────────────


def _open(interface: str):
    if _use_ctypes():
        return CtypesReader(interface)
    import pcapy

    return pcapy.create(interface)


def create(interface: str):
    reader = _open(interface)
    return TimedReader(reader) if sys.platform.startswith("linux") else reader


def devices() -> list[tuple[str, str]]:
    """(name, description) for every interface. Descriptions are empty under pcapy."""
    if _use_ctypes():
        return _ctypes_devices()
    import pcapy

    return [(name, "") for name in pcapy.findalldevs()]


def findalldevs() -> list[str]:
    return [name for name, _ in devices()]


if __name__ == "__main__":
    # python -m capture_service.pcap lists the interfaces to choose from.
    try:
        for name, description in devices():
            print(f"{name}\t{description}" if description else name)
    except PcapError as exc:
        sys.exit(str(exc))
