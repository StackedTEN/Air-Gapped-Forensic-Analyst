"""A harmless program for the Linux memory checks: it changes its own memory, does nothing with it, and waits.

  anonymous   executable memory without a file, that can also be written
  image       the same, holding the start of a copy of this program's own file, as when a program is loaded by hand
  changed     a few bytes of a C library function that this program never calls, replaced in its own copy of the library
  breakpoint  one byte of the same function, as tracing tools do it
  data        memory that cannot be executed, with a word that must never leave the host

Usage: python3 linux_memory.py <seconds> <what> [<what> ...]      It touches no other process.
"""

import ctypes
import mmap
import sys
import time

WORD = b"MUST-NOT-LEAVE-THE-HOST"
libc = ctypes.CDLL(None, use_errno=True)
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
kept = []


def region(first: bytes, rights: int):
    m = mmap.mmap(-1, 65536 * 3, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=rights)
    m.write(first + WORD)
    kept.append(m)


def change(new: bytes):
    at = ctypes.cast(libc.l64a, ctypes.c_void_p).value
    page, size = at & -mmap.PAGESIZE, mmap.PAGESIZE * 2
    if libc.mprotect(page, size, mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC):
        raise OSError(ctypes.get_errno(), "mprotect")
    # every byte differs from what was there, so that the count is known
    ctypes.memmove(at, new, len(new))
    libc.mprotect(page, size, mmap.PROT_READ | mmap.PROT_EXEC)


for what in sys.argv[2:]:
    rwx = mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC
    if what == "anonymous":
        region(b"\x90\x90\x90\xc3", rwx)
    elif what == "image":
        with open(sys.executable, "rb") as f:
            region(f.read(4096), rwx)
    elif what == "changed":
        change(b"\xe9\x01\x02\x03\x04" if sys.byteorder == "little" and "aarch64" not in sys.version and __import__("platform").machine() == "x86_64" else b"\x01\x02\x03\x14")
    elif what == "breakpoint":
        change(b"\xcc" if __import__("platform").machine() == "x86_64" else b"\xa0\x00\x20\xd4")
    elif what == "data":
        region(b"", mmap.PROT_READ | mmap.PROT_WRITE)
    else:
        raise SystemExit(f"not known: {what}")
print("ready", flush=True)
time.sleep(float(sys.argv[1]))
