"""A harmless program for the Linux memory checks: it changes its own memory, does nothing with it, and waits.

  anonymous   executable memory without a file, that can also be written
  image       the same, holding the start of a copy of this program's own file, as when a program is loaded by hand
  changed     a few bytes of a C library function that this program never calls, replaced in its own copy of the library
  breakpoint  one byte of the same function, as tracing tools do it
  forged      memory from a file in memory, whose name holds lines that look like the collector's own
  heap        a piece of its own heap made executable, and full of a word that must never leave the host
  stack       the same with a piece of its own stack
  leader      its first thread ends, and another one goes on with executable memory without a file
  everything  the kernel is told to make everything executable that can be read, as for very old programs
  data        memory that cannot be executed, with a word that must never leave the host

Usage: python3 linux_memory.py <seconds> <what> [<what> ...]      It touches no other process.
"""

import ctypes
import mmap
import os
import platform
import sys
import threading
import time

WORD = b"MUST-NOT-LEAVE-THE-HOST"
libc = ctypes.CDLL(None, use_errno=True)
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.sbrk.restype, libc.sbrk.argtypes = ctypes.c_void_p, [ctypes.c_ssize_t]
X86, RWX = platform.machine() == "x86_64", mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC
FORGED = "x\nE read\nS text file:/etc/ld.so.preload\n|/tmp/forged.so\nE read\\c"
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


def own(at: int, size: int, fill: bool):
    if libc.mprotect(at, size, RWX):
        raise OSError(ctypes.get_errno(), "mprotect")
    if fill:
        ctypes.memmove(at, WORD * (size // len(WORD)), size // len(WORD) * len(WORD))


def on_its_own():
    time.sleep(1)
    print("ready", flush=True)
    time.sleep(float(sys.argv[1]))
    os._exit(0)


for what in sys.argv[2:]:
    rwx = RWX
    if what == "anonymous":
        region(b"\x90\x90\x90\xc3", rwx)
    elif what == "image":
        with open(sys.executable, "rb") as f:
            region(f.read(4096), rwx)
    elif what == "changed":
        change(b"\xe9\x01\x02\x03\x04" if X86 else b"\x01\x02\x03\x14")
    elif what == "breakpoint":
        change(b"\xcc" if X86 else b"\xa0\x00\x20\xd4")
    elif what == "forged":
        f = os.memfd_create(FORGED)
        os.ftruncate(f, 65536)
        kept.append(mmap.mmap(f, 65536, flags=mmap.MAP_SHARED, prot=rwx))
    elif what == "heap":
        libc.sbrk(65536 * 3)
        own((libc.sbrk(0) - 65536 * 2) & -65536, 65536, True)
    elif what == "stack":
        with open("/proc/self/maps") as f:
            own(int(next(x for x in f if x.rstrip().endswith("[stack]")).split("-")[0], 16), mmap.PAGESIZE, True)
    elif what == "leader":
        region(b"", rwx)
        threading.Thread(target=on_its_own).start()
        libc.syscall(60 if X86 else 93, 0)          # exit(2): this thread only
    elif what == "everything":
        libc.personality(0x0400000)
        region(b"", mmap.PROT_READ | mmap.PROT_WRITE)
    elif what == "data":
        region(b"", mmap.PROT_READ | mmap.PROT_WRITE)
    else:
        raise SystemExit(f"not known: {what}")
print("ready", flush=True)
time.sleep(float(sys.argv[1]))
