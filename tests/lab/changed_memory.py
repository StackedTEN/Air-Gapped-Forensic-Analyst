"""A harmless program for the live check of the process memory reader. It changes its OWN memory
in the three ways the reader looks for, and never touches another process:

  1. it copies the header of a Windows library into executable memory of its own, so that memory
     starts like a program file
  2. it puts a five-byte jump at the start of one function of a library it loaded, back to
     another function of the same library (what a security product's hook looks like)
  3. it overwrites 600 bytes of code in another library it loaded, and starts a thread there
     that only sleeps

The two libraries (winmm.dll and version.dll) are changed in this process only: Windows gives a
process its own copy of a page the moment it writes to it, and the files are never opened for writing.
"""

import ctypes
import struct
import sys
import time

if sys.platform != "win32":
    raise SystemExit("this check runs on Windows only")

k = ctypes.WinDLL("kernel32", use_last_error=True)
P, S, D = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32
k.VirtualAlloc.restype = P
k.VirtualAlloc.argtypes = [P, S, D, D]
k.VirtualProtect.argtypes = [P, S, D, ctypes.POINTER(D)]
k.CreateThread.restype = P
k.CreateThread.argtypes = [P, S, P, P, D, P]
k.GetProcAddress.restype = P
k.GetProcAddress.argtypes = [P, ctypes.c_char_p]
k.LoadLibraryW.restype = P
k.DisableThreadLibraryCalls.argtypes = [P]
k.LoadLibraryW.argtypes = [ctypes.c_wchar_p]


def address(library: str, name: str) -> int:
    module = k.LoadLibraryW(library)
    k.DisableThreadLibraryCalls(module)          # or each new thread would run the library's own start, part of it overwritten
    return k.GetProcAddress(module, name.encode())


def write_own(at: int, data: bytes) -> None:
    old = D()
    if not k.VirtualProtect(at, len(data), 0x40, ctypes.byref(old)):
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(at, data, len(data))
    k.VirtualProtect(at, len(data), old.value, ctypes.byref(old))


memory = k.VirtualAlloc(None, 0x2000, 0x3000, 0x40)
with open(r"C:\Windows\System32\version.dll", "rb") as f:
    ctypes.memmove(memory, f.read(0x400), 0x400)

hooked, other = address("winmm.dll", "timeGetTime"), address("winmm.dll", "timeBeginPeriod")
write_own(hooked, b"\xe9" + struct.pack("<i", other - hooked - 5))

start = address("version.dll", "GetFileVersionInfoSizeW")
sleep = address("kernel32.dll", "Sleep")
write_own(start, b"\x48\xb8" + struct.pack("<Q", sleep) + b"\xff\xe0" + b"\xcc" * 588)      # mov rax, Sleep; jmp rax
thread = k.CreateThread(None, 0, start, 600_000, 0, None)
print("memory changed" if thread else f"CreateThread failed: {ctypes.get_last_error()}", flush=True)
time.sleep(600)
