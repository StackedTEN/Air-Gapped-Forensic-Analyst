"""A harmless program for the live check of the memory tier: one sleeping thread that starts in
memory no program file explains.

ctypes, Python's own bridge to C, builds a small stub in private executable memory for every
Python function handed to Windows as a callback. Giving that callback to CreateThread is ordinary
ctypes use, and the thread then starts in the stub. Nothing touches any other process.
"""

import ctypes
import sys
import time

if sys.platform != "win32":
    raise SystemExit("this check runs on Windows only")

sleeper = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)(lambda _: time.sleep(600) or 0)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateThread.restype = ctypes.c_void_p
handle = kernel32.CreateThread(None, ctypes.c_size_t(0), sleeper, None, 0, None)
print("sleeping thread started" if handle else f"CreateThread failed: {ctypes.get_last_error()}", flush=True)
time.sleep(600)
