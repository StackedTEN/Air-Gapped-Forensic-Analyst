"""A harmless check program for the Windows workflow: it writes a memory dump of ITSELF, with Windows'
own MiniDumpWriteDump (Microsoft, minidumpapiset.h), to a file whose name does not say so. The
collector has to find that file by its first bytes and say that it is not LSASS. No other process
is opened. Usage: own_dump.py <file>"""

import ctypes
import os
import sys
from ctypes import wintypes

GENERIC_WRITE, CREATE_ALWAYS, WITH_FULL_MEMORY = 0x40000000, 2, 2

if __name__ == "__main__":
    kernel, dbghelp = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("dbghelp", use_last_error=True)
    kernel.CreateFileW.restype = kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    dbghelp.MiniDumpWriteDump.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    out = kernel.CreateFileW(sys.argv[1], GENERIC_WRITE, 0, None, CREATE_ALWAYS, 0, None)
    if not dbghelp.MiniDumpWriteDump(kernel.GetCurrentProcess(), os.getpid(), out, WITH_FULL_MEMORY, None, None, None):
        sys.exit(f"no dump was written (error {ctypes.get_last_error()})")
    kernel.CloseHandle(out)
