"""
TorLoader - Local Loopback OS Clipboard Reader
Used ONLY when the browser client is running on the same desktop machine (127.0.0.1 / ::1),
enabling silent background clipboard monitoring on Windows/Linux desktop even in Firefox
or while the browser window is unfocused.
"""
import ctypes
import subprocess
import sys


def read_local_os_clipboard() -> str:
    if sys.platform == "win32":
        return _read_win32_clipboard()
    if sys.platform.startswith("linux"):
        return _read_linux_clipboard()
    return ""


def _read_win32_clipboard() -> str:
    CF_UNICODETEXT = 13
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.GetClipboardData.argtypes = [ctypes.c_uint]
    user32.GetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int

    if not user32.OpenClipboard(None):
        return ""
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr) or ""
        finally:
            kernel32.GlobalUnlock(handle)
    except Exception:
        return ""
    finally:
        user32.CloseClipboard()


def _read_linux_clipboard() -> str:
    for cmd in (["wl-paste", "-n"], ["xclip", "-selection", "clipboard", "-o"]):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=0.6, check=False)
            if res.returncode == 0 and res.stdout:
                return res.stdout
        except Exception:
            continue
    return ""
