"""Strictly typed Win32 ctypes helpers, premultiplied layered window drawing, WinEventHook, and CoreWorkerClient."""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import inspect
import json
import os
from pathlib import Path, PureWindowsPath
import struct
import sys
import threading
import time
from typing import Any, Callable
import zlib

import httpx

from zeronoise.adapters.dpapi_secrets import SecretManager, WindowsDpapiBackend
from zeronoise.config import ConfigManager, EnvOverrides
from zeronoise.core.domain.models import ActiveWindowContext, BBox


# Win32 Constants
WS_POPUP = 0x80000000
WS_VISIBLE = 0x10000000
WS_CAPTION = 0x00C00000
WS_EX_TOPMOST = 0x00000008
WS_EX_TRANSPARENT = 0x00000020
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_LAYERED = 0x00080000
WS_EX_NOACTIVATE = 0x08000000
GW_OWNER = 4
GWL_STYLE = -16
OBJID_WINDOW = 0
OBJID_CARET = -8
OBJID_CURSOR = -9
CHILDID_SELF = 0

WM_NULL = 0x0000
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_QUERYENDSESSION = 0x0011
WM_QUIT = 0x0012
WM_ENDSESSION = 0x0016
WM_SETCURSOR = 0x0020
WM_SETICON = 0x0080
WM_NCHITTEST = 0x0084
WM_KEYDOWN = 0x0100
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONDOWN = 0x0204
WM_RBUTTONUP = 0x0205
WM_MBUTTONUP = 0x0208
WM_MOUSEWHEEL = 0x020A
WM_MOUSELEAVE = 0x02A3
WM_HOTKEY = 0x0312
WM_CONTEXTMENU = 0x007B

ICON_SMALL = 0
ICON_BIG = 1
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010
NIIF_INFO = 0x00000001

MF_STRING = 0x00000000
MF_CHECKED = 0x00000008
MF_SEPARATOR = 0x00000800
TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RIGHTBUTTON = 0x0002
TPM_RETURNCMD = 0x0100
VK_MENU = 0x12
VK_ESCAPE = 0x1B
WH_MOUSE_LL = 14
ERROR_ALREADY_EXISTS = 183
IDC_CROSS = 32515
HTTRANSPARENT = -1
HTCLIENT = 1
TME_LEAVE = 0x00000002
DT_LEFT = 0x00000000
DT_CENTER = 0x00000001
DT_VCENTER = 0x00000004
DT_SINGLELINE = 0x00000020
DT_NOPREFIX = 0x00000800
DT_END_ELLIPSIS = 0x00008000
TRANSPARENT_BK = 1

SW_HIDE = 0
SW_SHOWNOACTIVATE = 4
SW_SHOW = 5
SW_MINIMIZE = 6
SW_RESTORE = 9
SWP_NOMOVE = 0x0002
SWP_NOSIZE = 0x0001
SWP_NOZORDER = 0x0004
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
SWP_HIDEWINDOW = 0x0080
HWND_TOPMOST = -1

WM_APP = 0x8000
WH_MOUSE_LL = 14
WM_LBUTTONUP = 0x0202
WM_MOUSEWHEEL = 0x020A
WM_MOUSEHWHEEL = 0x020E

WDA_EXCLUDEFROMCAPTURE = 0x00000011
SPI_GETWORKAREA = 0x0030
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79
ULW_ALPHA = 0x00000002
AC_SRC_OVER = 0x00
AC_SRC_ALPHA = 0x01
DWMWA_EXTENDED_FRAME_BOUNDS = 9
DWMWA_CLOAKED = 14
DWMWA_USE_IMMERSIVE_DARK_MODE = 20

EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_SYSTEM_MOVESIZESTART = 0x000A
EVENT_SYSTEM_MOVESIZEEND = 0x000B
EVENT_SYSTEM_SCROLLINGSTART = 0x0012
EVENT_SYSTEM_SCROLLINGEND = 0x0013
EVENT_SYSTEM_MINIMIZESTART = 0x0016
EVENT_SYSTEM_MINIMIZEEND = 0x0017
EVENT_OBJECT_DESTROY = 0x8001
EVENT_OBJECT_SHOW = 0x8002
EVENT_OBJECT_HIDE = 0x8003
EVENT_OBJECT_REORDER = 0x8004
EVENT_OBJECT_LOCATIONCHANGE = 0x800B
EVENT_OBJECT_NAMECHANGE = 0x800C
EVENT_OBJECT_VALUECHANGE = 0x800E
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PW_RENDERFULLCONTENT = 0x00000002


LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
WINEVENTPROC = ctypes.WINFUNCTYPE(
    None,
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.HWND,
    wintypes.LONG,
    wintypes.LONG,
    wintypes.DWORD,
    wintypes.DWORD,
)


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", POINT),
        ("mouseData", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_void_p),
    ]


class SIZE(ctypes.Structure):
    _fields_ = [("cx", ctypes.c_long), ("cy", ctypes.c_long)]


class BLENDFUNCTION(ctypes.Structure):
    _fields_ = [
        ("BlendOp", ctypes.c_ubyte),
        ("BlendFlags", ctypes.c_ubyte),
        ("SourceConstantAlpha", ctypes.c_ubyte),
        ("AlphaFormat", ctypes.c_ubyte),
    ]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HANDLE),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HANDLE),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
        ("hIconSm", wintypes.HANDLE),
    ]


class MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM),
        ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD),
        ("pt", POINT),
    ]


class TRACKMOUSEEVENT(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("hwndTrack", wintypes.HWND),
        ("dwHoverTime", wintypes.DWORD),
    ]


class _TRAY_GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HANDLE),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", _TRAY_GUID),
        ("hBalloonIcon", wintypes.HANDLE),
    ]


def _setup_win32():
    if sys.platform != "win32":
        return None, None, None, None
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    g32 = ctypes.WinDLL("gdi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        dwm = ctypes.WinDLL("dwmapi", use_last_error=True)
    except OSError:
        dwm = None

    k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k32.GetModuleHandleW.restype = wintypes.HINSTANCE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.GetLastError.argtypes = []
    k32.GetLastError.restype = wintypes.DWORD

    u32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    u32.RegisterClassExW.restype = wintypes.ATOM
    u32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    u32.CreateWindowExW.restype = wintypes.HWND
    u32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u32.DefWindowProcW.restype = LRESULT
    u32.DestroyWindow.argtypes = [wintypes.HWND]
    u32.DestroyWindow.restype = wintypes.BOOL
    u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.ShowWindow.restype = wintypes.BOOL
    u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u32.PostMessageW.restype = wintypes.BOOL
    u32.SetForegroundWindow.argtypes = [wintypes.HWND]
    u32.SetForegroundWindow.restype = wintypes.BOOL
    u32.GetAsyncKeyState.argtypes = [ctypes.c_int]
    u32.GetAsyncKeyState.restype = ctypes.c_short
    u32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
    u32.SetWindowsHookExW.restype = wintypes.HANDLE
    u32.UnhookWindowsHookEx.argtypes = [wintypes.HANDLE]
    u32.UnhookWindowsHookEx.restype = wintypes.BOOL
    u32.CallNextHookEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
    u32.CallNextHookEx.restype = LRESULT
    u32.SetWindowPos.argtypes = [
        wintypes.HWND,
        wintypes.HWND,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    u32.SetWindowPos.restype = wintypes.BOOL
    u32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    u32.SetWindowDisplayAffinity.restype = wintypes.BOOL
    u32.UpdateLayeredWindow.argtypes = [
        wintypes.HWND,
        wintypes.HDC,
        ctypes.POINTER(POINT),
        ctypes.POINTER(SIZE),
        wintypes.HDC,
        ctypes.POINTER(POINT),
        wintypes.COLORREF,
        ctypes.POINTER(BLENDFUNCTION),
        wintypes.DWORD,
    ]
    u32.UpdateLayeredWindow.restype = wintypes.BOOL
    u32.GetDC.argtypes = [wintypes.HWND]
    u32.GetDC.restype = wintypes.HDC
    u32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    u32.ReleaseDC.restype = ctypes.c_int
    u32.GetForegroundWindow.argtypes = []
    u32.GetForegroundWindow.restype = wintypes.HWND
    u32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    u32.GetWindowRect.restype = wintypes.BOOL
    u32.IsWindow.argtypes = [wintypes.HWND]
    u32.IsWindow.restype = wintypes.BOOL
    u32.IsWindowVisible.argtypes = [wintypes.HWND]
    u32.IsWindowVisible.restype = wintypes.BOOL
    u32.IsIconic.argtypes = [wintypes.HWND]
    u32.IsIconic.restype = wintypes.BOOL
    u32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    u32.GetWindow.restype = wintypes.HWND
    u32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.GetWindowLongW.restype = wintypes.LONG
    u32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    u32.GetWindowTextLengthW.restype = ctypes.c_int
    u32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    u32.GetWindowTextW.restype = ctypes.c_int
    u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    u32.GetWindowThreadProcessId.restype = wintypes.DWORD
    u32.SystemParametersInfoW.argtypes = [wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT]
    u32.SystemParametersInfoW.restype = wintypes.BOOL
    u32.SetWinEventHook.argtypes = [
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HMODULE,
        WINEVENTPROC,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    u32.SetWinEventHook.restype = wintypes.HANDLE
    u32.UnhookWinEvent.argtypes = [wintypes.HANDLE]
    u32.UnhookWinEvent.restype = wintypes.BOOL
    u32.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    u32.GetMessageW.restype = wintypes.BOOL
    u32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
    u32.TranslateMessage.restype = wintypes.BOOL
    u32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
    u32.DispatchMessageW.restype = LRESULT
    u32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u32.PostThreadMessageW.restype = wintypes.BOOL
    u32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, ctypes.c_void_p]
    u32.SetTimer.restype = ctypes.c_size_t
    u32.KillTimer.argtypes = [wintypes.HWND, ctypes.c_size_t]
    u32.KillTimer.restype = wintypes.BOOL
    u32.RegisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT]
    u32.RegisterHotKey.restype = wintypes.BOOL
    u32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.UnregisterHotKey.restype = wintypes.BOOL
    u32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    u32.PrintWindow.restype = wintypes.BOOL
    u32.TrackMouseEvent.argtypes = [ctypes.POINTER(TRACKMOUSEEVENT)]
    u32.TrackMouseEvent.restype = wintypes.BOOL
    u32.SetCapture.argtypes = [wintypes.HWND]
    u32.SetCapture.restype = wintypes.HWND
    u32.ReleaseCapture.argtypes = []
    u32.ReleaseCapture.restype = wintypes.BOOL
    u32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
    u32.GetCursorPos.restype = wintypes.BOOL
    u32.WindowFromPoint.argtypes = [POINT]
    u32.WindowFromPoint.restype = wintypes.HWND
    u32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    u32.GetAncestor.restype = wintypes.HWND
    u32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    u32.EnumWindows.restype = wintypes.BOOL
    u32.GetSystemMetrics.argtypes = [ctypes.c_int]
    u32.GetSystemMetrics.restype = ctypes.c_int
    u32.LoadCursorW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
    u32.LoadCursorW.restype = wintypes.HANDLE
    u32.SetCursor.argtypes = [wintypes.HANDLE]
    u32.SetCursor.restype = wintypes.HANDLE
    u32.DrawTextW.argtypes = [wintypes.HDC, wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(wintypes.RECT), wintypes.UINT]
    u32.DrawTextW.restype = ctypes.c_int
    u32.LoadImageW.argtypes = [
        wintypes.HINSTANCE,
        wintypes.LPCWSTR,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    u32.LoadImageW.restype = wintypes.HANDLE
    u32.DestroyIcon.argtypes = [wintypes.HANDLE]
    u32.DestroyIcon.restype = wintypes.BOOL
    u32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u32.SendMessageW.restype = LRESULT
    u32.CreatePopupMenu.argtypes = []
    u32.CreatePopupMenu.restype = wintypes.HMENU
    u32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    u32.AppendMenuW.restype = wintypes.BOOL
    u32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
    u32.SetMenuDefaultItem.restype = wintypes.BOOL
    u32.TrackPopupMenu.argtypes = [
        wintypes.HMENU,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        ctypes.c_void_p,
    ]
    u32.TrackPopupMenu.restype = wintypes.BOOL
    u32.DestroyMenu.argtypes = [wintypes.HMENU]
    u32.DestroyMenu.restype = wintypes.BOOL
    u32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    u32.RegisterWindowMessageW.restype = wintypes.UINT

    if hasattr(u32, "SetProcessDpiAwarenessContext"):
        u32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        u32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL

    g32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    g32.CreateCompatibleDC.restype = wintypes.HDC
    g32.DeleteDC.argtypes = [wintypes.HDC]
    g32.DeleteDC.restype = wintypes.BOOL
    g32.CreateDIBSection.argtypes = [
        wintypes.HDC,
        ctypes.POINTER(BITMAPINFO),
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.HANDLE,
        wintypes.DWORD,
    ]
    g32.CreateDIBSection.restype = wintypes.HBITMAP
    g32.SelectObject.argtypes = [wintypes.HDC, wintypes.HANDLE]
    g32.SelectObject.restype = wintypes.HANDLE
    g32.DeleteObject.argtypes = [wintypes.HANDLE]
    g32.DeleteObject.restype = wintypes.BOOL
    g32.CreateFontW.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPCWSTR,
    ]
    g32.CreateFontW.restype = wintypes.HANDLE
    g32.SetTextColor.argtypes = [wintypes.HDC, wintypes.COLORREF]
    g32.SetTextColor.restype = wintypes.COLORREF
    g32.SetBkMode.argtypes = [wintypes.HDC, ctypes.c_int]
    g32.SetBkMode.restype = ctypes.c_int
    g32.GetDIBits.argtypes = [
        wintypes.HDC,
        wintypes.HBITMAP,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(BITMAPINFO),
        wintypes.UINT,
    ]
    g32.GetDIBits.restype = ctypes.c_int

    if dwm is not None:
        dwm.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dwm.DwmSetWindowAttribute.restype = ctypes.c_long
        dwm.DwmGetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dwm.DwmGetWindowAttribute.restype = ctypes.c_long

    return u32, g32, k32, dwm


USER32, GDI32, KERNEL32, DWMAPI = _setup_win32()


def _setup_shell32():
    if sys.platform != "win32":
        return None
    try:
        s32 = ctypes.WinDLL("shell32", use_last_error=True)
    except OSError:
        return None
    s32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    s32.Shell_NotifyIconW.restype = wintypes.BOOL
    if hasattr(s32, "SetCurrentProcessExplicitAppUserModelID"):
        s32.SetCurrentProcessExplicitAppUserModelID.argtypes = [wintypes.LPCWSTR]
        s32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
    return s32


SHELL32 = _setup_shell32()


def set_app_user_model_id(app_id: str = "ZeroNoise.Desktop.App") -> bool:
    if SHELL32 is None or not hasattr(SHELL32, "SetCurrentProcessExplicitAppUserModelID"):
        return False
    try:
        return int(SHELL32.SetCurrentProcessExplicitAppUserModelID(str(app_id))) == 0
    except Exception:
        return False


def load_icon_from_file(icon_path: Path, *, size: int = 32) -> int:
    if USER32 is None:
        return 0
    p = Path(icon_path)
    if not p.is_file():
        return 0
    try:
        return int(
            USER32.LoadImageW(
                None,
                str(p),
                IMAGE_ICON,
                int(size),
                int(size),
                LR_LOADFROMFILE,
            )
            or 0
        )
    except Exception:
        return 0


def destroy_icon(hicon: int) -> None:
    if USER32 is not None and hicon:
        try:
            USER32.DestroyIcon(wintypes.HANDLE(hicon))
        except Exception:
            pass


def set_window_icon(hwnd: int, icon_path: Path) -> bool:
    """Applies small (16px) and big (32px) HICONs from an .ico file to a top-level HWND."""
    if USER32 is None or not hwnd:
        return False
    h_small = load_icon_from_file(icon_path, size=16)
    h_big = load_icon_from_file(icon_path, size=32)
    applied = False
    if h_small:
        USER32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_SMALL, h_small)
        applied = True
    if h_big:
        USER32.SendMessageW(wintypes.HWND(hwnd), WM_SETICON, ICON_BIG, h_big)
        applied = True
    return applied


def show_popup_menu(hwnd: int, items: list[dict[str, Any]]) -> int:
    """Displays a native Win32 context menu at cursor position and returns chosen item ID (0 if cancelled)."""
    if USER32 is None or not hwnd or not items:
        return 0
    hmenu = USER32.CreatePopupMenu()
    if not hmenu:
        return 0
    try:
        for item in items:
            if item.get("separator"):
                USER32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
                continue
            item_id = int(item.get("id") or 0)
            label = str(item.get("label") or "")
            flags = MF_STRING | (MF_CHECKED if item.get("checked") else 0)
            USER32.AppendMenuW(hmenu, flags, item_id, label)
            if item.get("default") and item_id > 0:
                USER32.SetMenuDefaultItem(hmenu, item_id, 0)
        pt = POINT()
        USER32.GetCursorPos(ctypes.byref(pt))
        USER32.SetForegroundWindow(wintypes.HWND(hwnd))
        cmd = int(
            USER32.TrackPopupMenu(
                hmenu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                int(pt.x),
                int(pt.y),
                0,
                wintypes.HWND(hwnd),
                None,
            )
            or 0
        )
        USER32.PostMessageW(wintypes.HWND(hwnd), WM_NULL, 0, 0)
        return cmd
    finally:
        USER32.DestroyMenu(hmenu)


class ShellTrayIcon:
    """Pure-ctypes Windows System Tray icon (Shell_NotifyIconW) with tooltip, balloon tips, and atomic removal."""

    def __init__(
        self,
        *,
        hwnd: int,
        callback_msg: int,
        icon_path: Path,
        tooltip: str = "ZeroNoise",
        uid: int = 1,
    ) -> None:
        self.hwnd = int(hwnd)
        self.callback_msg = int(callback_msg)
        self.icon_path = Path(icon_path)
        self.tooltip = str(tooltip or "ZeroNoise")[:127]
        self.uid = int(uid)
        self._hicon: int = 0
        self._added: bool = False

    def _ensure_icon(self) -> int:
        if not self._hicon:
            self._hicon = load_icon_from_file(self.icon_path, size=32) or load_icon_from_file(self.icon_path, size=16)
        return self._hicon

    def _base_nid(self, flags: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = wintypes.HWND(self.hwnd)
        nid.uID = self.uid
        nid.uFlags = flags
        nid.uCallbackMessage = self.callback_msg
        hicon = self._ensure_icon()
        if hicon:
            nid.hIcon = wintypes.HANDLE(hicon)
        nid.szTip = self.tooltip[:127]
        return nid

    def add(self) -> bool:
        if SHELL32 is None or not self.hwnd:
            return False
        flags = NIF_MESSAGE | NIF_TIP | (NIF_ICON if self._ensure_icon() else 0)
        nid = self._base_nid(flags)
        ok = bool(SHELL32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        self._added = ok
        return ok

    def update_tip(self, tooltip: str) -> bool:
        self.tooltip = str(tooltip or "ZeroNoise")[:127]
        if SHELL32 is None or not self.hwnd or not self._added:
            return False
        nid = self._base_nid(NIF_TIP)
        return bool(SHELL32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))

    def show_balloon(self, title: str, text: str) -> bool:
        if SHELL32 is None or not self.hwnd or not self._added:
            return False
        nid = self._base_nid(NIF_INFO)
        nid.szInfoTitle = str(title or "ZeroNoise")[:63]
        nid.szInfo = str(text or "")[:255]
        nid.dwInfoFlags = NIIF_INFO
        nid.uTimeoutOrVersion = 4000
        return bool(SHELL32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))

    def remove(self) -> None:
        if SHELL32 is not None and self.hwnd and self._added:
            try:
                nid = NOTIFYICONDATAW()
                nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
                nid.hWnd = wintypes.HWND(self.hwnd)
                nid.uID = self.uid
                SHELL32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass
        self._added = False
        if self._hicon:
            destroy_icon(self._hicon)
            self._hicon = 0


def find_all_windows_by_title_substring(
    needle: str,
    *,
    exclude_pid: int | None = None,
    include_minimized: bool = True,
    process_name: str | None = None,
) -> list[int]:
    if USER32 is None or not needle:
        return []
    target = needle.lower()
    want_proc = (process_name or "").strip().lower()
    found: list[int] = []

    def _cb(hwnd_raw, _lp) -> bool:
        hwnd = int(hwnd_raw or 0)
        if not hwnd or not USER32.IsWindowVisible(wintypes.HWND(hwnd)):
            return True
        if not include_minimized and USER32.IsIconic(wintypes.HWND(hwnd)):
            return True
        pid = wintypes.DWORD(0)
        USER32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        pid_int = int(pid.value)
        if exclude_pid is not None and pid_int == exclude_pid:
            return True
        if want_proc and get_process_name_for_pid(pid_int).lower() != want_proc:
            return True
        title = get_window_title(hwnd)
        if title and target in title.lower():
            found.append(hwnd)
        return True

    cb = WNDENUMPROC(_cb)
    USER32.EnumWindows(cb, 0)
    return found


def enable_per_monitor_dpi_v2() -> bool:
    if USER32 is None or not hasattr(USER32, "SetProcessDpiAwarenessContext"):
        return False
    # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)(-4)
    ctx = ctypes.c_void_p(ctypes.c_ssize_t(-4).value)
    return bool(USER32.SetProcessDpiAwarenessContext(ctx))


def acquire_single_instance_mutex(name: str = "Local\\ZeroNoiseAppSingletonV1") -> tuple[bool, int]:
    """Creates a named Windows Mutex; returns (acquired_primary, handle)."""
    if KERNEL32 is None:
        return True, 0
    handle = int(KERNEL32.CreateMutexW(None, False, name) or 0)
    if not handle:
        return True, 0
    already = int(KERNEL32.GetLastError() or 0) == ERROR_ALREADY_EXISTS
    if already:
        KERNEL32.CloseHandle(wintypes.HANDLE(handle))
        return False, 0
    return True, handle


def release_single_instance_mutex(handle: int) -> None:
    if KERNEL32 is not None and handle:
        KERNEL32.CloseHandle(wintypes.HANDLE(handle))


def is_key_down(vk_code: int) -> bool:
    if USER32 is None:
        return False
    return bool(int(USER32.GetAsyncKeyState(int(vk_code))) & 0x8000)


def find_window_by_title_substring(
    needle: str,
    *,
    exclude_pid: int | None = None,
    include_minimized: bool = True,
    process_name: str | None = None,
) -> int:
    if USER32 is None or not needle:
        return 0
    target = needle.lower()
    want_proc = (process_name or "").strip().lower()
    found: list[int] = []

    def _cb(hwnd_raw, _lp) -> bool:
        hwnd = int(hwnd_raw or 0)
        if not hwnd or not USER32.IsWindowVisible(wintypes.HWND(hwnd)):
            return True
        if not include_minimized and USER32.IsIconic(wintypes.HWND(hwnd)):
            return True
        pid = wintypes.DWORD(0)
        USER32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        pid_int = int(pid.value)
        if exclude_pid is not None and pid_int == exclude_pid:
            return True
        if want_proc and get_process_name_for_pid(pid_int).lower() != want_proc:
            return True
        title = get_window_title(hwnd)
        if title and target in title.lower():
            found.append(hwnd)
            return False
        return True

    cb = WNDENUMPROC(_cb)
    USER32.EnumWindows(cb, 0)
    return found[0] if found else 0


def focus_window(hwnd: int) -> bool:
    if USER32 is None or not hwnd:
        return False
    h = wintypes.HWND(hwnd)
    if USER32.IsIconic(h):
        USER32.ShowWindow(h, SW_RESTORE)
    else:
        USER32.ShowWindow(h, SW_SHOW)
    return bool(USER32.SetForegroundWindow(h))


def position_and_focus_window(
    hwnd: int,
    x: int,
    y: int,
    w: int,
    h: int,
    *,
    resize: bool = False,
) -> bool:
    """Restores, positions, optionally resizes, and focuses a top-level Win32 window."""
    if USER32 is None or not hwnd:
        return False
    hw = wintypes.HWND(hwnd)
    if USER32.IsIconic(hw):
        USER32.ShowWindow(hw, SW_RESTORE)
    else:
        USER32.ShowWindow(hw, SW_SHOW)
    flags = SWP_NOZORDER | (0 if resize else SWP_NOSIZE)
    USER32.SetWindowPos(hw, 0, int(x), int(y), int(w), int(h), flags)
    return bool(USER32.SetForegroundWindow(hw))


def minimize_window(hwnd: int) -> bool:
    if USER32 is None or not hwnd:
        return False
    return bool(USER32.ShowWindow(wintypes.HWND(hwnd), SW_MINIMIZE))


def close_window_gracefully(hwnd: int) -> bool:
    if USER32 is None or not hwnd:
        return False
    return bool(USER32.PostMessageW(wintypes.HWND(hwnd), WM_CLOSE, 0, 0))


def set_exclude_from_capture(hwnd: int) -> bool:
    if USER32 is None or not hwnd:
        return False
    return bool(USER32.SetWindowDisplayAffinity(wintypes.HWND(hwnd), WDA_EXCLUDEFROMCAPTURE))


def set_window_dark_mode(hwnd: int) -> bool:
    if DWMAPI is None or not hwnd:
        return False
    val = ctypes.c_int(1)
    hr = DWMAPI.DwmSetWindowAttribute(
        wintypes.HWND(hwnd),
        DWMWA_USE_IMMERSIVE_DARK_MODE,
        ctypes.byref(val),
        ctypes.sizeof(val),
    )
    return hr == 0


def get_work_area() -> tuple[int, int, int, int]:
    if USER32 is None:
        return 0, 0, 1920, 1040
    rc = wintypes.RECT()
    if USER32.SystemParametersInfoW(SPI_GETWORKAREA, 0, ctypes.byref(rc), 0):
        return int(rc.left), int(rc.top), int(rc.right), int(rc.bottom)
    return 0, 0, 1920, 1040


def get_virtual_screen_rect() -> tuple[int, int, int, int]:
    if USER32 is None:
        l, t, r, b = get_work_area()
        return l, t, max(200, r - l), max(200, b - t)
    vx = int(USER32.GetSystemMetrics(SM_XVIRTUALSCREEN))
    vy = int(USER32.GetSystemMetrics(SM_YVIRTUALSCREEN))
    vw = int(USER32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
    vh = int(USER32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
    if vw <= 0 or vh <= 0:
        l, t, r, b = get_work_area()
        return l, t, max(200, r - l), max(200, b - t)
    return vx, vy, vw, vh


def is_window_cloaked(hwnd: int) -> bool:
    if DWMAPI is None or not hwnd:
        return False
    cloaked = ctypes.c_int(0)
    hr = DWMAPI.DwmGetWindowAttribute(
        wintypes.HWND(hwnd),
        DWMWA_CLOAKED,
        ctypes.byref(cloaked),
        ctypes.sizeof(cloaked),
    )
    return hr == 0 and cloaked.value != 0


def find_window_at_point(
    x: int,
    y: int,
    *,
    exclude_pid: int | None = None,
    exclude_hwnds: set[int] | None = None,
) -> ActiveWindowContext | None:
    if USER32 is None:
        return None
    excluded = exclude_hwnds or set()
    matches: list[ActiveWindowContext] = []

    def _enum_cb(hwnd_raw, _lp) -> bool:
        hwnd = int(hwnd_raw or 0)
        if not hwnd or hwnd in excluded:
            return True
        if not is_window_visible_and_not_minimized(hwnd) or is_window_cloaked(hwnd):
            return True
        box = get_window_rect(hwnd)
        if box is None or box.w <= 20 or box.h <= 20:
            return True
        if not (box.x <= x < box.x + box.w and box.y <= y < box.y + box.h):
            return True
        pid = wintypes.DWORD(0)
        USER32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
        pid_int = int(pid.value)
        if exclude_pid is not None and pid_int == exclude_pid:
            return True
        title = get_window_title(hwnd)
        proc = get_process_name_for_pid(pid_int)
        matches.append(
            ActiveWindowContext(
                hwnd=hwnd,
                pid=pid_int,
                process_name=proc,
                title=title,
                bbox=box,
            )
        )
        return False

    cb = WNDENUMPROC(_enum_cb)
    USER32.EnumWindows(cb, 0)
    return matches[0] if matches else None


def crop_and_downscale_bgra(
    src_w: int,
    src_h: int,
    src_bgra: bytes,
    x: int,
    y: int,
    w: int,
    h: int,
    *,
    max_edge: int = 480,
) -> tuple[int, int, bytes]:
    """Crops a top-down BGRA buffer and downscales it via nearest-neighbor without external libs."""
    if src_w <= 0 or src_h <= 0 or not src_bgra:
        return 1, 1, b"\x00\x00\x00\xff"
    x0 = max(0, min(src_w - 1, int(x)))
    y0 = max(0, min(src_h - 1, int(y)))
    x1 = max(x0 + 1, min(src_w, x0 + max(1, int(w))))
    y1 = max(y0 + 1, min(src_h, y0 + max(1, int(h))))
    cw = x1 - x0
    ch = y1 - y0
    stride = src_w * 4

    scale = 1.0
    if max(cw, ch) > max_edge > 0:
        scale = float(max_edge) / float(max(cw, ch))
    out_w = max(1, int(round(cw * scale)))
    out_h = max(1, int(round(ch * scale)))

    if out_w == cw and out_h == ch:
        if x0 == 0 and y0 == 0 and cw == src_w and ch == src_h and len(src_bgra) == src_w * src_h * 4:
            return out_w, out_h, bytes(src_bgra)
        src_mv = memoryview(src_bgra)
        out = bytearray(out_w * out_h * 4)
        out_mv = memoryview(out)
        row_bytes = cw * 4
        x_off = x0 * 4
        for dy in range(ch):
            src_off = (y0 + dy) * stride + x_off
            dst_off = dy * row_bytes
            out_mv[dst_off : dst_off + row_bytes] = src_mv[src_off : src_off + row_bytes]
        out_mv.release()
        src_mv.release()
        return out_w, out_h, bytes(out)

    out = bytearray(out_w * out_h * 4)
    sy_list = [min(y1 - 1, y0 + (dy * ch) // out_h) for dy in range(out_h)]
    sx_list = [min(x1 - 1, x0 + (dx * cw) // out_w) for dx in range(out_w)]
    if len(src_bgra) >= src_w * src_h * 4 and (len(src_bgra) & 3) == 0:
        in_u32 = memoryview(src_bgra).cast("I")
        out_u32 = memoryview(out).cast("I")
        for dy, sy in enumerate(sy_list):
            row_px = sy * src_w
            dst_off = dy * out_w
            for dx, sx in enumerate(sx_list):
                out_u32[dst_off + dx] = in_u32[row_px + sx]
        out_u32.release()
        in_u32.release()
    else:
        for dy, sy in enumerate(sy_list):
            row_off = sy * stride
            dst_row_off = dy * out_w * 4
            for dx, sx in enumerate(sx_list):
                s_idx = row_off + sx * 4
                d_idx = dst_row_off + dx * 4
                out[d_idx : d_idx + 4] = src_bgra[s_idx : s_idx + 4]
    return out_w, out_h, bytes(out)


def get_window_rect(hwnd: int) -> BBox | None:
    if USER32 is None or not hwnd:
        return None
    rc = wintypes.RECT()
    # Prefer DWMWA_EXTENDED_FRAME_BOUNDS so invisible Windows 11 drop-shadow borders don't skew coordinates.
    if DWMAPI is not None:
        hr = DWMAPI.DwmGetWindowAttribute(
            wintypes.HWND(hwnd),
            DWMWA_EXTENDED_FRAME_BOUNDS,
            ctypes.byref(rc),
            ctypes.sizeof(rc),
        )
        if hr == 0 and (rc.right - rc.left) > 0 and (rc.bottom - rc.top) > 0:
            return BBox(
                x=int(rc.left),
                y=int(rc.top),
                w=max(0, int(rc.right - rc.left)),
                h=max(0, int(rc.bottom - rc.top)),
            )
    if not USER32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rc)):
        return None
    return BBox(x=int(rc.left), y=int(rc.top), w=max(0, int(rc.right - rc.left)), h=max(0, int(rc.bottom - rc.top)))


def is_window_visible_and_not_minimized(hwnd: int) -> bool:
    if USER32 is None or not hwnd:
        return False
    h = wintypes.HWND(hwnd)
    if not bool(USER32.IsWindowVisible(h)) or bool(USER32.IsIconic(h)):
        return False
    return not is_window_cloaked(hwnd)


def is_window_alive(hwnd: int) -> bool:
    if USER32 is None or not hwnd:
        return False
    return bool(USER32.IsWindow(wintypes.HWND(hwnd)))


def is_transient_owned_popup(fg_hwnd: int, target_hwnd: int) -> bool:
    """Returns True when fg_hwnd is a captionless popup/dropdown/tooltip owned by target_hwnd."""
    if USER32 is None or fg_hwnd <= 0 or target_hwnd <= 0 or fg_hwnd == target_hwnd:
        return False
    fg_h = wintypes.HWND(fg_hwnd)
    owner = int(USER32.GetWindow(fg_h, GW_OWNER) or 0)
    if owner != int(target_hwnd):
        return False
    style = int(USER32.GetWindowLongW(fg_h, GWL_STYLE))
    return (style & WS_CAPTION) == 0


def move_window_noactivate(hwnd: int, x: int, y: int, *, show: bool = True) -> bool:
    """Fast 0-allocation topmost move for an already painted layered overlay HWND."""
    if USER32 is None or not hwnd:
        return False
    flags = SWP_NOSIZE | SWP_NOACTIVATE | (SWP_SHOWWINDOW if show else 0)
    return bool(
        USER32.SetWindowPos(
            wintypes.HWND(hwnd),
            wintypes.HWND(HWND_TOPMOST),
            int(x),
            int(y),
            0,
            0,
            flags,
        )
    )


def get_foreground_hwnd() -> int:
    if USER32 is None:
        return 0
    return int(USER32.GetForegroundWindow() or 0)


def get_window_title(hwnd: int) -> str:
    if USER32 is None or not hwnd:
        return ""
    h = wintypes.HWND(hwnd)
    length = int(USER32.GetWindowTextLengthW(h))
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 2)
    USER32.GetWindowTextW(h, buf, len(buf))
    return buf.value


def get_process_name_for_pid(pid: int) -> str:
    if KERNEL32 is None or pid <= 0:
        return ""
    handle = KERNEL32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes.DWORD(pid))
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(512)
        buf = ctypes.create_unicode_buffer(512)
        if KERNEL32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return PureWindowsPath(buf.value).name
        return ""
    finally:
        KERNEL32.CloseHandle(handle)


def get_foreground_window_info() -> ActiveWindowContext | None:
    if USER32 is None:
        return None
    hwnd = get_foreground_hwnd()
    if not hwnd:
        return None
    pid = wintypes.DWORD(0)
    USER32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
    proc = get_process_name_for_pid(int(pid.value))
    title = get_window_title(hwnd)
    box = get_window_rect(hwnd)
    return ActiveWindowContext(
        hwnd=hwnd,
        pid=int(pid.value),
        process_name=proc,
        title=title,
        bbox=box,
    )


def parse_hex_rgb(hex_color: str, fallback: tuple[int, int, int] = (56, 189, 248)) -> tuple[int, int, int]:
    raw = (hex_color or "").strip().lstrip("#")
    if len(raw) == 6:
        try:
            return int(raw[0:2], 16), int(raw[2:4], 16), int(raw[4:6], 16)
        except ValueError:
            pass
    return fallback


def make_premultiplied_panel_bgra(
    w: int,
    h: int,
    *,
    fill_rgb: tuple[int, int, int],
    alpha: int,
    border_rgb: tuple[int, int, int] | None = None,
    border_px: int = 2,
) -> bytes:
    """Creates a top-down premultiplied BGRA buffer with optional crisp perimeter accent."""
    w = max(1, int(w))
    h = max(1, int(h))
    a = max(0, min(255, int(alpha)))
    r, g, b = fill_rgb
    fb = bytes(((b * a) // 255, (g * a) // 255, (r * a) // 255, a))

    if border_rgb is None or border_px <= 0:
        return fb * (w * h)

    br, bg, bb = border_rgb
    ba = min(255, max(a, 220))
    bb_px = bytes(((bb * ba) // 255, (bg * ba) // 255, (br * ba) // 255, ba))
    t = min(border_px, w // 2)
    full_border_row = bb_px * w
    mid_row = (bb_px * t) + (fb * max(0, w - 2 * t)) + (bb_px * t)
    top_h = min(border_px, h)
    bot_h = min(border_px, max(0, h - top_h))
    mid_h = max(0, h - top_h - bot_h)
    return (full_border_row * top_h) + (mid_row * mid_h) + (full_border_row * bot_h)


def _rasterize_text_alpha(w: int, h: int, text: str, *, font_px: int = 14, pad_x: int = 10, center: bool = False) -> bytes | None:
    """Rasters white anti-aliased Segoe UI text onto a black DIB and returns per-pixel alpha bytes."""
    if USER32 is None or GDI32 is None or not text or w <= 8 or h <= 8:
        return None
    screen_dc = USER32.GetDC(None)
    mem_dc = GDI32.CreateCompatibleDC(screen_dc)
    bmi = BITMAPINFO()
    bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth = w
    bmi.bmiHeader.biHeight = -h
    bmi.bmiHeader.biPlanes = 1
    bmi.bmiHeader.biBitCount = 32
    bmi.bmiHeader.biCompression = 0
    bits_ptr = ctypes.c_void_p()
    hbmp = GDI32.CreateDIBSection(mem_dc, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
    if not hbmp or not bits_ptr.value:
        GDI32.DeleteDC(mem_dc)
        USER32.ReleaseDC(None, screen_dc)
        return None
    old_bmp = GDI32.SelectObject(mem_dc, hbmp)
    hfont = GDI32.CreateFontW(-int(font_px), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 4, 0, "Segoe UI")
    old_font = GDI32.SelectObject(mem_dc, hfont) if hfont else None
    try:
        ctypes.memset(bits_ptr.value, 0, w * h * 4)
        GDI32.SetBkMode(mem_dc, TRANSPARENT_BK)
        GDI32.SetTextColor(mem_dc, 0x00FFFFFF)
        rc = wintypes.RECT(pad_x, 0, max(pad_x + 4, w - pad_x), h)
        flags = (DT_CENTER if center else DT_LEFT) | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS
        USER32.DrawTextW(mem_dc, text, -1, ctypes.byref(rc), flags)
        raw = ctypes.string_at(bits_ptr.value, w * h * 4)
        # Extract luminance/red channel (byte 2 of BGRA) cleanly
        return raw[2::4]
    finally:
        if old_font:
            GDI32.SelectObject(mem_dc, old_font)
        if hfont:
            GDI32.DeleteObject(hfont)
        GDI32.SelectObject(mem_dc, old_bmp)
        GDI32.DeleteObject(hbmp)
        GDI32.DeleteDC(mem_dc)
        USER32.ReleaseDC(None, screen_dc)


def render_text_badge_bgra(
    w: int,
    h: int,
    text: str,
    *,
    bg_rgb: tuple[int, int, int] = (11, 22, 42),
    bg_alpha: int = 215,
    border_rgb: tuple[int, int, int] = (56, 189, 248),
    text_rgb: tuple[int, int, int] = (240, 249, 255),
    font_px: int = 14,
    border_px: int = 2,
    center: bool = True,
) -> bytes:
    """Renders a crisp frosted glass badge with readable text in premultiplied BGRA."""
    w = max(8, int(w))
    h = max(8, int(h))
    buf = bytearray(
        make_premultiplied_panel_bgra(
            w,
            h,
            fill_rgb=bg_rgb,
            alpha=bg_alpha,
            border_rgb=border_rgb,
            border_px=border_px,
        )
    )
    mask = _rasterize_text_alpha(w, h, text, font_px=font_px, pad_x=10, center=center)
    if mask is not None and len(mask) == w * h:
        tr, tg, tb = text_rgb
        for i, cov in enumerate(mask):
            if cov == 0:
                continue
            off = i * 4
            a_src = cov / 255.0
            inv = 1.0 - a_src
            db, dg, dr, da = buf[off], buf[off + 1], buf[off + 2], buf[off + 3]
            buf[off] = min(255, int(tb * a_src + db * inv))
            buf[off + 1] = min(255, int(tg * a_src + dg * inv))
            buf[off + 2] = min(255, int(tr * a_src + dr * inv))
            buf[off + 3] = min(255, int(255.0 * a_src + da * inv))
    return bytes(buf)


def _composite_mask_label(
    buf: bytearray,
    w: int,
    h: int,
    label: str,
    *,
    lum: float = 1.0,
    dark_pill: bool = False,
) -> None:
    if not label or w < 120 or h < 26:
        return
    if dark_pill:
        pill_h = min(h - 2, 26)
        for y in range(2, pill_h):
            row_off = y * w * 4
            for x in range(2, w - 2):
                off = row_off + x * 4
                buf[off] = (buf[off] * 90) // 255
                buf[off + 1] = (buf[off + 1] * 90) // 255
                buf[off + 2] = (buf[off + 2] * 90) // 255
                buf[off + 3] = max(buf[off + 3], 185)
    mask = _rasterize_text_alpha(w, min(h, 30), label, font_px=13, pad_x=10, center=False)
    if mask is not None:
        text_lum = max(0.45, 0.35 + 0.65 * max(0.10, float(lum)))
        tr = int(round(224 * text_lum))
        tg = int(round(242 * text_lum))
        tb = int(round(254 * text_lum))
        for i, cov in enumerate(mask):
            if cov == 0:
                continue
            off = i * 4
            a_src = (cov / 255.0) * 0.92
            inv = 1.0 - a_src
            db, dg, dr, da = buf[off], buf[off + 1], buf[off + 2], buf[off + 3]
            buf[off] = min(255, int(tb * a_src + db * inv))
            buf[off + 1] = min(255, int(tg * a_src + dg * inv))
            buf[off + 2] = min(255, int(tr * a_src + dr * inv))
            buf[off + 3] = min(255, int(255.0 * a_src + da * inv))


def make_frosted_glass_mask_bgra(
    w: int,
    h: int,
    *,
    fill_rgb: tuple[int, int, int] = (14, 26, 48),
    alpha: int = 107,
    border_rgb: tuple[int, int, int] = (56, 189, 248),
    label: str = "",
    darkness: float = 0.75,
) -> bytes:
    """Creates a translucent or darkened frosted glass mask with adjustable darkness (up to 10x)."""
    w = max(16, int(w))
    h = max(12, int(h))
    a = max(0, min(255, int(alpha)))
    if a == 0:
        return b"\x00" * (w * h * 4)
    d = max(0.0, min(1.0, float(darkness)))
    lum = max(0.10, 1.0 - 0.90 * d)
    dim_fill = (
        int(round(fill_rgb[0] * lum)),
        int(round(fill_rgb[1] * lum)),
        int(round(fill_rgb[2] * lum)),
    )
    dim_border = (
        int(round(border_rgb[0] * lum)),
        int(round(border_rgb[1] * lum)),
        int(round(border_rgb[2] * lum)),
    )
    buf = bytearray(
        make_premultiplied_panel_bgra(
            w,
            h,
            fill_rgb=dim_fill,
            alpha=a,
            border_rgb=dim_border,
            border_px=1,
        )
    )
    # Soft frosted top highlight line (y == 1) scaled by lum
    if h > 6 and w > 6:
        spec_a = max(12, int(round(min(230, max(90, a + 45)) * lum)))
        sr = int(round(235 * lum))
        sg = int(round(248 * lum))
        sb = int(round(255 * lum))
        spec_px = bytes(((sb * spec_a) // 255, (sg * spec_a) // 255, (sr * spec_a) // 255, spec_a))
        row_off = w * 4 + 4
        span_len = w - 2
        buf[row_off : row_off + span_len * 4] = spec_px * span_len

    _composite_mask_label(buf, w, h, label, lum=lum, dark_pill=False)
    return bytes(buf)


def decode_png_to_bgra(png_bytes: bytes) -> tuple[int, int, bytes] | None:
    """Pure-Python decoder for non-interlaced 8-bit RGB/RGBA PNGs returning straight BGRA bytes."""
    if not png_bytes or len(png_bytes) < 33 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos = 8
    w = h = color_type = 0
    idat_parts: list[bytes] = []
    while pos + 12 <= len(png_bytes):
        chunk_len = int.from_bytes(png_bytes[pos : pos + 4], "big")
        ctype = png_bytes[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + chunk_len
        if data_end + 4 > len(png_bytes):
            return None
        chunk_data = png_bytes[data_start:data_end]
        pos = data_end + 4
        if ctype == b"IHDR":
            if len(chunk_data) != 13:
                return None
            w, h, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", chunk_data)
            if w < 1 or h < 1 or w > 4096 or h > 4096:
                return None
            if bit_depth != 8 or color_type not in (2, 6) or comp != 0 or flt != 0 or interlace != 0:
                return None
        elif ctype == b"IDAT":
            idat_parts.append(chunk_data)
        elif ctype == b"IEND":
            break

    if w <= 0 or h <= 0 or not idat_parts:
        return None
    try:
        raw = zlib.decompress(b"".join(idat_parts))
    except Exception:
        return None

    bpp = 3 if color_type == 2 else 4
    stride = w * bpp
    if len(raw) != h * (1 + stride):
        return None

    recon = bytearray(h * stride)
    prev_row = bytearray(stride)
    for y in range(h):
        src_row_off = y * (1 + stride)
        ftype = raw[src_row_off]
        scan = raw[src_row_off + 1 : src_row_off + 1 + stride]
        cur_row = bytearray(stride)
        if ftype == 0:
            cur_row[:] = scan
        elif ftype == 1:
            for i in range(stride):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (scan[i] + left) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                cur_row[i] = (scan[i] + prev_row[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = cur_row[i - bpp] if i >= bpp else 0
                cur_row[i] = (scan[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = cur_row[i - bpp] if i >= bpp else 0
                b = prev_row[i]
                c = prev_row[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa = abs(p - a)
                pb = abs(p - b)
                pc = abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur_row[i] = (scan[i] + pr) & 0xFF
        else:
            return None
        recon[y * stride : (y + 1) * stride] = cur_row
        prev_row = cur_row

    out = bytearray(w * h * 4)
    if bpp == 4:
        out[0::4] = recon[2::4]
        out[1::4] = recon[1::4]
        out[2::4] = recon[0::4]
        out[3::4] = recon[3::4]
    else:
        out[0::4] = recon[2::3]
        out[1::4] = recon[1::3]
        out[2::4] = recon[0::3]
        out[3::4] = b"\xff" * (w * h)
    return w, h, bytes(out)


def _load_image_gdiplus_bgra(path: Path) -> tuple[int, int, bytes] | None:
    if sys.platform != "win32":
        return None
    try:
        gdip = ctypes.windll.gdiplus
    except Exception:
        return None

    class _GdiplusStartupInput(ctypes.Structure):
        _fields_ = [
            ("GdiplusVersion", ctypes.c_uint32),
            ("DebugEventCallback", ctypes.c_void_p),
            ("SuppressBackgroundThread", ctypes.c_int),
            ("SuppressExternalCodecs", ctypes.c_int),
        ]

    class _RectI(ctypes.Structure):
        _fields_ = [
            ("X", ctypes.c_int),
            ("Y", ctypes.c_int),
            ("Width", ctypes.c_int),
            ("Height", ctypes.c_int),
        ]

    class _BitmapData(ctypes.Structure):
        _fields_ = [
            ("Width", ctypes.c_uint32),
            ("Height", ctypes.c_uint32),
            ("Stride", ctypes.c_int32),
            ("PixelFormat", ctypes.c_int32),
            ("Scan0", ctypes.c_void_p),
            ("Reserved", ctypes.c_void_p),
        ]

    token = ctypes.c_void_p()
    startup = _GdiplusStartupInput(1, None, 0, 0)
    if gdip.GdiplusStartup(ctypes.byref(token), ctypes.byref(startup), None) != 0:
        return None
    bitmap = ctypes.c_void_p()
    try:
        if gdip.GdipCreateBitmapFromFile(str(path), ctypes.byref(bitmap)) != 0 or not bitmap.value:
            return None
        iw = ctypes.c_uint32(0)
        ih = ctypes.c_uint32(0)
        gdip.GdipGetImageWidth(bitmap, ctypes.byref(iw))
        gdip.GdipGetImageHeight(bitmap, ctypes.byref(ih))
        w, h = int(iw.value), int(ih.value)
        if w < 1 or h < 1 or w > 4096 or h > 4096:
            return None
        bdata = _BitmapData()
        rect = _RectI(0, 0, w, h)
        # ImageLockModeRead = 1, PixelFormat32bppARGB = 0x26200A
        if gdip.GdipBitmapLockBits(bitmap, ctypes.byref(rect), 1, 0x26200A, ctypes.byref(bdata)) != 0:
            return None
        try:
            stride = int(bdata.Stride)
            row_bytes = w * 4
            if stride == row_bytes:
                raw = ctypes.string_at(bdata.Scan0, row_bytes * h)
            else:
                buf = bytearray(row_bytes * h)
                base_addr = int(bdata.Scan0)
                for y in range(h):
                    row = ctypes.string_at(base_addr + y * stride, row_bytes)
                    buf[y * row_bytes : (y + 1) * row_bytes] = row
                raw = bytes(buf)
            return w, h, raw
        finally:
            gdip.GdipBitmapUnlockBits(bitmap, ctypes.byref(bdata))
    except Exception:
        return None
    finally:
        if bitmap.value:
            gdip.GdipDisposeImage(bitmap)
        gdip.GdiplusShutdown(token)


def load_image_file_bgra(path: Path | str) -> tuple[int, int, bytes] | None:
    """Loads an image file into straight BGRA bytes (GDI+ fast path + pure-Python PNG fallback)."""
    p = Path(path)
    if not p.is_file():
        return None
    gdi_res = _load_image_gdiplus_bgra(p)
    if gdi_res is not None:
        return gdi_res
    try:
        return decode_png_to_bgra(p.read_bytes())
    except Exception:
        return None


def render_photo_mask_bgra(
    w: int,
    h: int,
    src_w: int,
    src_h: int,
    src_bgra: bytes,
    *,
    alpha: int = 180,
    darkness: float = 0.5,
    border_rgb: tuple[int, int, int] = (56, 189, 248),
    label: str = "",
) -> bytes:
    """Renders an aspect-fill cropped photo mask in premultiplied BGRA with up to 10x darkening."""
    w = max(16, int(w))
    h = max(12, int(h))
    a = max(0, min(255, int(alpha)))
    if a == 0:
        return b"\x00" * (w * h * 4)
    if src_w < 1 or src_h < 1 or len(src_bgra) < src_w * src_h * 4:
        return make_frosted_glass_mask_bgra(w, h, alpha=a, border_rgb=border_rgb, label=label, darkness=darkness)

    d = max(0.0, min(1.0, float(darkness)))
    border_lum = max(0.10, 1.0 - 0.90 * d)

    scale = max(w / float(src_w), h / float(src_h))
    crop_w = min(float(src_w), w / scale)
    crop_h = min(float(src_h), h / scale)
    x0 = (src_w - crop_w) * 0.5
    y0 = (src_h - crop_h) * 0.5
    xs = [min(src_w - 1, max(0, int(x0 + (dx + 0.5) / scale))) * 4 for dx in range(w)]

    buf = bytearray(w * h * 4)
    src_mv = memoryview(src_bgra)
    src_row_bytes = src_w * 4
    dst_row_bytes = w * 4
    for dy in range(h):
        sy = min(src_h - 1, max(0, int(y0 + (dy + 0.5) / scale)))
        row_src_off = sy * src_row_bytes
        row_dst_off = dy * dst_row_bytes
        for dx, sx_off in enumerate(xs):
            so = row_src_off + sx_off
            do = row_dst_off + dx * 4
            buf[do : do + 4] = src_mv[so : so + 4]

    # Keep custom photo at natural brightness (never darkened by mask_darkness; alpha still scales opacity cleanly)
    scale_f = a / 255.0
    lut = bytes(min(255, int(round(v * scale_f))) for v in range(256))
    buf[0::4] = bytes(buf[0::4]).translate(lut)
    buf[1::4] = bytes(buf[1::4]).translate(lut)
    buf[2::4] = bytes(buf[2::4]).translate(lut)
    buf[3::4] = bytes([a]) * (w * h)

    # 1px darkened border frame
    br = int(round(border_rgb[0] * border_lum))
    bg = int(round(border_rgb[1] * border_lum))
    bb = int(round(border_rgb[2] * border_lum))
    ba = max(a, min(255, int(round(220 * max(0.25, border_lum)))))
    b_px = bytes(((bb * ba) // 255, (bg * ba) // 255, (br * ba) // 255, ba))
    buf[0 : w * 4] = b_px * w
    buf[(h - 1) * w * 4 : h * w * 4] = b_px * w
    for y in range(1, h - 1):
        ro = y * w * 4
        buf[ro : ro + 4] = b_px
        buf[ro + (w - 1) * 4 : ro + w * 4] = b_px

    _composite_mask_label(buf, w, h, label, lum=1.0, dark_pill=True)
    return bytes(buf)


def update_layered_window_bgra(hwnd: int, x: int, y: int, w: int, h: int, bgra_bytes: bytes) -> bool:
    if USER32 is None or GDI32 is None or not hwnd:
        return False
    expected = w * h * 4
    if len(bgra_bytes) != expected:
        raise ValueError(f"Expected {expected} BGRA bytes, got {len(bgra_bytes)}")

    screen_dc = USER32.GetDC(None)
    mem_dc = GDI32.CreateCompatibleDC(screen_dc)
    bmi = BITMAPINFO()
    bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth = w
    bmi.bmiHeader.biHeight = -h  # top-down
    bmi.bmiHeader.biPlanes = 1
    bmi.bmiHeader.biBitCount = 32
    bmi.bmiHeader.biCompression = 0

    bits_ptr = ctypes.c_void_p()
    hbmp = GDI32.CreateDIBSection(mem_dc, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
    if not hbmp or not bits_ptr.value:
        GDI32.DeleteDC(mem_dc)
        USER32.ReleaseDC(None, screen_dc)
        return False

    old = GDI32.SelectObject(mem_dc, hbmp)
    try:
        ctypes.memmove(bits_ptr.value, bgra_bytes, expected)
        pt_dst = POINT(x, y)
        sz = SIZE(w, h)
        pt_src = POINT(0, 0)
        blend = BLENDFUNCTION(AC_SRC_OVER, 0, 255, AC_SRC_ALPHA)
        return bool(
            USER32.UpdateLayeredWindow(
                wintypes.HWND(hwnd),
                screen_dc,
                ctypes.byref(pt_dst),
                ctypes.byref(sz),
                mem_dc,
                ctypes.byref(pt_src),
                0,
                ctypes.byref(blend),
                ULW_ALPHA,
            )
        )
    finally:
        GDI32.SelectObject(mem_dc, old)
        GDI32.DeleteObject(hbmp)
        GDI32.DeleteDC(mem_dc)
        USER32.ReleaseDC(None, screen_dc)


def encode_bgra_to_png(w: int, h: int, bgra_bytes: bytes) -> bytes:
    """Encodes raw top-down BGRA bytes to PNG using stdlib zlib with fast slice swizzling."""
    stride = w * 4
    total = h * stride
    src = memoryview(bgra_bytes)[:total]
    rgba_flat = bytearray(total)
    rgba_flat[0::4] = src[2::4]
    rgba_flat[1::4] = src[1::4]
    rgba_flat[2::4] = src[0::4]
    rgba_flat[3::4] = b"\xff" * (w * h)
    src.release()

    dst_stride = stride + 1
    raw_buf = bytearray(h * dst_stride)
    flat_mv = memoryview(rgba_flat)
    for y in range(h):
        dst_off = y * dst_stride
        src_off = y * stride
        raw_buf[dst_off + 1 : dst_off + dst_stride] = flat_mv[src_off : src_off + stride]
    flat_mv.release()

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw_buf, level=4)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


_CLASS_LOCK = threading.Lock()
_CLASS_TRAMPOLINES: dict[str, WNDPROC] = {}
_CLASS_HANDLERS: dict[str, Callable[[int, int, int, int], int]] = {}
_CLASS_ATOMS: dict[str, int] = {}


def register_window_class(class_name: str, wnd_proc: Any) -> int:
    """Registers a Win32 window class once with a permanent trampoline so recycled instances never UAF WNDPROC."""
    if USER32 is None or KERNEL32 is None:
        return 0
    with _CLASS_LOCK:
        _CLASS_HANDLERS[class_name] = wnd_proc
        existing_atom = _CLASS_ATOMS.get(class_name)
        if existing_atom:
            return existing_atom

        def _trampoline(hwnd: int, msg: int, wp: int, lp: int) -> int:
            handler = _CLASS_HANDLERS.get(class_name)
            if handler is not None:
                try:
                    return int(handler(hwnd, msg, wp, lp))
                except Exception:
                    pass
            return int(USER32.DefWindowProcW(hwnd, msg, wp, lp))

        trampoline_ref = WNDPROC(_trampoline)
        hinst = KERNEL32.GetModuleHandleW(None)
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = trampoline_ref
        wc.hInstance = hinst
        wc.lpszClassName = class_name
        atom = int(USER32.RegisterClassExW(ctypes.byref(wc)) or 0)
        # Always pin the trampoline permanently once passed to Win32 (even on ERROR_CLASS_ALREADY_EXISTS).
        _CLASS_TRAMPOLINES[class_name] = trampoline_ref
        if atom:
            _CLASS_ATOMS[class_name] = atom
        return atom


class WinEventWatcher:
    """Runs SetWinEventHook (+ optional lightweight WH_MOUSE_LL scroll/click wake) on one Win32 message thread."""

    def __init__(
        self,
        callback: Callable[..., None],
        *,
        on_scroll_or_click: Callable[[int], None] | None = None,
    ) -> None:
        self._callback = callback
        try:
            sig = inspect.signature(callback)
            pos_count = sum(
                1
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            )
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            self._pass_obj_ids = has_varargs or pos_count >= 4
        except Exception:
            self._pass_obj_ids = False
        self._on_scroll_or_click = on_scroll_or_click
        self._thread: threading.Thread | None = None
        self._thread_id: int = 0
        self._hooks: list[int] = []
        self._mouse_hook: int = 0
        self._proc_ref: WINEVENTPROC | None = None
        self._mouse_proc_ref: HOOKPROC | None = None
        self._ready = threading.Event()

    def start(self) -> None:
        if USER32 is None or self._thread is not None:
            return
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, name="ZeroNoiseWinEvent", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)

    def _run(self) -> None:
        assert USER32 is not None and KERNEL32 is not None
        self._thread_id = int(ctypes.windll.kernel32.GetCurrentThreadId())

        def _handler(_hook, event, hwnd, id_obj, id_child, _ev_thread, _ev_ms) -> None:
            ev_i = int(event)
            obj_i = int(id_obj)
            if ev_i == EVENT_OBJECT_LOCATIONCHANGE and obj_i in (OBJID_CURSOR, OBJID_CARET):
                return
            try:
                if self._pass_obj_ids:
                    self._callback(ev_i, int(hwnd or 0), obj_i, int(id_child))
                else:
                    self._callback(ev_i, int(hwnd or 0))
            except Exception:
                pass

        self._proc_ref = WINEVENTPROC(_handler)
        flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        for ev_min, ev_max in (
            (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MINIMIZEEND),
            (EVENT_OBJECT_DESTROY, EVENT_OBJECT_VALUECHANGE),
        ):
            hk = USER32.SetWinEventHook(ev_min, ev_max, None, self._proc_ref, 0, 0, flags)
            if hk:
                self._hooks.append(int(hk))

        if self._on_scroll_or_click is not None:
            cb_input = self._on_scroll_or_click

            def _mouse_proc(n_code: int, wp: int, lp: int) -> int:
                if n_code >= 0 and wp in (WM_MOUSEWHEEL, WM_MOUSEHWHEEL, WM_LBUTTONUP):
                    try:
                        cb_input(int(wp))
                    except Exception:
                        pass
                return int(USER32.CallNextHookEx(None, n_code, wp, lp))

            self._mouse_proc_ref = HOOKPROC(_mouse_proc)
            mhk = USER32.SetWindowsHookExW(WH_MOUSE_LL, self._mouse_proc_ref, None, 0)
            if mhk:
                self._mouse_hook = int(mhk)

        self._ready.set()
        msg = MSG()
        while USER32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            USER32.TranslateMessage(ctypes.byref(msg))
            USER32.DispatchMessageW(ctypes.byref(msg))

        if self._mouse_hook:
            USER32.UnhookWindowsHookEx(wintypes.HANDLE(self._mouse_hook))
            self._mouse_hook = 0
        for hk in self._hooks:
            USER32.UnhookWinEvent(wintypes.HANDLE(hk))
        self._hooks.clear()

    def stop(self) -> None:
        if USER32 is not None and self._thread_id:
            USER32.PostThreadMessageW(wintypes.DWORD(self._thread_id), WM_QUIT, 0, 0)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class CoreWorkerClient:
    """Shared HTTP + /ws/hub client for native Windows 11 workers reading token via DPAPI."""

    def __init__(
        self,
        *,
        worker_id: str,
        role: str,
        topics: list[str] | None = None,
        env: EnvOverrides | None = None,
    ) -> None:
        self.cfg_mgr = ConfigManager(env)
        rt = self.cfg_mgr.get_runtime()
        backend = WindowsDpapiBackend(self.cfg_mgr.data_dir)
        sec = SecretManager(
            backend,
            env_engine_keys=self.cfg_mgr.env.effective_engine_keys(),
            env_api_token=self.cfg_mgr.env.api_token,
        )
        self.api_token = sec.get_or_create_api_token()
        self.base_http = f"http://{rt.host}:{rt.port}"
        self.base_ws = f"ws://{rt.host}:{rt.port}"
        self.worker_id = worker_id
        self.role = role
        self.topics = topics or ["*"]
        self._http = httpx.Client(
            base_url=self.base_http,
            headers={"X-ZeroNoise-Token": self.api_token},
            trust_env=False,
            timeout=5.0,
        )

    def close(self) -> None:
        self._http.close()

    def get(self, path: str) -> dict[str, Any]:
        resp = self._http.get(path)
        resp.raise_for_status()
        return dict(resp.json())

    def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self._http.post(path, json=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def put(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self._http.put(path, json=payload)
        resp.raise_for_status()
        return dict(resp.json())

    def classify_fast(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not items:
            return []
        res = self.post("/api/classify", {"items": items, "fast_only": True})
        return list(res.get("results") or [])

    def hub_ws_url(self) -> str:
        topics_str = ",".join(self.topics)
        return (
            f"{self.base_ws}/ws/hub?worker={self.worker_id}&role={self.role}"
            f"&topics={topics_str}&token={self.api_token}"
        )

    async def run_ws_loop(
        self,
        *,
        on_event: Callable[[dict[str, Any]], None],
        stop_event: threading.Event,
        outgoing_queue: asyncio.Queue[dict[str, Any]] | None = None,
    ) -> None:
        import websockets

        url = self.hub_ws_url()
        while not stop_event.is_set():
            try:
                async with websockets.connect(url) as ws:
                    await ws.send(
                        json.dumps(
                            {
                                "type": "heartbeat",
                                "payload": {"pid": os.getpid(), "metrics": {}},
                            }
                        )
                    )
                    last_hb = time.monotonic()
                    while not stop_event.is_set():
                        if outgoing_queue is not None:
                            while not outgoing_queue.empty():
                                msg = outgoing_queue.get_nowait()
                                await ws.send(json.dumps(msg))
                        if (time.monotonic() - last_hb) >= 15.0:
                            last_hb = time.monotonic()
                            await ws.send(
                                json.dumps(
                                    {
                                        "type": "heartbeat",
                                        "payload": {"pid": os.getpid()},
                                    }
                                )
                            )
                        try:
                            raw = await asyncio.wait_for(ws.recv(), timeout=0.4)
                            data = json.loads(raw)
                            if isinstance(data, dict):
                                on_event(data)
                        except asyncio.TimeoutError:
                            continue
            except Exception:
                await asyncio.sleep(1.5)
