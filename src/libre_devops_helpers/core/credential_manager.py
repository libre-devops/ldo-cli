"""Read, write and delete a generic credential in Windows Credential Manager, through ctypes.

A generic credential belongs to the signed-in Windows account, which is the only one that
can read it, and stays on this machine. Windows only: the Windows CI job tests it.
"""

from __future__ import annotations

import contextlib
import ctypes
import time
from collections.abc import Iterator
from typing import Any

_GENERIC = 1
_LOCAL_MACHINE = 2  # kept for this account on this machine, and never roamed to another
_NOT_FOUND = 1168
_TURN_WAIT = 10_000  # milliseconds: a turn takes a few
_GIVEN, _ABANDONED = 0x00, 0x80  # what a wait ends with when the lock is ours
_SETTLE = 0.25  # seconds


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


class _Credential(ctypes.Structure):
    """CREDENTIALW."""

    _fields_ = [
        ("flags", ctypes.c_uint32),
        ("type", ctypes.c_uint32),
        ("target", ctypes.c_wchar_p),
        ("comment", ctypes.c_wchar_p),
        ("last_written", _FileTime),
        ("blob_size", ctypes.c_uint32),
        ("blob", ctypes.c_void_p),
        ("persist", ctypes.c_uint32),
        ("attribute_count", ctypes.c_uint32),
        ("attributes", ctypes.c_void_p),
        ("target_alias", ctypes.c_wchar_p),
        ("user", ctypes.c_wchar_p),
    ]


def read(target: str) -> bytes | None:  # pragma: no cover - Windows only
    """The bytes kept under ``target``, or None when there is no such credential."""
    library = _library()
    found = ctypes.POINTER(_Credential)()
    if not library.CredReadW(target, _GENERIC, 0, ctypes.byref(found)):
        if _last_error() == _NOT_FOUND:
            return None
        raise _error()
    credential = found.contents
    try:
        return ctypes.string_at(credential.blob, credential.blob_size) if credential.blob else b""
    finally:
        if credential.blob:  # what is freed is not cleared
            ctypes.memset(credential.blob, 0, credential.blob_size)
        library.CredFree(found)


def write(target: str, user: str, blob: bytes) -> None:  # pragma: no cover - Windows only
    """Keep ``blob`` under ``target``, replacing what was there."""
    source = ctypes.create_string_buffer(blob, len(blob))
    credential = _Credential(
        type=_GENERIC,
        target=target,
        blob_size=len(blob),
        blob=ctypes.cast(source, ctypes.c_void_p),
        persist=_LOCAL_MACHINE,
        user=user,
    )
    try:
        if not _library().CredWriteW(ctypes.byref(credential), 0):
            raise _error()
    finally:
        ctypes.memset(source, 0, len(blob))


def delete(target: str) -> bool:  # pragma: no cover - Windows only
    """Remove ``target``. True when there was one."""
    if _library().CredDeleteW(target, _GENERIC, 0):
        return True
    if _last_error() == _NOT_FOUND:
        return False
    raise _error()


@contextlib.contextmanager
def turn(name: str) -> Iterator[None]:  # pragma: no cover - Windows only
    """Hold the lock (a named mutex) called ``name``, once whoever has it lets go.

    It guards against a rare fault, so one that cannot be had, as when a program that has it
    hangs, is done without.
    """
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel.WaitForSingleObject.restype = ctypes.c_uint32
    kernel.ReleaseMutex.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    lock = kernel.CreateMutexW(None, False, name)
    held = bool(lock) and kernel.WaitForSingleObject(lock, _TURN_WAIT) in (_GIVEN, _ABANDONED)
    try:
        yield
    finally:
        if held:
            kernel.ReleaseMutex(lock)
        if lock:
            kernel.CloseHandle(lock)


def settle() -> None:  # pragma: no cover - Windows only
    """Wait until a read shows what Windows keeps.

    While another program changes a credential, reads come from memory, which can differ from
    what is on the disk. On the slowest machine it was measured on, that was over in 50 ms.
    """
    time.sleep(_SETTLE)


def _library() -> Any:  # pragma: no cover - Windows only
    # use_last_error keeps the call's error code, which a later call could overwrite.
    library = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    library.CredReadW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.POINTER(_Credential)),
    ]
    library.CredWriteW.argtypes = [ctypes.POINTER(_Credential), ctypes.c_uint32]
    library.CredDeleteW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
    library.CredFree.argtypes = [ctypes.c_void_p]
    library.CredFree.restype = None
    return library


def _last_error() -> int:  # pragma: no cover - Windows only
    return int(ctypes.get_last_error())  # type: ignore[attr-defined]


def _error() -> OSError:  # pragma: no cover - Windows only
    error: OSError = ctypes.WinError(_last_error())  # type: ignore[attr-defined]
    return error
