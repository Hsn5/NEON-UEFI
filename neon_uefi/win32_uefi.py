"""Windows UEFI NVRAM backend via Win32/NT APIs + in-memory Mock backend."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import re
import struct
import sys
import uuid
from dataclasses import dataclass, field
from typing import Protocol

from .efi_struct import (
    EFI_GLOBAL_VARIABLE_GUID,
    EFI_GLOBAL_VARIABLE_UUID,
    LOAD_OPTION_ACTIVE,
    BootEntry,
)

# Win32 / NT Constants
SE_PRIVILEGE_ENABLED = 0x00000002
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ENVVAR_NOT_FOUND = 203
ERROR_NOT_ALL_ASSIGNED = 1300
ERROR_PRIVILEGE_NOT_HELD = 1314
STATUS_BUFFER_TOO_SMALL = 0xC0000023

VARIABLE_ATTRIBUTE_NON_VOLATILE = 0x00000001
VARIABLE_ATTRIBUTE_BOOTSERVICE_ACCESS = 0x00000002
VARIABLE_ATTRIBUTE_RUNTIME_ACCESS = 0x00000004
DEFAULT_NV_ATTRS = (
    VARIABLE_ATTRIBUTE_NON_VOLATILE
    | VARIABLE_ATTRIBUTE_BOOTSERVICE_ACCESS
    | VARIABLE_ATTRIBUTE_RUNTIME_ACCESS
)

OS_INDICATIONS_BOOT_TO_FW_UI = 0x0000000000000001

_BOOT_NAME_RE = re.compile(r"^Boot([0-9A-Fa-f]{4})$")


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


def _setup_win32():
    if sys.platform != "win32":
        return None, None, None, None

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    # kernel32
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.GetFirmwareType.argtypes = [ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetFirmwareType.restype = wintypes.BOOL

    kernel32.GetFirmwareEnvironmentVariableExW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetFirmwareEnvironmentVariableExW.restype = wintypes.DWORD

    kernel32.SetFirmwareEnvironmentVariableExW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.SetFirmwareEnvironmentVariableExW.restype = wintypes.BOOL

    # advapi32
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.LookupPrivilegeValueW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.POINTER(LUID),
    ]
    advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL

    advapi32.AdjustTokenPrivileges.argtypes = [
        wintypes.HANDLE,
        wintypes.BOOL,
        ctypes.POINTER(TOKEN_PRIVILEGES),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

    # ntdll
    ntdll.NtEnumerateSystemEnvironmentValuesEx.argtypes = [
        wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtEnumerateSystemEnvironmentValuesEx.restype = ctypes.c_uint32

    # shell32
    shell32.IsUserAnAdmin.argtypes = []
    shell32.IsUserAnAdmin.restype = wintypes.BOOL

    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = wintypes.HINSTANCE

    return kernel32, advapi32, ntdll, shell32


_KERNEL32, _ADVAPI32, _NTDLL, _SHELL32 = _setup_win32()


def is_admin() -> bool:
    if _SHELL32 is None:
        return False
    return bool(_SHELL32.IsUserAnAdmin())


def relaunch_as_admin(args: list[str] | None = None) -> bool:
    if _SHELL32 is None:
        return False
    params = " ".join(f'"{a}"' if " " in a else a for a in (args or sys.argv))
    res = _SHELL32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return int(res) > 32


def get_firmware_type() -> str:
    if _KERNEL32 is None:
        return "Non-Windows"
    fw = wintypes.DWORD(0)
    if not _KERNEL32.GetFirmwareType(ctypes.byref(fw)):
        return "Unknown"
    return {1: "BIOS (Legacy)", 2: "UEFI"}.get(fw.value, f"Unknown ({fw.value})")


def enable_system_environment_privilege() -> tuple[bool, str]:
    """Enable SeSystemEnvironmentPrivilege on the current process token."""
    if _KERNEL32 is None or _ADVAPI32 is None:
        return False, "Win32 APIs unavailable on this platform"

    token = wintypes.HANDLE()
    if not _ADVAPI32.OpenProcessToken(
        _KERNEL32.GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        ctypes.byref(token),
    ):
        err = ctypes.get_last_error()
        return False, f"OpenProcessToken failed (err={err})"

    try:
        luid = LUID()
        if not _ADVAPI32.LookupPrivilegeValueW(None, "SeSystemEnvironmentPrivilege", ctypes.byref(luid)):
            err = ctypes.get_last_error()
            return False, f"LookupPrivilegeValueW failed (err={err})"

        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

        ctypes.set_last_error(0)
        ok = _ADVAPI32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        err = ctypes.get_last_error()
        if not ok or err != 0:
            if err == ERROR_NOT_ALL_ASSIGNED:
                return False, "SeSystemEnvironmentPrivilege not assigned (run as Administrator)"
            return False, f"AdjustTokenPrivileges failed (err={err})"
        return True, "SeSystemEnvironmentPrivilege enabled"
    finally:
        _KERNEL32.CloseHandle(token)


@dataclass
class BootState:
    firmware_type: str
    is_admin: bool
    privilege_ok: bool
    privilege_msg: str
    boot_order: list[int] = field(default_factory=list)
    boot_current: int | None = None
    boot_next: int | None = None
    timeout: int | None = None
    entries: dict[int, BootEntry] = field(default_factory=dict)
    is_demo: bool = False


class NvramBackend(Protocol):
    is_demo: bool

    def load_state(self) -> BootState: ...
    def set_boot_order(self, order: list[int]) -> None: ...
    def set_boot_next(self, boot_id: int | None) -> None: ...
    def set_timeout(self, seconds: int) -> None: ...
    def save_entry(self, entry: BootEntry) -> None: ...
    def delete_entry(self, boot_id: int) -> None: ...
    def toggle_active(self, boot_id: int) -> bool: ...
    def allocate_boot_id(self, existing: set[int]) -> int: ...
    def set_boot_to_fw_ui(self) -> None: ...
    def export_backup_json(self, path: str) -> int: ...
    def import_backup_json(self, path: str) -> dict: ...


class Win32NvramManager:
    """Real Windows UEFI NVRAM manager backed by kernel32 + ntdll."""

    is_demo = False

    def __init__(self) -> None:
        self.priv_ok, self.priv_msg = enable_system_environment_privilege()

    def refresh_privilege(self) -> tuple[bool, str]:
        self.priv_ok, self.priv_msg = enable_system_environment_privilege()
        return self.priv_ok, self.priv_msg

    def get_variable(self, name: str, guid: str = EFI_GLOBAL_VARIABLE_GUID) -> tuple[bytes, int]:
        if _KERNEL32 is None:
            raise OSError("Win32 APIs unavailable")

        size = 4096
        while size <= 1024 * 1024:
            buf = ctypes.create_string_buffer(size)
            attrs = wintypes.DWORD(0)
            ctypes.set_last_error(0)
            read_len = _KERNEL32.GetFirmwareEnvironmentVariableExW(
                name, guid, buf, size, ctypes.byref(attrs)
            )
            err = ctypes.get_last_error()
            if read_len > 0:
                return buf.raw[:read_len], attrs.value
            if err == ERROR_INSUFFICIENT_BUFFER:
                size *= 2
                continue
            if err == ERROR_ENVVAR_NOT_FOUND:
                raise KeyError(f"UEFI variable not found: {name}")
            if err == ERROR_PRIVILEGE_NOT_HELD:
                raise PermissionError("SeSystemEnvironmentPrivilege required (run as Administrator)")
            raise OSError(err, f"GetFirmwareEnvironmentVariableExW({name}) failed (err={err})")
        raise OSError(f"Variable {name} exceeds 1MB buffer limit")

    def set_variable(
        self,
        name: str,
        data: bytes,
        attributes: int = DEFAULT_NV_ATTRS,
        guid: str = EFI_GLOBAL_VARIABLE_GUID,
    ) -> None:
        if _KERNEL32 is None:
            raise OSError("Win32 APIs unavailable")
        buf = ctypes.create_string_buffer(data, len(data)) if data else None
        ctypes.set_last_error(0)
        ok = _KERNEL32.SetFirmwareEnvironmentVariableExW(name, guid, buf, len(data), attributes)
        err = ctypes.get_last_error()
        if not ok:
            if err == ERROR_PRIVILEGE_NOT_HELD:
                raise PermissionError("SeSystemEnvironmentPrivilege required (run as Administrator)")
            raise OSError(err, f"SetFirmwareEnvironmentVariableExW({name}) failed (err={err})")

    def delete_variable(self, name: str, guid: str = EFI_GLOBAL_VARIABLE_GUID) -> None:
        self.set_variable(name, b"", DEFAULT_NV_ATTRS, guid)

    def enumerate_boot_ids(self) -> list[int]:
        """Enumerate all Boot#### variables using NtEnumerateSystemEnvironmentValuesEx."""
        if _NTDLL is not None:
            ids = self._nt_enumerate_boot_ids()
            if ids is not None:
                return sorted(ids)

        # Fallback to BootOrder + BootCurrent + BootNext
        found: set[int] = set()
        for var in ("BootOrder",):
            try:
                raw, _ = self.get_variable(var)
                for i in range(0, len(raw) - 1, 2):
                    found.add(struct.unpack_from("<H", raw, i)[0])
            except (KeyError, OSError):
                pass
        for var in ("BootCurrent", "BootNext"):
            try:
                raw, _ = self.get_variable(var)
                if len(raw) >= 2:
                    found.add(struct.unpack_from("<H", raw, 0)[0])
            except (KeyError, OSError):
                pass
        return sorted(found)

    def _nt_enumerate_boot_ids(self) -> set[int] | None:
        size = wintypes.ULONG(65536)
        for _ in range(5):
            buf = ctypes.create_string_buffer(size.value)
            status = _NTDLL.NtEnumerateSystemEnvironmentValuesEx(1, buf, ctypes.byref(size))
            if status == 0:
                raw = buf.raw[: size.value]
                return self._parse_nt_var_names(raw)
            if status == STATUS_BUFFER_TOO_SMALL:
                size = wintypes.ULONG(max(size.value * 2, 65536))
                continue
            return None
        return None

    @staticmethod
    def _parse_nt_var_names(raw: bytes) -> set[int]:
        """Walk VARIABLE_NAME structures: NextEntryOffset(4), VendorGuid(16), Name(WCHAR[])."""
        ids: set[int] = set()
        offset = 0
        target_guid = EFI_GLOBAL_VARIABLE_UUID.bytes_le
        while offset + 20 <= len(raw):
            next_off = struct.unpack_from("<I", raw, offset)[0]
            vguid = raw[offset + 4 : offset + 20]
            name_start = offset + 20
            name_end = next_off + offset if next_off else len(raw)
            if vguid == target_guid:
                chunk = raw[name_start:name_end]
                # Find UTF-16LE null terminator
                nul = -1
                for i in range(0, len(chunk) - 1, 2):
                    if chunk[i : i + 2] == b"\x00\x00":
                        nul = i
                        break
                if nul >= 0:
                    name = chunk[:nul].decode("utf-16-le", errors="ignore")
                    m = _BOOT_NAME_RE.match(name)
                    if m:
                        ids.add(int(m.group(1), 16))
            if next_off == 0:
                break
            offset += next_off
        return ids

    def load_state(self) -> BootState:
        self.refresh_privilege()
        state = BootState(
            firmware_type=get_firmware_type(),
            is_admin=is_admin(),
            privilege_ok=self.priv_ok,
            privilege_msg=self.priv_msg,
            is_demo=False,
        )
        if not self.priv_ok:
            return state

        try:
            raw_order, _ = self.get_variable("BootOrder")
            state.boot_order = [
                struct.unpack_from("<H", raw_order, i)[0] for i in range(0, len(raw_order) - 1, 2)
            ]
        except KeyError:
            state.boot_order = []

        for attr, var in (("boot_current", "BootCurrent"), ("boot_next", "BootNext"), ("timeout", "Timeout")):
            try:
                raw, _ = self.get_variable(var)
                if len(raw) >= 2:
                    setattr(state, attr, struct.unpack_from("<H", raw, 0)[0])
            except KeyError:
                setattr(state, attr, None)

        all_ids = set(state.boot_order) | set(self.enumerate_boot_ids())
        if state.boot_current is not None:
            all_ids.add(state.boot_current)
        if state.boot_next is not None:
            all_ids.add(state.boot_next)

        for bid in sorted(all_ids):
            try:
                raw, _ = self.get_variable(f"Boot{bid:04X}")
                state.entries[bid] = BootEntry.from_bytes(bid, raw)
            except (KeyError, ValueError):
                continue

        return state

    def set_boot_order(self, order: list[int]) -> None:
        packed = b"".join(struct.pack("<H", bid) for bid in order)
        self.set_variable("BootOrder", packed)

    def set_boot_next(self, boot_id: int | None) -> None:
        if boot_id is None:
            try:
                self.delete_variable("BootNext")
            except KeyError:
                pass
        else:
            self.set_variable("BootNext", struct.pack("<H", boot_id))

    def set_timeout(self, seconds: int) -> None:
        val = max(0, min(65535, int(seconds)))
        self.set_variable("Timeout", struct.pack("<H", val))

    def save_entry(self, entry: BootEntry) -> None:
        self.set_variable(entry.boot_name, entry.to_bytes())

    def delete_entry(self, boot_id: int) -> None:
        state = self.load_state()
        new_order = [b for b in state.boot_order if b != boot_id]
        if new_order != state.boot_order:
            self.set_boot_order(new_order)
        if state.boot_next == boot_id:
            self.set_boot_next(None)
        try:
            self.delete_variable(f"Boot{boot_id:04X}")
        except KeyError:
            pass

    def toggle_active(self, boot_id: int) -> bool:
        raw, _ = self.get_variable(f"Boot{boot_id:04X}")
        entry = BootEntry.from_bytes(boot_id, raw)
        entry.is_active = not entry.is_active
        self.save_entry(entry)
        return entry.is_active

    def allocate_boot_id(self, existing: set[int]) -> int:
        for i in range(0x0000, 0x10000):
            if i not in existing:
                return i
        raise RuntimeError("No free Boot#### IDs available")

    def set_boot_to_fw_ui(self) -> None:
        try:
            raw, attrs = self.get_variable("OsIndications")
            val = struct.unpack_from("<Q", raw, 0)[0] if len(raw) >= 8 else 0
        except KeyError:
            val, attrs = 0, DEFAULT_NV_ATTRS
        val |= OS_INDICATIONS_BOOT_TO_FW_UI
        self.set_variable("OsIndications", struct.pack("<Q", val), attrs)

    def export_backup_json(self, path: str) -> int:
        state = self.load_state()
        payload = {
            "version": 1,
            "firmware_type": state.firmware_type,
            "boot_order": state.boot_order,
            "boot_next": state.boot_next,
            "timeout": state.timeout,
            "entries": {
                f"Boot{bid:04X}": base64.b64encode(entry.to_bytes()).decode("ascii")
                for bid, entry in sorted(state.entries.items())
            },
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        return len(state.entries)

    def import_backup_json(self, path: str) -> dict:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        for name, b64 in payload.get("entries", {}).items():
            raw = base64.b64decode(b64)
            self.set_variable(name, raw)
        if "boot_order" in payload:
            self.set_boot_order(payload["boot_order"])
        if payload.get("timeout") is not None:
            self.set_timeout(int(payload["timeout"]))
        if payload.get("boot_next") is not None:
            self.set_boot_next(int(payload["boot_next"]))
        return payload


class MockNvramManager:
    """In-memory UEFI NVRAM simulator for --demo mode and unit testing."""

    is_demo = True

    def __init__(self) -> None:
        esp_guid = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
        win_part = uuid.UUID("7a4f1b20-1122-3344-5566-778899aabbcc")
        self._entries: dict[int, BootEntry] = {
            0x0000: BootEntry.create_efi_loader(
                0x0000,
                "Windows Boot Manager",
                1,
                2048,
                204800,
                win_part,
                r"\EFI\Microsoft\Boot\bootmgfw.efi",
                active=True,
                optional_data=b"WINDOWS\x00\x01\x00\x00\x00",
            ),
            0x0001: BootEntry.create_efi_loader(
                0x0001,
                "Ubuntu",
                1,
                2048,
                204800,
                win_part,
                r"\EFI\ubuntu\shimx64.efi",
                active=True,
            ),
            0x0002: BootEntry.create_efi_loader(
                0x0002,
                "EDK2 UEFI Shell",
                1,
                2048,
                204800,
                esp_guid,
                r"\EFI\tools\Shell.efi",
                active=True,
            ),
            0x0003: BootEntry.create_efi_loader(
                0x0003,
                "UEFI PXE IPv4 Network",
                0,
                0,
                0,
                uuid.UUID(int=0),
                r"\pxe\bootx64.efi",
                active=False,
            ),
        }
        self._boot_order = [0x0000, 0x0001, 0x0002, 0x0003]
        self._boot_current = 0x0000
        self._boot_next: int | None = None
        self._timeout: int | None = 5
        self.fw_ui_requested = False

    def load_state(self) -> BootState:
        return BootState(
            firmware_type="UEFI (Simulated)",
            is_admin=True,
            privilege_ok=True,
            privilege_msg="Demo Mode (Simulated NVRAM)",
            boot_order=list(self._boot_order),
            boot_current=self._boot_current,
            boot_next=self._boot_next,
            timeout=self._timeout,
            entries={k: BootEntry.from_bytes(k, v.to_bytes()) for k, v in self._entries.items()},
            is_demo=True,
        )

    def set_boot_order(self, order: list[int]) -> None:
        self._boot_order = list(order)

    def set_boot_next(self, boot_id: int | None) -> None:
        self._boot_next = boot_id

    def set_timeout(self, seconds: int) -> None:
        self._timeout = max(0, min(65535, int(seconds)))

    def save_entry(self, entry: BootEntry) -> None:
        self._entries[entry.boot_id] = BootEntry.from_bytes(entry.boot_id, entry.to_bytes())
        if entry.boot_id not in self._boot_order:
            self._boot_order.append(entry.boot_id)

    def delete_entry(self, boot_id: int) -> None:
        self._entries.pop(boot_id, None)
        self._boot_order = [b for b in self._boot_order if b != boot_id]
        if self._boot_next == boot_id:
            self._boot_next = None

    def toggle_active(self, boot_id: int) -> bool:
        entry = self._entries[boot_id]
        entry.is_active = not entry.is_active
        return entry.is_active

    def allocate_boot_id(self, existing: set[int]) -> int:
        for i in range(0x0000, 0x10000):
            if i not in existing:
                return i
        raise RuntimeError("No free Boot#### IDs")

    def set_boot_to_fw_ui(self) -> None:
        self.fw_ui_requested = True

    def export_backup_json(self, path: str) -> int:
        state = self.load_state()
        payload = {
            "version": 1,
            "firmware_type": state.firmware_type,
            "boot_order": state.boot_order,
            "boot_next": state.boot_next,
            "timeout": state.timeout,
            "entries": {
                f"Boot{bid:04X}": base64.b64encode(entry.to_bytes()).decode("ascii")
                for bid, entry in sorted(state.entries.items())
            },
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        return len(state.entries)

    def import_backup_json(self, path: str) -> dict:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        self._entries.clear()
        for name, b64 in payload.get("entries", {}).items():
            bid = int(name[4:], 16)
            self._entries[bid] = BootEntry.from_bytes(bid, base64.b64decode(b64))
        if "boot_order" in payload:
            self._boot_order = list(payload["boot_order"])
        self._timeout = payload.get("timeout", self._timeout)
        self._boot_next = payload.get("boot_next")
        return payload
