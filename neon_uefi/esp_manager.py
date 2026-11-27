"""GPT disk/partition enumeration and EFI System Partition (ESP) management."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import string
import subprocess
import sys
import uuid
import zipfile
from dataclasses import dataclass

ESP_TYPE_GUID = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
MICROSOFT_BASIC_DATA_GUID = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")
MICROSOFT_RESERVED_GUID = uuid.UUID("e3c9e316-0b5c-4db8-817d-f92df00215ae")
WINDOWS_RECOVERY_GUID = uuid.UUID("de94bba4-06d1-4d40-a16a-bfd50179d6ac")

_KNOWN_TYPE_NAMES = {
    ESP_TYPE_GUID: "EFI System Partition (ESP)",
    MICROSOFT_BASIC_DATA_GUID: "Basic Data",
    MICROSOFT_RESERVED_GUID: "Microsoft Reserved (MSR)",
    WINDOWS_RECOVERY_GUID: "Windows Recovery",
}

PARTITION_STYLE_MBR = 0
PARTITION_STYLE_GPT = 1
PARTITION_STYLE_RAW = 2

IOCTL_DISK_GET_DRIVE_LAYOUT_EX = 0x00070050
IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PARTITION_INFORMATION_MBR(ctypes.Structure):
    _fields_ = [
        ("PartitionType", ctypes.c_ubyte),
        ("BootIndicator", ctypes.c_ubyte),
        ("RecognizedPartition", ctypes.c_ubyte),
        ("HiddenSectors", ctypes.c_uint32),
        ("PartitionId", ctypes.c_ubyte * 16),
    ]


class PARTITION_INFORMATION_GPT(ctypes.Structure):
    _fields_ = [
        ("PartitionType", ctypes.c_ubyte * 16),
        ("PartitionId", ctypes.c_ubyte * 16),
        ("Attributes", ctypes.c_uint64),
        ("Name", ctypes.c_wchar * 36),
    ]


class _PARTITION_INFO_UNION(ctypes.Union):
    _fields_ = [
        ("Mbr", PARTITION_INFORMATION_MBR),
        ("Gpt", PARTITION_INFORMATION_GPT),
    ]


class PARTITION_INFORMATION_EX(ctypes.Structure):
    _fields_ = [
        ("PartitionStyle", ctypes.c_int32),
        ("StartingOffset", ctypes.c_int64),
        ("PartitionLength", ctypes.c_int64),
        ("PartitionNumber", ctypes.c_uint32),
        ("RewritePartition", ctypes.c_ubyte),
        ("IsServicePartition", ctypes.c_ubyte),
        ("Union", _PARTITION_INFO_UNION),
    ]


class DRIVE_LAYOUT_INFORMATION_MBR(ctypes.Structure):
    _fields_ = [
        ("Signature", ctypes.c_uint32),
        ("CheckSum", ctypes.c_uint32),
    ]


class DRIVE_LAYOUT_INFORMATION_GPT(ctypes.Structure):
    _fields_ = [
        ("DiskId", ctypes.c_ubyte * 16),
        ("StartingUsableOffset", ctypes.c_int64),
        ("UsableLength", ctypes.c_int64),
        ("MaxPartitionCount", ctypes.c_uint32),
    ]


class _DRIVE_LAYOUT_UNION(ctypes.Union):
    _fields_ = [
        ("Mbr", DRIVE_LAYOUT_INFORMATION_MBR),
        ("Gpt", DRIVE_LAYOUT_INFORMATION_GPT),
    ]


class DRIVE_LAYOUT_INFORMATION_EX(ctypes.Structure):
    _fields_ = [
        ("PartitionStyle", ctypes.c_uint32),
        ("PartitionCount", ctypes.c_uint32),
        ("Union", _DRIVE_LAYOUT_UNION),
    ]


class DISK_EXTENT(ctypes.Structure):
    _fields_ = [
        ("DiskNumber", ctypes.c_uint32),
        ("StartingOffset", ctypes.c_int64),
        ("ExtentLength", ctypes.c_int64),
    ]


class VOLUME_DISK_EXTENTS(ctypes.Structure):
    _fields_ = [
        ("NumberOfDiskExtents", ctypes.c_uint32),
        ("Extents", DISK_EXTENT * 1),
    ]


def _setup_win32_io():
    if sys.platform != "win32":
        return None
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE

    k32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL

    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    k32.FindFirstVolumeW.argtypes = [wintypes.LPWSTR, wintypes.DWORD]
    k32.FindFirstVolumeW.restype = wintypes.HANDLE

    k32.FindNextVolumeW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD]
    k32.FindNextVolumeW.restype = wintypes.BOOL

    k32.FindVolumeClose.argtypes = [wintypes.HANDLE]
    k32.FindVolumeClose.restype = wintypes.BOOL

    k32.GetVolumePathNamesForVolumeNameW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.GetVolumePathNamesForVolumeNameW.restype = wintypes.BOOL

    k32.SetVolumeMountPointW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    k32.SetVolumeMountPointW.restype = wintypes.BOOL

    k32.DeleteVolumeMountPointW.argtypes = [wintypes.LPCWSTR]
    k32.DeleteVolumeMountPointW.restype = wintypes.BOOL

    k32.GetLogicalDrives.argtypes = []
    k32.GetLogicalDrives.restype = wintypes.DWORD
    return k32


_K32 = _setup_win32_io()


@dataclass
class GptPartition:
    disk_number: int
    partition_number: int
    starting_offset: int
    partition_length: int
    type_guid: uuid.UUID
    partition_guid: uuid.UUID
    name: str
    volume_guid: str = ""
    mount_point: str = ""

    @property
    def is_esp(self) -> bool:
        return self.type_guid == ESP_TYPE_GUID

    @property
    def start_lba(self) -> int:
        return self.starting_offset // 512

    @property
    def size_lba(self) -> int:
        return self.partition_length // 512

    @property
    def size_mb(self) -> float:
        return self.partition_length / (1024 * 1024)

    @property
    def type_label(self) -> str:
        return _KNOWN_TYPE_NAMES.get(self.type_guid, str(self.type_guid).upper())


def get_free_drive_letters() -> list[str]:
    if _K32 is None:
        return list("ZYXWVUTSRQPONMLKJIHGFED")
    mask = _K32.GetLogicalDrives()
    free: list[str] = []
    for idx, ch in enumerate(string.ascii_uppercase):
        if idx >= 2 and not (mask & (1 << idx)):
            free.append(ch)
    return list(reversed(free))


def scan_efi_binaries(root_dir: str) -> list[str]:
    """Walk an ESP root directory and return UEFI-style paths to all .efi binaries."""
    found: list[str] = []
    if not root_dir or not os.path.isdir(root_dir):
        return found
    base = os.path.abspath(root_dir)
    for dirpath, _, filenames in os.walk(base):
        for fn in filenames:
            if fn.lower().endswith(".efi"):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, base).replace("/", "\\")
                if not rel.startswith("\\"):
                    rel = "\\" + rel
                found.append(rel)
    return sorted(found, key=str.lower)


def backup_esp_to_zip(root_dir: str, zip_path: str) -> int:
    """Archive all files inside an ESP mount root into a ZIP file."""
    if not os.path.isdir(root_dir):
        raise FileNotFoundError(f"ESP directory not accessible: {root_dir}")
    count = 0
    base = os.path.abspath(root_dir)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, _, filenames in os.walk(base):
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                arcname = os.path.relpath(full, base)
                zf.write(full, arcname)
                count += 1
    return count


def restore_esp_from_zip(zip_path: str, root_dir: str) -> int:
    """Restore ESP files from a ZIP archive into root_dir."""
    if not os.path.isdir(root_dir):
        raise FileNotFoundError(f"Target ESP directory not accessible: {root_dir}")
    count = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            zf.extract(member, root_dir)
            count += 1
    return count


def rebuild_windows_esp(mount_root: str, windows_dir: str = r"C:\Windows") -> tuple[int, str]:
    """Run bcdboot to rebuild Windows UEFI boot files on the mounted ESP."""
    drive = mount_root.rstrip("\\/").rstrip(":")
    cmd = ["bcdboot", windows_dir, "/s", f"{drive}:", "/f", "UEFI"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, output.strip()


class Win32EspManager:
    """Real Windows GPT/ESP enumerator and mount controller."""

    def _map_volumes(self) -> dict[tuple[int, int], tuple[str, str]]:
        """Return mapping of (disk_number, starting_offset) -> (volume_guid, mount_point)."""
        mapping: dict[tuple[int, int], tuple[str, str]] = {}
        if _K32 is None:
            return mapping

        buf = ctypes.create_unicode_buffer(1024)
        hfind = _K32.FindFirstVolumeW(buf, 1024)
        if hfind == INVALID_HANDLE_VALUE:
            return mapping

        try:
            while True:
                vol_guid = buf.value
                # Query mount paths
                pbuf = ctypes.create_unicode_buffer(1024)
                needed = wintypes.DWORD(0)
                mount_point = ""
                if _K32.GetVolumePathNamesForVolumeNameW(vol_guid, pbuf, 1024, ctypes.byref(needed)):
                    raw_paths = pbuf[:needed.value]
                    first = raw_paths.split("\x00")[0]
                    if first:
                        mount_point = first

                # Query disk extent
                vol_path = vol_guid.rstrip("\\")
                hvol = _K32.CreateFileW(
                    vol_path,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    0,
                    None,
                )
                if hvol != INVALID_HANDLE_VALUE:
                    try:
                        out = ctypes.create_string_buffer(1024)
                        ret_bytes = wintypes.DWORD(0)
                        if _K32.DeviceIoControl(
                            hvol,
                            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                            None,
                            0,
                            out,
                            len(out),
                            ctypes.byref(ret_bytes),
                            None,
                        ):
                            extents = VOLUME_DISK_EXTENTS.from_buffer_copy(out)
                            if extents.NumberOfDiskExtents >= 1:
                                ext = extents.Extents[0]
                                mapping[(ext.DiskNumber, ext.StartingOffset)] = (vol_guid, mount_point)
                    finally:
                        _K32.CloseHandle(hvol)

                if not _K32.FindNextVolumeW(hfind, buf, 1024):
                    break
        finally:
            _K32.FindVolumeClose(hfind)

        return mapping

    def list_gpt_partitions(self, max_disks: int = 16) -> list[GptPartition]:
        if _K32 is None:
            return []
        vol_map = self._map_volumes()
        results: list[GptPartition] = []
        header_size = ctypes.sizeof(DRIVE_LAYOUT_INFORMATION_EX)
        part_size = ctypes.sizeof(PARTITION_INFORMATION_EX)

        for disk_idx in range(max_disks):
            path = f"\\\\.\\PhysicalDrive{disk_idx}"
            hdisk = _K32.CreateFileW(
                path,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                0,
                None,
            )
            if hdisk == INVALID_HANDLE_VALUE:
                continue

            try:
                buf_size = header_size + 128 * part_size
                out = ctypes.create_string_buffer(buf_size)
                ret = wintypes.DWORD(0)
                if not _K32.DeviceIoControl(
                    hdisk,
                    IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                    None,
                    0,
                    out,
                    buf_size,
                    ctypes.byref(ret),
                    None,
                ):
                    continue

                layout = DRIVE_LAYOUT_INFORMATION_EX.from_buffer_copy(out.raw[:header_size])
                if layout.PartitionStyle != PARTITION_STYLE_GPT:
                    continue

                for idx in range(layout.PartitionCount):
                    off = header_size + idx * part_size
                    if off + part_size > ret.value:
                        break
                    p = PARTITION_INFORMATION_EX.from_buffer_copy(out.raw[off : off + part_size])
                    if p.PartitionStyle != PARTITION_STYLE_GPT or p.PartitionNumber == 0:
                        continue
                    tguid = uuid.UUID(bytes_le=bytes(p.Union.Gpt.PartitionType))
                    pguid = uuid.UUID(bytes_le=bytes(p.Union.Gpt.PartitionId))
                    vol_guid, mount_pt = vol_map.get((disk_idx, p.StartingOffset), ("", ""))
                    results.append(
                        GptPartition(
                            disk_number=disk_idx,
                            partition_number=p.PartitionNumber,
                            starting_offset=p.StartingOffset,
                            partition_length=p.PartitionLength,
                            type_guid=tguid,
                            partition_guid=pguid,
                            name=p.Union.Gpt.Name.rstrip("\x00"),
                            volume_guid=vol_guid,
                            mount_point=mount_pt,
                        )
                    )
            finally:
                _K32.CloseHandle(hdisk)

        return results

    def mount_esp(self, volume_guid: str, drive_letter: str) -> None:
        if _K32 is None:
            raise OSError("Win32 APIs unavailable")
        if not volume_guid:
            raise ValueError("Volume GUID not available for this partition")
        mount_pt = f"{drive_letter.strip().rstrip(':').upper()}:\\"
        vol = volume_guid if volume_guid.endswith("\\") else volume_guid + "\\"
        if not _K32.SetVolumeMountPointW(mount_pt, vol):
            err = ctypes.get_last_error()
            raise OSError(err, f"SetVolumeMountPointW({mount_pt}) failed (err={err})")

    def unmount_esp(self, drive_letter: str) -> None:
        if _K32 is None:
            raise OSError("Win32 APIs unavailable")
        mount_pt = f"{drive_letter.strip().rstrip(':\\').upper()}:\\"
        if not _K32.DeleteVolumeMountPointW(mount_pt):
            err = ctypes.get_last_error()
            raise OSError(err, f"DeleteVolumeMountPointW({mount_pt}) failed (err={err})")


class MockEspManager:
    """In-memory GPT/ESP partition simulator for --demo mode."""

    def __init__(self) -> None:
        self._partitions = [
            GptPartition(
                disk_number=0,
                partition_number=1,
                starting_offset=2048 * 512,
                partition_length=100 * 1024 * 1024,
                type_guid=ESP_TYPE_GUID,
                partition_guid=uuid.UUID("7a4f1b20-1122-3344-5566-778899aabbcc"),
                name="EFI system partition",
                volume_guid=r"\\?\Volume{7a4f1b20-1122-3344-5566-778899aabbcc}\\",
                mount_point="",
            ),
            GptPartition(
                disk_number=0,
                partition_number=2,
                starting_offset=206848 * 512,
                partition_length=16 * 1024 * 1024,
                type_guid=MICROSOFT_RESERVED_GUID,
                partition_guid=uuid.UUID("11111111-2222-3333-4444-555555555555"),
                name="Microsoft reserved partition",
            ),
            GptPartition(
                disk_number=0,
                partition_number=3,
                starting_offset=239616 * 512,
                partition_length=475 * 1024 * 1024 * 1024,
                type_guid=MICROSOFT_BASIC_DATA_GUID,
                partition_guid=uuid.UUID("22222222-3333-4444-5555-666666666666"),
                name="Basic data partition",
                volume_guid=r"\\?\Volume{22222222-3333-4444-5555-666666666666}\\",
                mount_point="C:\\",
            ),
        ]

    def list_gpt_partitions(self, max_disks: int = 16) -> list[GptPartition]:
        return list(self._partitions)

    def mount_esp(self, volume_guid: str, drive_letter: str) -> None:
        letter = drive_letter.strip().rstrip(":\\").upper() + ":\\"
        for p in self._partitions:
            if p.volume_guid == volume_guid:
                p.mount_point = letter
                return

    def unmount_esp(self, drive_letter: str) -> None:
        letter = drive_letter.strip().rstrip(":\\").upper() + ":\\"
        for p in self._partitions:
            if p.mount_point.upper() == letter:
                p.mount_point = ""
                return
