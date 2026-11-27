"""UEFI EFI_LOAD_OPTION and EFI_DEVICE_PATH_PROTOCOL binary parser & serializer."""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

EFI_GLOBAL_VARIABLE_GUID = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}"
EFI_GLOBAL_VARIABLE_UUID = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")

# EFI_LOAD_OPTION Attributes (UEFI Spec 3.1.3)
LOAD_OPTION_ACTIVE = 0x00000001
LOAD_OPTION_FORCE_RECONNECT = 0x00000002
LOAD_OPTION_HIDDEN = 0x00000008
LOAD_OPTION_CATEGORY_MASK = 0x00001F00
LOAD_OPTION_CATEGORY_BOOT = 0x00000000
LOAD_OPTION_CATEGORY_APP = 0x00000100

# EFI_DEVICE_PATH_PROTOCOL Types
DP_TYPE_HARDWARE = 0x01
DP_TYPE_ACPI = 0x02
DP_TYPE_MESSAGING = 0x03
DP_TYPE_MEDIA = 0x04
DP_TYPE_BIOS = 0x05
DP_TYPE_END = 0x7F

# Media Device Path SubTypes
DP_MEDIA_HARDDRIVE = 0x01
DP_MEDIA_CDROM = 0x02
DP_MEDIA_VENDOR = 0x03
DP_MEDIA_FILEPATH = 0x04
DP_MEDIA_PROTOCOL = 0x05

# End Device Path SubTypes
DP_END_INSTANCE = 0x01
DP_END_ENTIRE = 0xFF

_TYPE_NAMES = {
    DP_TYPE_HARDWARE: "Hardware",
    DP_TYPE_ACPI: "ACPI",
    DP_TYPE_MESSAGING: "Messaging",
    DP_TYPE_MEDIA: "Media",
    DP_TYPE_BIOS: "BIOS Boot",
    DP_TYPE_END: "End",
}


@dataclass
class HardDriveMediaData:
    """Parsed payload of a Media Hard Drive Device Path node (Type 0x04, SubType 0x01)."""

    partition_number: int
    start_lba: int
    size_lba: int
    signature_raw: bytes
    mbr_type: int
    signature_type: int

    @property
    def partition_guid(self) -> uuid.UUID | None:
        if self.signature_type == 0x02 and len(self.signature_raw) == 16:
            return uuid.UUID(bytes_le=self.signature_raw)
        return None


@dataclass
class DevicePathNode:
    """Single node in an EFI_DEVICE_PATH_PROTOCOL chain."""

    node_type: int
    sub_type: int
    data: bytes = b""

    def to_bytes(self) -> bytes:
        length = 4 + len(self.data)
        return struct.pack("<BBH", self.node_type, self.sub_type, length) + self.data

    @classmethod
    def parse_chain(cls, blob: bytes) -> list[DevicePathNode]:
        """Parse a packed FilePathList byte slice into DevicePathNode instances."""
        nodes: list[DevicePathNode] = []
        offset = 0
        total = len(blob)
        while offset + 4 <= total:
            node_type, sub_type, length = struct.unpack_from("<BBH", blob, offset)
            if length < 4 or offset + length > total:
                break
            payload = blob[offset + 4 : offset + length]
            nodes.append(cls(node_type=node_type, sub_type=sub_type, data=payload))
            offset += length
            if node_type == DP_TYPE_END and sub_type == DP_END_ENTIRE:
                break
        return nodes

    def as_harddrive(self) -> HardDriveMediaData | None:
        if self.node_type == DP_TYPE_MEDIA and self.sub_type == DP_MEDIA_HARDDRIVE and len(self.data) >= 38:
            part_num, start_lba, size_lba, sig, mbr_type, sig_type = struct.unpack_from(
                "<IQQ16sBB", self.data, 0
            )
            return HardDriveMediaData(
                partition_number=part_num,
                start_lba=start_lba,
                size_lba=size_lba,
                signature_raw=sig,
                mbr_type=mbr_type,
                signature_type=sig_type,
            )
        return None

    def as_filepath(self) -> str | None:
        if self.node_type == DP_TYPE_MEDIA and self.sub_type == DP_MEDIA_FILEPATH:
            raw = self.data
            if len(raw) % 2 == 1:
                raw = raw[:-1]
            return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        return None

    def describe(self) -> str:
        if self.node_type == DP_TYPE_END:
            return "End(Entire)" if self.sub_type == DP_END_ENTIRE else f"End(0x{self.sub_type:02X})"
        if self.node_type == DP_TYPE_MEDIA and self.sub_type == DP_MEDIA_HARDDRIVE:
            hd = self.as_harddrive()
            if hd:
                if hd.partition_guid:
                    return f"HD(Part={hd.partition_number}, GPT={{{str(hd.partition_guid).upper()}}}, Start={hd.start_lba}, Size={hd.size_lba})"
                return f"HD(Part={hd.partition_number}, MBR=0x{hd.signature_raw[:4].hex()}, Start={hd.start_lba})"
        if self.node_type == DP_TYPE_MEDIA and self.sub_type == DP_MEDIA_FILEPATH:
            fp = self.as_filepath() or ""
            return f"File({fp})"
        if self.node_type == DP_TYPE_ACPI and self.sub_type == 0x01 and len(self.data) >= 8:
            hid, uid = struct.unpack_from("<II", self.data, 0)
            return f"PciRoot(0x{uid:X}, HID=0x{hid:08X})"
        if self.node_type == DP_TYPE_HARDWARE and self.sub_type == 0x01 and len(self.data) >= 2:
            func, dev = self.data[0], self.data[1]
            return f"PCI(0x{dev:X},0x{func:X})"
        tname = _TYPE_NAMES.get(self.node_type, f"Type0x{self.node_type:02X}")
        return f"{tname}(Sub=0x{self.sub_type:02X}, {len(self.data)}B)"


def encode_harddrive_node(
    partition_number: int,
    start_lba: int,
    size_lba: int,
    partition_guid: uuid.UUID,
    mbr_type: int = 0x02,
    signature_type: int = 0x02,
) -> DevicePathNode:
    """Build a UEFI Hard Drive Media Device Path node (42 bytes total)."""
    payload = struct.pack(
        "<IQQ16sBB",
        partition_number,
        start_lba,
        size_lba,
        partition_guid.bytes_le,
        mbr_type,
        signature_type,
    )
    return DevicePathNode(node_type=DP_TYPE_MEDIA, sub_type=DP_MEDIA_HARDDRIVE, data=payload)


def encode_filepath_node(path: str) -> DevicePathNode:
    """Build a UEFI File Path Media Device Path node from a loader path."""
    norm = path.strip().replace("/", "\\")
    if norm and not norm.startswith("\\"):
        norm = "\\" + norm
    payload = norm.encode("utf-16-le") + b"\x00\x00"
    return DevicePathNode(node_type=DP_TYPE_MEDIA, sub_type=DP_MEDIA_FILEPATH, data=payload)


@dataclass
class BootEntry:
    """Represents a UEFI Boot#### variable (EFI_LOAD_OPTION)."""

    boot_id: int
    attributes: int
    description: str
    device_paths: list[DevicePathNode] = field(default_factory=list)
    optional_data: bytes = b""

    @property
    def boot_name(self) -> str:
        return f"Boot{self.boot_id:04X}"

    @property
    def is_active(self) -> bool:
        return bool(self.attributes & LOAD_OPTION_ACTIVE)

    @is_active.setter
    def is_active(self, value: bool) -> None:
        if value:
            self.attributes |= LOAD_OPTION_ACTIVE
        else:
            self.attributes &= ~LOAD_OPTION_ACTIVE

    @property
    def is_hidden(self) -> bool:
        return bool(self.attributes & LOAD_OPTION_HIDDEN)

    @is_hidden.setter
    def is_hidden(self, value: bool) -> None:
        if value:
            self.attributes |= LOAD_OPTION_HIDDEN
        else:
            self.attributes &= ~LOAD_OPTION_HIDDEN

    @property
    def file_path(self) -> str:
        for node in self.device_paths:
            fp = node.as_filepath()
            if fp is not None:
                return fp
        return ""

    @property
    def partition_guid(self) -> uuid.UUID | None:
        for node in self.device_paths:
            hd = node.as_harddrive()
            if hd and hd.partition_guid:
                return hd.partition_guid
        return None

    @property
    def harddrive_info(self) -> HardDriveMediaData | None:
        for node in self.device_paths:
            hd = node.as_harddrive()
            if hd:
                return hd
        return None

    @property
    def device_path_summary(self) -> str:
        if not self.device_paths:
            return "<empty>"
        return " / ".join(n.describe() for n in self.device_paths if n.node_type != DP_TYPE_END)

    @classmethod
    def from_bytes(cls, boot_id: int, blob: bytes) -> BootEntry:
        """Decode raw EFI_LOAD_OPTION bytes into a BootEntry."""
        if len(blob) < 8:
            raise ValueError(f"EFI_LOAD_OPTION too short ({len(blob)} bytes)")

        attributes, fp_len = struct.unpack_from("<IH", blob, 0)
        offset = 6

        # Find UTF-16LE null terminator on 2-byte boundary
        end_desc = None
        pos = offset
        while pos + 2 <= len(blob):
            if blob[pos : pos + 2] == b"\x00\x00":
                end_desc = pos
                break
            pos += 2
        if end_desc is None:
            raise ValueError("Unterminated UTF-16LE Description in EFI_LOAD_OPTION")

        description = blob[offset:end_desc].decode("utf-16-le", errors="replace")
        fp_start = end_desc + 2
        fp_end = min(fp_start + fp_len, len(blob))
        device_paths = DevicePathNode.parse_chain(blob[fp_start:fp_end])
        optional_data = blob[fp_end:]

        return cls(
            boot_id=boot_id,
            attributes=attributes,
            description=description,
            device_paths=device_paths,
            optional_data=optional_data,
        )

    def to_bytes(self) -> bytes:
        """Serialize BootEntry back to packed EFI_LOAD_OPTION bytes."""
        nodes = list(self.device_paths)
        has_end = any(n.node_type == DP_TYPE_END and n.sub_type == DP_END_ENTIRE for n in nodes)
        if not has_end:
            nodes.append(DevicePathNode(node_type=DP_TYPE_END, sub_type=DP_END_ENTIRE, data=b""))

        fp_bytes = b"".join(n.to_bytes() for n in nodes)
        desc_bytes = self.description.encode("utf-16-le") + b"\x00\x00"
        header = struct.pack("<IH", self.attributes, len(fp_bytes))
        return header + desc_bytes + fp_bytes + self.optional_data

    @classmethod
    def create_efi_loader(
        cls,
        boot_id: int,
        description: str,
        partition_number: int,
        start_lba: int,
        size_lba: int,
        partition_guid: uuid.UUID,
        efi_path: str,
        active: bool = True,
        hidden: bool = False,
        optional_data: bytes = b"",
    ) -> BootEntry:
        """Construct a standard GPT HardDrive + FilePath UEFI boot entry."""
        attrs = LOAD_OPTION_ACTIVE if active else 0
        if hidden:
            attrs |= LOAD_OPTION_HIDDEN
        nodes = [
            encode_harddrive_node(partition_number, start_lba, size_lba, partition_guid),
            encode_filepath_node(efi_path),
            DevicePathNode(node_type=DP_TYPE_END, sub_type=DP_END_ENTIRE, data=b""),
        ]
        return cls(
            boot_id=boot_id,
            attributes=attrs,
            description=description,
            device_paths=nodes,
            optional_data=optional_data,
        )
