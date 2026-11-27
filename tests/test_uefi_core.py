"""Non-destructive unit & GUI smoke tests for NEON-UEFI."""

from __future__ import annotations

import ctypes
import os
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from neon_uefi.efi_struct import LOAD_OPTION_ACTIVE, LOAD_OPTION_HIDDEN, BootEntry
from neon_uefi.esp_manager import (
    PARTITION_INFORMATION_EX,
    PARTITION_INFORMATION_GPT,
    backup_esp_to_zip,
    restore_esp_from_zip,
    scan_efi_binaries,
)
from neon_uefi.gui import NeonUefiApp
from neon_uefi.win32_uefi import MockNvramManager


class TestUefiCore(unittest.TestCase):
    def test_winioctl_struct_sizes(self) -> None:
        self.assertEqual(ctypes.sizeof(PARTITION_INFORMATION_GPT), 112)
        self.assertEqual(ctypes.sizeof(PARTITION_INFORMATION_EX), 144)

    def test_efi_load_option_roundtrip(self) -> None:
        part_guid = uuid.UUID("7a4f1b20-1122-3344-5566-778899aabbcc")
        entry = BootEntry.create_efi_loader(
            boot_id=0x0007,
            description="Arch Linux",
            partition_number=1,
            start_lba=2048,
            size_lba=1048576,
            partition_guid=part_guid,
            efi_path=r"\EFI\arch\grubx64.efi",
            active=True,
            hidden=True,
            optional_data=b"\xDE\xAD\xBE\xEF",
        )
        raw = entry.to_bytes()
        decoded = BootEntry.from_bytes(0x0007, raw)

        self.assertEqual(decoded.boot_id, 0x0007)
        self.assertEqual(decoded.attributes, LOAD_OPTION_ACTIVE | LOAD_OPTION_HIDDEN)
        self.assertEqual(decoded.description, "Arch Linux")
        self.assertEqual(decoded.file_path, r"\EFI\arch\grubx64.efi")
        self.assertEqual(decoded.partition_guid, part_guid)
        hd = decoded.harddrive_info
        self.assertIsNotNone(hd)
        assert hd is not None
        self.assertEqual(hd.partition_number, 1)
        self.assertEqual(hd.start_lba, 2048)
        self.assertEqual(hd.size_lba, 1048576)
        self.assertEqual(decoded.optional_data, b"\xDE\xAD\xBE\xEF")

    def test_mock_nvram_crud_and_backup(self) -> None:
        mgr = MockNvramManager()
        state = mgr.load_state()
        self.assertEqual(len(state.entries), 4)

        # Reorder
        mgr.set_boot_order([0x0001, 0x0000, 0x0002, 0x0003])
        self.assertEqual(mgr.load_state().boot_order[0], 0x0001)

        # Toggle active
        new_active = mgr.toggle_active(0x0003)
        self.assertTrue(new_active)

        # BootNext & Timeout
        mgr.set_boot_next(0x0002)
        mgr.set_timeout(12)
        s2 = mgr.load_state()
        self.assertEqual(s2.boot_next, 0x0002)
        self.assertEqual(s2.timeout, 12)

        # Create & Delete
        new_id = mgr.allocate_boot_id(set(s2.entries))
        new_entry = BootEntry.create_efi_loader(
            new_id, "Test Loader", 1, 2048, 4096, uuid.uuid4(), r"\EFI\test\boot.efi"
        )
        mgr.save_entry(new_entry)
        self.assertIn(new_id, mgr.load_state().entries)

        with tempfile.TemporaryDirectory() as tmp:
            bpath = os.path.join(tmp, "nvram.json")
            exported = mgr.export_backup_json(bpath)
            self.assertEqual(exported, 5)
            mgr.delete_entry(new_id)
            self.assertNotIn(new_id, mgr.load_state().entries)
            mgr.import_backup_json(bpath)
            self.assertIn(new_id, mgr.load_state().entries)

    def test_esp_scanner_and_zip_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            efi_dir = os.path.join(src, "EFI", "Microsoft", "Boot")
            os.makedirs(efi_dir, exist_ok=True)
            with open(os.path.join(efi_dir, "bootmgfw.efi"), "wb") as f:
                f.write(b"MZ_FAKE_EFI")
            with open(os.path.join(efi_dir, "BCD"), "wb") as f:
                f.write(b"REGF_FAKE")

            found = scan_efi_binaries(src)
            self.assertEqual(found, [r"\EFI\Microsoft\Boot\bootmgfw.efi"])

            zip_path = os.path.join(dst, "esp_backup.zip")
            count = backup_esp_to_zip(src, zip_path)
            self.assertEqual(count, 2)

            restore_dir = os.path.join(dst, "restored")
            os.makedirs(restore_dir, exist_ok=True)
            restored = restore_esp_from_zip(zip_path, restore_dir)
            self.assertEqual(restored, 2)
            self.assertEqual(scan_efi_binaries(restore_dir), [r"\EFI\Microsoft\Boot\bootmgfw.efi"])

    def test_gui_demo_smoke(self) -> None:
        app = NeonUefiApp(demo_mode=True)
        try:
            app.root.withdraw()
            app.root.update()
            self.assertEqual(len(app.boot_tree.get_children()), 4)
            for tab in ("boot", "esp", "backup", "winpe"):
                app.switch_tab(tab)
                app.root.update()
        finally:
            app.root.destroy()


if __name__ == "__main__":
    unittest.main()
