# NEON-UEFI

Clean-room Windows UEFI Boot Manager & EFI System Partition (ESP) GUI built from scratch in Python 3.12 (`ctypes` + `tkinter`/`ttk`) with zero third-party dependencies.

## Architecture
- `neon_uefi/efi_struct.py`: Binary parser & serializer for UEFI `EFI_LOAD_OPTION` (`Boot####`) and `EFI_DEVICE_PATH_PROTOCOL` (GPT Hard Drive Media, File Path Media, End nodes).
- `neon_uefi/win32_uefi.py`: Win32/NT NVRAM interface (`SeSystemEnvironmentPrivilege`, `GetFirmwareEnvironmentVariableExW`, `SetFirmwareEnvironmentVariableExW`, `NtEnumerateSystemEnvironmentValuesEx`, `OsIndications` BootToFwUI) + `MockNvramManager`.
- `neon_uefi/esp_manager.py`: GPT disk/partition enumerator (`IOCTL_DISK_GET_DRIVE_LAYOUT_EX`), volume mount/unmount (`SetVolumeMountPointW`), `.efi` scanner, ZIP backup/restore, and `bcdboot` wrapper.
- `neon_uefi/gui.py`: Dark-themed desktop GUI with Boot Manager, ESP Partitions, NVRAM Backup, and WinPE Builder tabs.

## Run

### Safe Demo Mode (No Admin Required)
```powershell
python C:\Users\hsn\.gemini\antigravity\scratch\neon-uefi\main.py --demo
```

### Live UEFI Mode (Run from Elevated Administrator Shell)
```powershell
python C:\Users\hsn\.gemini\antigravity\scratch\neon-uefi\main.py
```

## Verify
```powershell
python -m unittest discover -s C:\Users\hsn\.gemini\antigravity\scratch\neon-uefi\tests -v
```
