"""NEON-UEFI: Clean-room Windows UEFI Boot & ESP Manager."""

__version__ = "1.0.0"

from .efi_struct import (
    EFI_GLOBAL_VARIABLE_GUID,
    EFI_GLOBAL_VARIABLE_UUID,
    LOAD_OPTION_ACTIVE,
    LOAD_OPTION_FORCE_RECONNECT,
    LOAD_OPTION_HIDDEN,
    BootEntry,
    DevicePathNode,
    encode_filepath_node,
    encode_harddrive_node,
)
from .win32_uefi import (
    BootState,
    MockNvramManager,
    NvramBackend,
    Win32NvramManager,
    enable_system_environment_privilege,
    get_firmware_type,
    is_admin,
    relaunch_as_admin,
)
from .esp_manager import (
    ESP_TYPE_GUID,
    GptPartition,
    MockEspManager,
    Win32EspManager,
)

__all__ = [
    "__version__",
    "EFI_GLOBAL_VARIABLE_GUID",
    "EFI_GLOBAL_VARIABLE_UUID",
    "LOAD_OPTION_ACTIVE",
    "LOAD_OPTION_FORCE_RECONNECT",
    "LOAD_OPTION_HIDDEN",
    "BootEntry",
    "DevicePathNode",
    "encode_filepath_node",
    "encode_harddrive_node",
    "BootState",
    "MockNvramManager",
    "NvramBackend",
    "Win32NvramManager",
    "enable_system_environment_privilege",
    "get_firmware_type",
    "is_admin",
    "relaunch_as_admin",
    "ESP_TYPE_GUID",
    "GptPartition",
    "MockEspManager",
    "Win32EspManager",
]
