"""NEON-UEFI application entry point."""

from __future__ import annotations

import argparse
import ctypes
import sys

from neon_uefi.gui import NeonUefiApp


def _enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.WinDLL("shcore").SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.WinDLL("user32").SetProcessDPIAware()
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="NEON-UEFI — Clean-Room UEFI Boot & ESP Manager")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with simulated in-memory UEFI NVRAM & GPT partitions (safe, no Admin required)",
    )
    args = parser.parse_args()
    _enable_dpi_awareness()
    app = NeonUefiApp(demo_mode=args.demo)
    app.run()


if __name__ == "__main__":
    main()
