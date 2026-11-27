"""NEON-UEFI Desktop GUI (tkinter/ttk dark theme)."""

from __future__ import annotations

import json
import os
import subprocess
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
import uuid

from .efi_struct import BootEntry
from .esp_manager import (
    GptPartition,
    MockEspManager,
    Win32EspManager,
    backup_esp_to_zip,
    get_free_drive_letters,
    rebuild_windows_esp,
    restore_esp_from_zip,
    scan_efi_binaries,
)
from .win32_uefi import (
    BootState,
    MockNvramManager,
    Win32NvramManager,
    relaunch_as_admin,
)

# Dark Theme Palette
BG_ROOT = "#0f1117"
BG_SURFACE = "#161b22"
BG_ELEVATED = "#1f2633"
BG_HOVER = "#2a3345"
BORDER_COLOR = "#30363d"
ACCENT = "#00e5ff"
ACCENT_DARK = "#0099b8"
TEXT_PRIMARY = "#e6edf3"
TEXT_MUTED = "#8b949e"
COLOR_ACTIVE = "#3fb950"
COLOR_DANGER = "#f85149"
COLOR_WARN = "#d29922"

FONT_UI = ("Segoe UI", 9)
FONT_UI_BOLD = ("Segoe UI", 9, "bold")
FONT_TITLE = ("Segoe UI", 12, "bold")
FONT_MONO = ("Consolas", 9)


def _format_hex_dump(data: bytes, width: int = 16) -> str:
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk).ljust(width * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04X}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines) if lines else "<empty>"


class EntryEditorDialog(tk.Toplevel):
    """Modal dialog for creating or editing a UEFI Boot#### entry."""

    def __init__(
        self,
        parent: tk.Misc,
        title: str,
        partitions: list[GptPartition],
        existing: BootEntry | None = None,
        allocated_id: int = 0,
    ) -> None:
        super().__init__(parent)
        self.title(title)
        self.configure(bg=BG_ROOT)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: BootEntry | None = None
        self._partitions = partitions
        self._existing = existing
        self._boot_id = existing.boot_id if existing else allocated_id

        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text=f"Target Slot: Boot{self._boot_id:04X}", font=FONT_UI_BOLD).grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 8)
        )

        ttk.Label(frame, text="Description:").grid(row=1, column=0, sticky="w", pady=4)
        self.desc_var = tk.StringVar(value=existing.description if existing else "")
        ttk.Entry(frame, textvariable=self.desc_var, width=46).grid(
            row=1, column=1, columnspan=2, sticky="ew", pady=4
        )

        ttk.Label(frame, text="GPT Partition:").grid(row=2, column=0, sticky="w", pady=4)
        self.part_choices = [
            f"Disk {p.disk_number} Part {p.partition_number} | {p.size_mb:.0f} MB | {p.type_label}"
            + (f" ({p.mount_point})" if p.mount_point else "")
            for p in partitions
        ]
        self.part_combo = ttk.Combobox(frame, values=self.part_choices, state="readonly", width=44)
        self.part_combo.grid(row=2, column=1, columnspan=2, sticky="ew", pady=4)
        if partitions:
            # Pre-select matching partition GUID or first ESP
            sel_idx = 0
            if existing and existing.partition_guid:
                for idx, p in enumerate(partitions):
                    if p.partition_guid == existing.partition_guid:
                        sel_idx = idx
                        break
            else:
                for idx, p in enumerate(partitions):
                    if p.is_esp:
                        sel_idx = idx
                        break
            self.part_combo.current(sel_idx)

        ttk.Label(frame, text="EFI Binary Path:").grid(row=3, column=0, sticky="w", pady=4)
        self.path_var = tk.StringVar(
            value=existing.file_path if existing else r"\EFI\Microsoft\Boot\bootmgfw.efi"
        )
        ttk.Entry(frame, textvariable=self.path_var, width=36).grid(row=3, column=1, sticky="ew", pady=4)
        ttk.Button(frame, text="Scan ESP...", command=self._scan_esp).grid(row=3, column=2, padx=(6, 0), pady=4)

        self.active_var = tk.BooleanVar(value=existing.is_active if existing else True)
        self.hidden_var = tk.BooleanVar(value=existing.is_hidden if existing else False)
        chk_row = ttk.Frame(frame)
        chk_row.grid(row=4, column=1, columnspan=2, sticky="w", pady=6)
        ttk.Checkbutton(chk_row, text="Active (LOAD_OPTION_ACTIVE)", variable=self.active_var).pack(
            side="left", padx=(0, 12)
        )
        ttk.Checkbutton(chk_row, text="Hidden", variable=self.hidden_var).pack(side="left")

        btn_row = ttk.Frame(frame)
        btn_row.grid(row=5, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(btn_row, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btn_row, text="Save Entry", style="Accent.TButton", command=self._on_save).pack(
            side="right"
        )

    def _scan_esp(self) -> None:
        idx = self.part_combo.current()
        if idx < 0 or idx >= len(self._partitions):
            return
        part = self._partitions[idx]
        if not part.mount_point or not os.path.isdir(part.mount_point):
            folder = filedialog.askdirectory(title="Select Mounted ESP Root Folder", parent=self)
            if not folder:
                return
        else:
            folder = part.mount_point
        files = scan_efi_binaries(folder)
        if not files:
            messagebox.showinfo("Scan ESP", f"No .efi files found under {folder}", parent=self)
            return
        picked = simpledialog.askstring(
            "Select EFI Binary",
            "Found .efi files:\n" + "\n".join(files[:15]) + "\n\nEnter path:",
            initialvalue=files[0],
            parent=self,
        )
        if picked:
            self.path_var.set(picked.strip())

    def _on_save(self) -> None:
        desc = self.desc_var.get().strip()
        efi_path = self.path_var.get().strip()
        if not desc:
            messagebox.showwarning("Validation", "Description cannot be empty.", parent=self)
            return
        if not efi_path:
            messagebox.showwarning("Validation", "EFI Binary Path cannot be empty.", parent=self)
            return

        if self._existing is not None and not self._partitions:
            self._existing.description = desc
            self._existing.is_active = self.active_var.get()
            self._existing.is_hidden = self.hidden_var.get()
            self.result = self._existing
            self.destroy()
            return

        idx = self.part_combo.current()
        if idx < 0 or idx >= len(self._partitions):
            messagebox.showwarning("Validation", "Select a GPT partition.", parent=self)
            return
        part = self._partitions[idx]
        opt_data = self._existing.optional_data if self._existing else b""
        self.result = BootEntry.create_efi_loader(
            boot_id=self._boot_id,
            description=desc,
            partition_number=part.partition_number,
            start_lba=part.start_lba,
            size_lba=part.size_lba,
            partition_guid=part.partition_guid,
            efi_path=efi_path,
            active=self.active_var.get(),
            hidden=self.hidden_var.get(),
            optional_data=opt_data,
        )
        self.destroy()


class NeonUefiApp:
    """Main NEON-UEFI desktop application."""

    def __init__(self, demo_mode: bool = False) -> None:
        self.root = tk.Tk()
        self.root.title("NEON-UEFI — Clean-Room UEFI Boot & ESP Manager")
        self.root.geometry("1120x720")
        self.root.minsize(960, 620)
        self.root.configure(bg=BG_ROOT)

        self.demo_mode = demo_mode
        self.nvram = MockNvramManager() if demo_mode else Win32NvramManager()
        self.esp = MockEspManager() if demo_mode else Win32EspManager()
        self.state: BootState | None = None
        self.partitions: list[GptPartition] = []
        self._current_tab = "boot"
        self._loaded_backup: dict | None = None

        self._configure_styles()
        self._build_layout()
        self.refresh_all()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure(".", background=BG_ROOT, foreground=TEXT_PRIMARY, font=FONT_UI)
        style.configure("TFrame", background=BG_ROOT)
        style.configure("Surface.TFrame", background=BG_SURFACE)
        style.configure("Elevated.TFrame", background=BG_ELEVATED)
        style.configure("TLabel", background=BG_ROOT, foreground=TEXT_PRIMARY, font=FONT_UI)
        style.configure("Surface.TLabel", background=BG_SURFACE, foreground=TEXT_PRIMARY, font=FONT_UI)
        style.configure("Muted.TLabel", background=BG_SURFACE, foreground=TEXT_MUTED, font=FONT_UI)
        style.configure("Title.TLabel", background=BG_SURFACE, foreground=ACCENT, font=FONT_TITLE)

        style.configure(
            "TButton",
            background=BG_ELEVATED,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER_COLOR,
            focusthickness=0,
            padding=(10, 5),
        )
        style.map("TButton", background=[("active", BG_HOVER), ("pressed", BORDER_COLOR)])

        style.configure(
            "Accent.TButton",
            background=ACCENT_DARK,
            foreground="#ffffff",
            font=FONT_UI_BOLD,
            padding=(10, 5),
        )
        style.map("Accent.TButton", background=[("active", ACCENT), ("pressed", ACCENT_DARK)])

        style.configure(
            "Nav.TButton",
            background=BG_SURFACE,
            foreground=TEXT_PRIMARY,
            anchor="w",
            padding=(12, 9),
            font=FONT_UI_BOLD,
        )
        style.map("Nav.TButton", background=[("active", BG_ELEVATED)])

        style.configure(
            "NavActive.TButton",
            background=BG_ELEVATED,
            foreground=ACCENT,
            anchor="w",
            padding=(12, 9),
            font=FONT_UI_BOLD,
        )

        style.configure(
            "Treeview",
            background=BG_SURFACE,
            fieldbackground=BG_SURFACE,
            foreground=TEXT_PRIMARY,
            bordercolor=BORDER_COLOR,
            rowheight=26,
            font=FONT_UI,
        )
        style.configure(
            "Treeview.Heading",
            background=BG_ELEVATED,
            foreground=ACCENT,
            bordercolor=BORDER_COLOR,
            font=FONT_UI_BOLD,
        )
        style.map("Treeview", background=[("selected", "#1f4e5f")], foreground=[("selected", "#ffffff")])

        style.configure("TNotebook", background=BG_ROOT, bordercolor=BORDER_COLOR)
        style.configure("TNotebook.Tab", background=BG_ELEVATED, foreground=TEXT_MUTED, padding=(12, 5))
        style.map("TNotebook.Tab", background=[("selected", BG_SURFACE)], foreground=[("selected", ACCENT)])

        style.configure("TEntry", fieldbackground=BG_ELEVATED, foreground=TEXT_PRIMARY, insertcolor=ACCENT)
        style.configure("TSpinbox", fieldbackground=BG_ELEVATED, foreground=TEXT_PRIMARY, arrowcolor=ACCENT)
        style.configure("TCombobox", fieldbackground=BG_ELEVATED, foreground=TEXT_PRIMARY)
        style.configure("TCheckbutton", background=BG_ROOT, foreground=TEXT_PRIMARY)

    def _build_layout(self) -> None:
        # Top Header Bar
        topbar = ttk.Frame(self.root, style="Surface.TFrame", padding=(14, 10))
        topbar.pack(fill="x", side="top")

        ttk.Label(topbar, text="[NEON UEFI]", style="Title.TLabel").pack(side="left")
        self.fw_badge = ttk.Label(topbar, text="Firmware: ...", style="Muted.TLabel")
        self.fw_badge.pack(side="left", padx=(16, 8))
        self.priv_badge = ttk.Label(topbar, text="Privilege: ...", style="Muted.TLabel")
        self.priv_badge.pack(side="left", padx=(8, 8))

        ttk.Button(topbar, text="Refresh", command=self.refresh_all).pack(side="right")
        self.demo_btn = ttk.Button(topbar, text="Demo Mode: OFF", command=self.toggle_demo_mode)
        self.demo_btn.pack(side="right", padx=(0, 8))
        self.elevate_btn = ttk.Button(
            topbar, text="Elevate (Admin)", style="Accent.TButton", command=self._on_elevate
        )
        self.elevate_btn.pack(side="right", padx=(0, 8))

        # Body Split: Sidebar + Content
        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True)

        sidebar = ttk.Frame(body, style="Surface.TFrame", width=185, padding=(8, 12))
        sidebar.pack(fill="y", side="left")
        sidebar.pack_propagate(False)

        self.nav_buttons: dict[str, ttk.Button] = {}
        for key, label in (
            ("boot", "Boot Manager"),
            ("esp", "ESP Partitions"),
            ("backup", "NVRAM Backup"),
            ("winpe", "WinPE Builder"),
        ):
            btn = ttk.Button(
                sidebar,
                text=label,
                style="Nav.TButton",
                command=lambda k=key: self.switch_tab(k),
            )
            btn.pack(fill="x", pady=3)
            self.nav_buttons[key] = btn

        self.content_area = ttk.Frame(body, padding=12)
        self.content_area.pack(fill="both", expand=True, side="left")

        # Build all 4 views
        self.tabs: dict[str, ttk.Frame] = {
            "boot": self._build_boot_tab(self.content_area),
            "esp": self._build_esp_tab(self.content_area),
            "backup": self._build_backup_tab(self.content_area),
            "winpe": self._build_winpe_tab(self.content_area),
        }

        # Bottom Status Bar
        statusbar = ttk.Frame(self.root, style="Surface.TFrame", padding=(12, 5))
        statusbar.pack(fill="x", side="bottom")
        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(statusbar, textvariable=self.status_var, style="Muted.TLabel").pack(side="left")

        self.switch_tab("boot")

    def _build_boot_tab(self, parent: ttk.Frame) -> ttk.Frame:
        frame = ttk.Frame(parent)

        # Action toolbar
        bar1 = ttk.Frame(frame)
        bar1.pack(fill="x", pady=(0, 8))
        ttk.Button(bar1, text="Move Up", command=lambda: self._move_entry(-1)).pack(side="left", padx=(0, 4))
        ttk.Button(bar1, text="Move Down", command=lambda: self._move_entry(1)).pack(side="left", padx=(0, 4))
        ttk.Button(bar1, text="Set BootNext", command=self._set_boot_next).pack(side="left", padx=(0, 4))
        ttk.Button(bar1, text="Clear BootNext", command=self._clear_boot_next).pack(side="left", padx=(0, 4))
        ttk.Button(bar1, text="Toggle Active", command=self._toggle_active).pack(side="left", padx=(0, 4))
        ttk.Button(bar1, text="+ Create", style="Accent.TButton", command=self._create_entry).pack(
            side="left", padx=(8, 4)
        )
        ttk.Button(bar1, text="Edit", command=self._edit_entry).pack(side="left", padx=(0, 4))
        ttk.Button(bar1, text="Delete", command=self._delete_entry).pack(side="left", padx=(0, 4))

        # Timeout + Reboot to UEFI
        right_bar = ttk.Frame(bar1)
        right_bar.pack(side="right")
        ttk.Label(right_bar, text="Timeout (s):").pack(side="left", padx=(0, 4))
        self.timeout_var = tk.StringVar(value="5")
        ttk.Spinbox(right_bar, from_=0, to=999, textvariable=self.timeout_var, width=5).pack(
            side="left", padx=(0, 4)
        )
        ttk.Button(right_bar, text="Apply", command=self._apply_timeout).pack(side="left", padx=(0, 8))
        ttk.Button(right_bar, text="Reboot to UEFI", command=self._reboot_to_fw_ui).pack(side="left")

        # Boot entries Treeview
        cols = ("order", "id", "desc", "flags", "path")
        self.boot_tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse", height=11)
        self.boot_tree.heading("order", text="#")
        self.boot_tree.heading("id", text="ID")
        self.boot_tree.heading("desc", text="Description")
        self.boot_tree.heading("flags", text="Status / Flags")
        self.boot_tree.heading("path", text="Loader / Device Path")

        self.boot_tree.column("order", width=45, anchor="center")
        self.boot_tree.column("id", width=85, anchor="center")
        self.boot_tree.column("desc", width=230)
        self.boot_tree.column("flags", width=170)
        self.boot_tree.column("path", width=360)

        self.boot_tree.tag_configure("current", foreground=ACCENT)
        self.boot_tree.tag_configure("next", foreground=COLOR_WARN)
        self.boot_tree.tag_configure("disabled", foreground=TEXT_MUTED)
        self.boot_tree.pack(fill="both", expand=True)
        self.boot_tree.bind("<<TreeviewSelect>>", self._on_boot_select)

        # Inspector Notebook
        insp_nb = ttk.Notebook(frame)
        insp_nb.pack(fill="both", expand=False, pady=(10, 0))

        struct_tab = ttk.Frame(insp_nb, padding=6)
        hex_tab = ttk.Frame(insp_nb, padding=6)
        insp_nb.add(struct_tab, text="EFI_LOAD_OPTION Inspector")
        insp_nb.add(hex_tab, text="Raw Hex Dump")

        self.inspector_text = tk.Text(
            struct_tab, height=9, bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_MONO, relief="flat", wrap="word"
        )
        self.inspector_text.pack(fill="both", expand=True)
        self.inspector_text.configure(state="disabled")

        self.hex_text = tk.Text(
            hex_tab, height=9, bg=BG_SURFACE, fg=ACCENT, font=FONT_MONO, relief="flat", wrap="none"
        )
        self.hex_text.pack(fill="both", expand=True)
        self.hex_text.configure(state="disabled")

        return frame

    def _build_esp_tab(self, parent: ttk.Frame) -> ttk.Frame:
        frame = ttk.Frame(parent)

        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Mount ESP...", style="Accent.TButton", command=self._mount_selected_esp).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(bar, text="Unmount", command=self._unmount_selected_esp).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Scan .efi Files", command=self._scan_selected_esp).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Backup ESP (ZIP)", command=self._backup_esp).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Restore ESP (ZIP)", command=self._restore_esp).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Rebuild Boot (bcdboot)", command=self._rebuild_esp).pack(side="left")

        cols = ("disk", "part", "size", "type", "guid", "mount")
        self.esp_tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse", height=11)
        self.esp_tree.heading("disk", text="Disk")
        self.esp_tree.heading("part", text="Part #")
        self.esp_tree.heading("size", text="Size (MB)")
        self.esp_tree.heading("type", text="Partition Type")
        self.esp_tree.heading("guid", text="Partition GUID")
        self.esp_tree.heading("mount", text="Mount")

        self.esp_tree.column("disk", width=55, anchor="center")
        self.esp_tree.column("part", width=55, anchor="center")
        self.esp_tree.column("size", width=85, anchor="e")
        self.esp_tree.column("type", width=210)
        self.esp_tree.column("guid", width=285)
        self.esp_tree.column("mount", width=80, anchor="center")
        self.esp_tree.tag_configure("esp", foreground=COLOR_ACTIVE)
        self.esp_tree.pack(fill="both", expand=True)

        self.esp_log = tk.Text(
            frame, height=10, bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_MONO, relief="flat"
        )
        self.esp_log.pack(fill="both", expand=False, pady=(10, 0))
        self.esp_log.insert("1.0", "Select a GPT partition above to mount, scan .efi loaders, or backup.\n")
        self.esp_log.configure(state="disabled")
        return frame

    def _build_backup_tab(self, parent: ttk.Frame) -> ttk.Frame:
        frame = ttk.Frame(parent)

        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=(0, 10))
        ttk.Button(bar, text="Export NVRAM Backup (JSON)", style="Accent.TButton", command=self._export_nvram).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(bar, text="Load Backup File...", command=self._load_backup_preview).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="Restore Loaded Backup to NVRAM", command=self._restore_nvram_backup).pack(side="left")

        self.backup_preview = tk.Text(
            frame, bg=BG_SURFACE, fg=TEXT_PRIMARY, font=FONT_MONO, relief="flat"
        )
        self.backup_preview.pack(fill="both", expand=True)
        self.backup_preview.insert(
            "1.0",
            "NVRAM Backup & Restore\n"
            "----------------------\n"
            "Exports BootOrder, BootNext, Timeout, and raw base64-encoded Boot#### blobs.\n",
        )
        self.backup_preview.configure(state="disabled")
        return frame

    def _build_winpe_tab(self, parent: ttk.Frame) -> ttk.Frame:
        frame = ttk.Frame(parent)

        form = ttk.Frame(frame, style="Surface.TFrame", padding=12)
        form.pack(fill="x", pady=(0, 10))

        ttk.Label(form, text="WinPE Emergency Boot Disk Builder", style="Title.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 8)
        )
        ttk.Label(form, text="Source winre.wim / ADK:", style="Surface.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        default_wim = r"C:\Windows\System32\Recovery\Winre.wim"
        self.wim_var = tk.StringVar(value=default_wim if os.path.exists(default_wim) else r"C:\Recovery\WindowsRE\winre.wim")
        ttk.Entry(form, textvariable=self.wim_var, width=56).grid(row=1, column=1, sticky="ew", padx=6)
        ttk.Button(form, text="Browse...", command=self._browse_wim).grid(row=1, column=2)

        ttk.Label(form, text="Target USB Drive:", style="Surface.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        self.usb_var = tk.StringVar(value="E:")
        ttk.Entry(form, textvariable=self.usb_var, width=12).grid(row=2, column=1, sticky="w", padx=6)

        ttk.Button(form, text="Generate Build Script", style="Accent.TButton", command=self._generate_winpe_script).grid(
            row=3, column=1, sticky="w", padx=6, pady=(8, 0)
        )
        ttk.Button(form, text="Save Script (.ps1)", command=self._save_winpe_script).grid(
            row=3, column=2, pady=(8, 0)
        )

        self.winpe_text = tk.Text(frame, bg=BG_SURFACE, fg=ACCENT, font=FONT_MONO, relief="flat")
        self.winpe_text.pack(fill="both", expand=True)
        self._generate_winpe_script()
        return frame

    def switch_tab(self, key: str) -> None:
        self._current_tab = key
        for k, frame in self.tabs.items():
            if k == key:
                frame.pack(fill="both", expand=True)
                self.nav_buttons[k].configure(style="NavActive.TButton")
            else:
                frame.pack_forget()
                self.nav_buttons[k].configure(style="Nav.TButton")

    def toggle_demo_mode(self) -> None:
        self.demo_mode = not self.demo_mode
        self.nvram = MockNvramManager() if self.demo_mode else Win32NvramManager()
        self.esp = MockEspManager() if self.demo_mode else Win32EspManager()
        self.refresh_all()

    def _on_elevate(self) -> None:
        if relaunch_as_admin():
            self.root.destroy()
        else:
            messagebox.showerror("UAC", "Elevation cancelled or failed.", parent=self.root)

    def refresh_all(self) -> None:
        self.demo_btn.configure(text=f"Demo Mode: {'ON' if self.demo_mode else 'OFF'}")
        self.state = self.nvram.load_state()
        self.partitions = self.esp.list_gpt_partitions()

        self.fw_badge.configure(text=f"Firmware: {self.state.firmware_type}")
        if self.state.privilege_ok:
            self.priv_badge.configure(text=self.state.privilege_msg, foreground=COLOR_ACTIVE)
        else:
            self.priv_badge.configure(text=self.state.privilege_msg, foreground=COLOR_WARN)

        if self.state.is_admin or self.demo_mode:
            self.elevate_btn.pack_forget()
        else:
            self.elevate_btn.pack(side="right", padx=(0, 8))

        if self.state.timeout is not None:
            self.timeout_var.set(str(self.state.timeout))

        self._populate_boot_tree()
        self._populate_esp_tree()
        self.set_status(
            f"Loaded {len(self.state.entries)} boot entries, {len(self.partitions)} GPT partitions."
        )

    def _populate_boot_tree(self) -> None:
        for iid in self.boot_tree.get_children():
            self.boot_tree.delete(iid)
        if not self.state:
            return

        ordered_ids = list(self.state.boot_order)
        for bid in sorted(self.state.entries):
            if bid not in ordered_ids:
                ordered_ids.append(bid)

        for idx, bid in enumerate(ordered_ids, start=1):
            entry = self.state.entries.get(bid)
            if not entry:
                continue
            flags: list[str] = []
            tags: list[str] = []
            if bid == self.state.boot_current:
                flags.append("CURRENT")
                tags.append("current")
            if bid == self.state.boot_next:
                flags.append("NEXT")
                tags.append("next")
            flags.append("ACTIVE" if entry.is_active else "DISABLED")
            if not entry.is_active:
                tags.append("disabled")
            if entry.is_hidden:
                flags.append("HIDDEN")
            if bid not in self.state.boot_order:
                flags.append("UNLISTED")

            order_str = str(idx) if bid in self.state.boot_order else "-"
            loader = entry.file_path or entry.device_path_summary
            self.boot_tree.insert(
                "",
                "end",
                iid=str(bid),
                values=(order_str, entry.boot_name, entry.description, ", ".join(flags), loader),
                tags=tuple(tags),
            )

    def _populate_esp_tree(self) -> None:
        for iid in self.esp_tree.get_children():
            self.esp_tree.delete(iid)
        for idx, p in enumerate(self.partitions):
            tags = ("esp",) if p.is_esp else ()
            self.esp_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(
                    p.disk_number,
                    p.partition_number,
                    f"{p.size_mb:.1f}",
                    p.type_label,
                    str(p.partition_guid).upper(),
                    p.mount_point or "-",
                ),
                tags=tags,
            )

    def _selected_boot_id(self) -> int | None:
        sel = self.boot_tree.selection()
        return int(sel[0]) if sel else None

    def _selected_partition(self) -> GptPartition | None:
        sel = self.esp_tree.selection()
        if not sel:
            return None
        idx = int(sel[0])
        return self.partitions[idx] if 0 <= idx < len(self.partitions) else None

    def _on_boot_select(self, _evt=None) -> None:
        bid = self._selected_boot_id()
        if bid is None or not self.state or bid not in self.state.entries:
            return
        entry = self.state.entries[bid]
        raw = entry.to_bytes()

        lines = [
            f"Variable   : {entry.boot_name}",
            f"Description: {entry.description}",
            f"Attributes : 0x{entry.attributes:08X} (Active={entry.is_active}, Hidden={entry.is_hidden})",
            f"Loader Path: {entry.file_path or '<none>'}",
            f"Part GUID  : {str(entry.partition_guid).upper() if entry.partition_guid else '<none>'}",
            f"Optional   : {len(entry.optional_data)} bytes",
            "Device Path Chain:",
        ]
        for i, node in enumerate(entry.device_paths, start=1):
            lines.append(f"  [{i}] {node.describe()}")

        self.inspector_text.configure(state="normal")
        self.inspector_text.delete("1.0", "end")
        self.inspector_text.insert("1.0", "\n".join(lines))
        self.inspector_text.configure(state="disabled")

        self.hex_text.configure(state="normal")
        self.hex_text.delete("1.0", "end")
        self.hex_text.insert("1.0", _format_hex_dump(raw))
        self.hex_text.configure(state="disabled")

    def _move_entry(self, delta: int) -> None:
        bid = self._selected_boot_id()
        if bid is None or not self.state:
            return
        order = list(self.state.boot_order)
        if bid not in order:
            return
        idx = order.index(bid)
        new_idx = idx + delta
        if not (0 <= new_idx < len(order)):
            return
        order[idx], order[new_idx] = order[new_idx], order[idx]
        try:
            self.nvram.set_boot_order(order)
            self.refresh_all()
            self.boot_tree.selection_set(str(bid))
            self.set_status(f"Moved Boot{bid:04X} to position {new_idx + 1}.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _set_boot_next(self) -> None:
        bid = self._selected_boot_id()
        if bid is None:
            return
        try:
            self.nvram.set_boot_next(bid)
            self.refresh_all()
            self.set_status(f"BootNext set to Boot{bid:04X}.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _clear_boot_next(self) -> None:
        try:
            self.nvram.set_boot_next(None)
            self.refresh_all()
            self.set_status("BootNext cleared.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _toggle_active(self) -> None:
        bid = self._selected_boot_id()
        if bid is None:
            return
        try:
            active = self.nvram.toggle_active(bid)
            self.refresh_all()
            self.boot_tree.selection_set(str(bid))
            self.set_status(f"Boot{bid:04X} Active={active}.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _create_entry(self) -> None:
        if not self.state:
            return
        alloc_id = self.nvram.allocate_boot_id(set(self.state.entries))
        dlg = EntryEditorDialog(
            self.root, "Create UEFI Boot Entry", self.partitions, allocated_id=alloc_id
        )
        self.root.wait_window(dlg)
        if dlg.result:
            try:
                self.nvram.save_entry(dlg.result)
                if dlg.result.boot_id not in self.state.boot_order:
                    self.nvram.set_boot_order(self.state.boot_order + [dlg.result.boot_id])
                self.refresh_all()
                self.set_status(f"Created {dlg.result.boot_name} ({dlg.result.description}).")
            except Exception as exc:
                messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _edit_entry(self) -> None:
        bid = self._selected_boot_id()
        if bid is None or not self.state or bid not in self.state.entries:
            return
        dlg = EntryEditorDialog(
            self.root, f"Edit Boot{bid:04X}", self.partitions, existing=self.state.entries[bid]
        )
        self.root.wait_window(dlg)
        if dlg.result:
            try:
                self.nvram.save_entry(dlg.result)
                self.refresh_all()
                self.set_status(f"Updated {dlg.result.boot_name}.")
            except Exception as exc:
                messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _delete_entry(self) -> None:
        bid = self._selected_boot_id()
        if bid is None or not self.state:
            return
        if bid == self.state.boot_current:
            if not messagebox.askyesno(
                "Confirm Delete", f"Boot{bid:04X} is the CURRENT boot entry! Delete anyway?", parent=self.root
            ):
                return
        elif not messagebox.askyesno("Confirm Delete", f"Delete Boot{bid:04X} from NVRAM?", parent=self.root):
            return
        try:
            self.nvram.delete_entry(bid)
            self.refresh_all()
            self.set_status(f"Deleted Boot{bid:04X}.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _apply_timeout(self) -> None:
        try:
            sec = int(self.timeout_var.get())
            self.nvram.set_timeout(sec)
            self.refresh_all()
            self.set_status(f"UEFI Timeout set to {sec}s.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _reboot_to_fw_ui(self) -> None:
        if not messagebox.askyesno(
            "Reboot to UEFI Firmware",
            "Set OsIndications = BootToFwUI and reboot into BIOS/UEFI setup?",
            parent=self.root,
        ):
            return
        try:
            self.nvram.set_boot_to_fw_ui()
            if not self.demo_mode:
                subprocess.run(["shutdown", "/r", "/t", "3"], check=False)
            self.set_status("OsIndications BootToFwUI set.")
        except Exception as exc:
            messagebox.showerror("NVRAM Error", str(exc), parent=self.root)

    def _log_esp(self, msg: str) -> None:
        self.esp_log.configure(state="normal")
        self.esp_log.insert("end", msg + "\n")
        self.esp_log.see("end")
        self.esp_log.configure(state="disabled")

    def _mount_selected_esp(self) -> None:
        p = self._selected_partition()
        if not p:
            return
        free = get_free_drive_letters()
        letter = simpledialog.askstring(
            "Mount Partition",
            f"Enter drive letter to mount Disk {p.disk_number} Part {p.partition_number}:",
            initialvalue=free[0] if free else "S",
            parent=self.root,
        )
        if not letter:
            return
        try:
            self.esp.mount_esp(p.volume_guid, letter)
            self.refresh_all()
            self._log_esp(f"Mounted {p.volume_guid} at {letter.upper()}:\\")
        except Exception as exc:
            messagebox.showerror("Mount Error", str(exc), parent=self.root)

    def _unmount_selected_esp(self) -> None:
        p = self._selected_partition()
        if not p or not p.mount_point:
            return
        try:
            self.esp.unmount_esp(p.mount_point)
            self.refresh_all()
            self._log_esp(f"Unmounted {p.mount_point}")
        except Exception as exc:
            messagebox.showerror("Unmount Error", str(exc), parent=self.root)

    def _scan_selected_esp(self) -> None:
        p = self._selected_partition()
        if p and p.mount_point and os.path.isdir(p.mount_point):
            root = p.mount_point
        else:
            root = filedialog.askdirectory(title="Select Mounted ESP Root", parent=self.root)
        if not root:
            return
        files = scan_efi_binaries(root)
        self._log_esp(f"Scanned {root}: {len(files)} .efi file(s)")
        for f in files:
            self._log_esp(f"  {f}")

    def _backup_esp(self) -> None:
        p = self._selected_partition()
        root = p.mount_point if (p and p.mount_point and os.path.isdir(p.mount_point)) else filedialog.askdirectory(
            title="Select Mounted ESP Root", parent=self.root
        )
        if not root:
            return
        out_zip = filedialog.asksaveasfilename(
            title="Save ESP Backup ZIP", defaultextension=".zip", filetypes=[("ZIP Archive", "*.zip")], parent=self.root
        )
        if not out_zip:
            return
        try:
            count = backup_esp_to_zip(root, out_zip)
            self._log_esp(f"Backed up {count} files from {root} -> {out_zip}")
        except Exception as exc:
            messagebox.showerror("Backup Error", str(exc), parent=self.root)

    def _restore_esp(self) -> None:
        in_zip = filedialog.askopenfilename(
            title="Select ESP Backup ZIP", filetypes=[("ZIP Archive", "*.zip")], parent=self.root
        )
        if not in_zip:
            return
        p = self._selected_partition()
        root = p.mount_point if (p and p.mount_point and os.path.isdir(p.mount_point)) else filedialog.askdirectory(
            title="Select Target ESP Root", parent=self.root
        )
        if not root:
            return
        try:
            count = restore_esp_from_zip(in_zip, root)
            self._log_esp(f"Restored {count} files into {root}")
        except Exception as exc:
            messagebox.showerror("Restore Error", str(exc), parent=self.root)

    def _rebuild_esp(self) -> None:
        p = self._selected_partition()
        if not p or not p.mount_point:
            messagebox.showinfo("Rebuild ESP", "Mount the ESP partition to a drive letter first.", parent=self.root)
            return
        if self.demo_mode:
            self._log_esp(f"[DEMO] Would execute: bcdboot C:\\Windows /s {p.mount_point.rstrip(chr(92))} /f UEFI")
            return
        rc, out = rebuild_windows_esp(p.mount_point)
        self._log_esp(f"bcdboot exited {rc}: {out}")

    def _export_nvram(self) -> None:
        out = filedialog.asksaveasfilename(
            title="Export NVRAM Backup", defaultextension=".json", filetypes=[("JSON", "*.json")], parent=self.root
        )
        if not out:
            return
        try:
            count = self.nvram.export_backup_json(out)
            self.set_status(f"Exported {count} NVRAM entries to {out}.")
        except Exception as exc:
            messagebox.showerror("Export Error", str(exc), parent=self.root)

    def _load_backup_preview(self) -> None:
        path = filedialog.askopenfilename(title="Open NVRAM Backup", filetypes=[("JSON", "*.json")], parent=self.root)
        if not path:
            return
        with open(path, "r", encoding="utf-8") as f:
            self._loaded_backup = json.load(f)
        self.backup_preview.configure(state="normal")
        self.backup_preview.delete("1.0", "end")
        self.backup_preview.insert("1.0", json.dumps(self._loaded_backup, indent=2))
        self.backup_preview.configure(state="disabled")
        self._loaded_backup_path = path

    def _restore_nvram_backup(self) -> None:
        path = getattr(self, "_loaded_backup_path", None)
        if not path:
            messagebox.showinfo("Restore", "Load a backup JSON file first.", parent=self.root)
            return
        if not messagebox.askyesno("Confirm Restore", "Overwrite NVRAM Boot variables from this backup?", parent=self.root):
            return
        try:
            self.nvram.import_backup_json(path)
            self.refresh_all()
            self.set_status("NVRAM backup restored.")
        except Exception as exc:
            messagebox.showerror("Restore Error", str(exc), parent=self.root)

    def _browse_wim(self) -> None:
        path = filedialog.askopenfilename(title="Select winre.wim", filetypes=[("WIM Image", "*.wim")], parent=self.root)
        if path:
            self.wim_var.set(path)

    def _generate_winpe_script(self) -> None:
        wim = self.wim_var.get().strip()
        usb = self.usb_var.get().strip().rstrip("\\").rstrip(":") + ":"
        script = (
            f"# NEON-UEFI WinPE Emergency Boot Media Script (Run as Administrator)\n"
            f"$WimPath = '{wim}'\n"
            f"$UsbDrive = '{usb}'\n"
            f"$MountDir = \"$env:TEMP\\neon_winpe_mnt\"\n"
            f"New-Item -ItemType Directory -Force -Path $MountDir, \"$UsbDrive\\sources\", \"$UsbDrive\\EFI\\Boot\" | Out-Null\n"
            f"Copy-Item $WimPath \"$UsbDrive\\sources\\boot.wim\" -Force\n"
            f"dism /Mount-Wim /WimFile:\"$UsbDrive\\sources\\boot.wim\" /index:1 /MountDir:$MountDir\n"
            f"# Inject NEON-UEFI or launch shell into winpeshl.ini\n"
            f"Set-Content \"$MountDir\\Windows\\System32\\winpeshl.ini\" \"[LaunchApps]`n%SYSTEMDRIVE%\\Windows\\System32\\cmd.exe\"\n"
            f"Copy-Item \"$MountDir\\Windows\\Boot\\EFI\\bootmgfw.efi\" \"$UsbDrive\\EFI\\Boot\\bootx64.efi\" -Force\n"
            f"dism /Unmount-Wim /MountDir:$MountDir /Commit\n"
            f"Write-Host 'WinPE UEFI USB ready on' $UsbDrive -ForegroundColor Cyan\n"
        )
        self.winpe_text.delete("1.0", "end")
        self.winpe_text.insert("1.0", script)

    def _save_winpe_script(self) -> None:
        out = filedialog.asksaveasfilename(
            title="Save WinPE PowerShell Script", defaultextension=".ps1", filetypes=[("PowerShell", "*.ps1")], parent=self.root
        )
        if not out:
            return
        with open(out, "w", encoding="utf-8") as f:
            f.write(self.winpe_text.get("1.0", "end"))
        self.set_status(f"Saved WinPE script to {out}.")

    def set_status(self, msg: str) -> None:
        self.status_var.set(msg)

    def run(self) -> None:
        self.root.mainloop()
