import os
import sys
import struct
import json
import hashlib
import zlib
import re
import zipfile
import io
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from typing import List

# Core crypto imports
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# Androguard import
try:
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    HAS_ANDROGUARD = True
except ImportError:
    HAS_ANDROGUARD = False


# ============================================================
#  CORE UNPACKER ENGINE (same logic as CLI version)
# ============================================================

class Instruction:
    def __init__(self, method_index, size, data):
        self.method_index = method_index
        self.size = size
        self.data = data

class DexCode:
    def __init__(self, method_count, instructions):
        self.method_count = method_count
        self.instructions = instructions

class MultiDexCode:
    def __init__(self, version, dex_count, dex_codes):
        self.version = version
        self.dex_count = dex_count
        self.dex_codes = dex_codes

def get_elf_key(so_path):
    with open(so_path, 'rb') as f:
        elf_data = f.read()

    phoff, = struct.unpack('<Q', elf_data[32:40])
    phnum = struct.unpack('<H', elf_data[56:58])[0]
    phentsize = struct.unpack('<H', elf_data[54:56])[0]

    pt_load_segments = []
    dynamic_offset, dynamic_size = 0, 0
    for i in range(phnum):
        offset = phoff + i * phentsize
        p_type, = struct.unpack('<I', elf_data[offset:offset+4])
        if p_type == 1:
            p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack('<QQQQQQ', elf_data[offset+8:offset+56])
            pt_load_segments.append((p_offset, p_vaddr, p_filesz))
        elif p_type == 2:
            dynamic_offset, _, _, dynamic_size = struct.unpack('<QQQQ', elf_data[offset+8:offset+40])

    def va_to_offset(va):
        for p_offset, p_vaddr, p_filesz in pt_load_segments:
            if p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None

    dynstr_offset = 0
    for r_off in range(dynamic_offset, dynamic_offset + dynamic_size, 16):
        tag, val = struct.unpack('<QQ', elf_data[r_off:r_off+16])
        if tag == 5:
            dynstr_offset = val
            break

    shoff, = struct.unpack('<Q', elf_data[40:48])
    shnum = struct.unpack('<H', elf_data[62:64])[0]
    shentsize = struct.unpack('<H', elf_data[58:60])[0]

    dynsym_offset, dynsym_size = 0, 0
    for i in range(shnum):
        entry = shoff + i * shentsize
        sh_type, = struct.unpack('<I', elf_data[entry+4:entry+8])
        if sh_type == 11:
            dynsym_offset, dynsym_size = struct.unpack('<QQ', elf_data[entry+24:entry+40])
            break

    if not dynsym_offset or not dynstr_offset:
        raise ValueError("Could not find dynamic symbol table or string table in ELF")

    val_offset = None
    for sym_idx in range(dynsym_size // 24):
        sym_off = dynsym_offset + sym_idx * 24
        name_offset, = struct.unpack('<I', elf_data[sym_off:sym_off+4])
        curr_val, = struct.unpack('<Q', elf_data[sym_off+8:sym_off+16])
        if name_offset < len(elf_data) - dynstr_offset:
            name_end = elf_data.find(b'\x00', dynstr_offset + name_offset)
            sym_name = elf_data[dynstr_offset + name_offset : name_end].decode('utf-8', errors='ignore')
            if sym_name == "DPT_UNKNOWN_DATA":
                val_offset = curr_val
                break

    if val_offset is None:
        raise ValueError("Symbol DPT_UNKNOWN_DATA not found")

    off_key = va_to_offset(val_offset)
    if not off_key:
        raise ValueError(f"Could not map symbol VA 0x{val_offset:x} to file offset")

    return elf_data[off_key:off_key+16]

def decrypt_config(config_path, key):
    with open(config_path, 'rb') as f:
        ciphertext = f.read()

    candidates = []
    for first_part in ['A', 'B']:
        for second_part in ['X', 'Y']:
            iv = bytearray(16)
            if first_part == 'A':
                iv[0] = 0x2f; iv[1] = key[0]; iv[2] = key[1]; iv[3] = key[2]
            else:
                iv[0] = key[0]; iv[1] = key[1]; iv[2] = key[2]; iv[3] = 0x2f
            iv[4:8] = key[4:8]
            if second_part == 'X':
                iv[8] = 0x76; iv[9] = key[8]
            else:
                iv[8] = key[8]; iv[9] = 0x76
            iv[10:16] = key[10:16]
            candidates.append(bytes(iv))

    for iv in candidates:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        try:
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            if b"app_name" in plaintext:
                pad_len = plaintext[-1]
                if pad_len < 16:
                    plaintext = plaintext[:-pad_len]
                config_str = plaintext.decode('utf-8', errors='ignore')
                json_start = config_str.find('{')
                if json_start != -1:
                    config_str = config_str[json_start:]
                return json.loads(config_str)
        except Exception:
            continue
    raise ValueError("Failed to decrypt configuration")

def extract_embedded_zip(dex_path, output_dir):
    with open(dex_path, 'rb') as f:
        data = f.read()
    zip_start = data.find(b'PK\x03\x04')
    if zip_start == -1:
        raise ValueError("ZIP not found inside DEX")
    zip_data = data[zip_start:]
    with zipfile.ZipFile(io.BytesIO(zip_data)) as zf:
        os.makedirs(output_dir, exist_ok=True)
        zf.extractall(output_dir)
    return True

import subprocess
import shutil

def process_manifest(manifest_path: str, real_app: str, real_acf: str, output_dir: str, apk_path: str = None, log_cb=None):
    def slog(msg):
        if log_cb: log_cb(msg)
        else: print(msg)

    slog("Processing AndroidManifest.xml...")
    out_manifest = os.path.join(output_dir, "AndroidManifest.xml")
    
    with open(manifest_path, 'rb') as f:
        header = f.read(4)
    is_raw = (header == b'\x03\x00\x08\x00')

    # Detect apktool command or local apktool.jar
    apktool_cmd = None
    apktool_path = shutil.which("apktool")
    java_path = shutil.which("java")
    
    if apktool_path:
        apktool_cmd = [apktool_path]
    elif java_path and os.path.exists("apktool.jar"):
        apktool_cmd = [java_path, "-jar", "apktool.jar"]
    
    if apk_path and apktool_cmd:
        slog("APK and apktool provided. Decompiling resources...")
        temp_dir = os.path.join(output_dir, "apktool_temp")
        subprocess.run(apktool_cmd + ["d", "-s", "-f", apk_path, "-o", temp_dir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        target_xml = os.path.join(temp_dir, "AndroidManifest.xml")
        if os.path.exists(target_xml):
            patch_manifest_text(target_xml, real_app, real_acf)
            slog("Recompiling patched resources using apktool...")
            out_apk = os.path.join(output_dir, "patched_temp.apk")
            subprocess.run(apktool_cmd + ["b", temp_dir, "-o", out_apk], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            if os.path.exists(out_apk):
                with zipfile.ZipFile(out_apk, 'r') as zf:
                    with open(out_manifest, 'wb') as mf:
                        mf.write(zf.read("AndroidManifest.xml"))
                os.remove(out_apk)
                slog(f"Compiled patched AndroidManifest.xml extracted to output.")
            else:
                slog("ERROR: Failed to recompile using apktool. Saving readable text instead.")
                shutil.copy(target_xml, out_manifest)
        else:
            slog("ERROR: apktool failed to extract AndroidManifest.xml.")
            
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
            
    else:
        if apk_path and not apktool_cmd:
            slog("ERROR: apktool or Java is not installed/found! Skipping binary recompilation.")

        if not is_raw:
            patch_manifest_text(manifest_path, real_app, real_acf)
            shutil.copy(manifest_path, out_manifest)
            slog(f"Patched decompiled AndroidManifest.xml saved to output.")
        else:
            slog("Raw binary manifest detected without APK. Decoding to text using androguard...")
            try:
                from androguard.core.bytecodes.axml import AXMLPrinter
                with open(manifest_path, 'rb') as f:
                    ap = AXMLPrinter(f.read())
                xml_text = ap.get_buff()
                with open(out_manifest, 'wb') as f:
                    f.write(xml_text)
                patch_manifest_text(out_manifest, real_app, real_acf)
                slog(f"Decoded and patched AndroidManifest.xml saved as text to output.")
                slog("Note: Recompilation to binary requires apktool.")
            except Exception as e:
                slog(f"ERROR: Failed to decode raw manifest with androguard: {e}")

def patch_manifest_text(manifest_path: str, real_app: str, real_acf: str):
    """Updates AndroidManifest.xml strings to point directly to real unpacked components."""
    with open(manifest_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Patch ProxyApplication to real app class name
    content = re.sub(r'android:name="[^"]*ProxyApplication"', f'android:name="{real_app}"', content)
    
    # Patch component factory
    if real_acf:
        content = re.sub(r'android:appComponentFactory="[^"]*"', f'android:appComponentFactory="{real_acf}"', content)
    else:
        content = re.sub(r'\s*android:appComponentFactory="[^"]*"', '', content)

    # Save changes
    with open(manifest_path, 'w', encoding='utf-8') as f:
        f.write(content)

def read_encrypted_payload(file_path, xor_key):
    with open(file_path, 'rb') as f:
        version = struct.unpack('<H', f.read(2))[0]
        dex_count = struct.unpack('<H', f.read(2))[0]
        dex_offsets = [struct.unpack('<I', f.read(4))[0] for _ in range(dex_count)]
        dex_codes = []
        for offset in dex_offsets:
            f.seek(offset)
            method_count = struct.unpack('<H', f.read(2))[0]
            instructions = []
            for _ in range(method_count):
                method_index = struct.unpack('<I', f.read(4))[0]
                data_size = struct.unpack('<I', f.read(4))[0]
                data = f.read(data_size)
                decrypted = bytearray(data)
                for j in range(0, len(data) - len(data) % 4, 4):
                    val = struct.unpack('<I', data[j:j+4])[0]
                    struct.pack_into('<I', decrypted, j, val ^ xor_key)
                if len(data) % 4 == 2:
                    j = len(data) - 2
                    val = struct.unpack('<H', data[j:j+2])[0]
                    struct.pack_into('<H', decrypted, j, val ^ (xor_key & 0xffff))
                instructions.append(Instruction(method_index, data_size, bytes(decrypted)))
            dex_codes.append(DexCode(method_count, instructions))
    return MultiDexCode(version, dex_count, dex_codes)

def get_method_offset(dex_file, method_index, cache):
    if dex_file not in cache:
        cache[dex_file] = {}
        dex = DalvikVMFormat(open(dex_file, 'rb').read())
        for cls in dex.get_classes():
            for method in cls.get_methods():
                if method.get_code_off() != 0:
                    cache[dex_file][method.get_method_idx()] = method.get_code_off() + 16
    return cache[dex_file].get(method_index)

def fix_checksums(dex_file):
    with open(dex_file, 'r+b') as f:
        data = f.read()
        f.seek(32); f.write(struct.pack('<I', len(data)))
        sha1 = hashlib.sha1(data[32:]).digest()
        f.seek(12); f.write(sha1)
        checksum = zlib.adler32(data[12:]) & 0xffffffff
        f.seek(8); f.write(struct.pack('<I', checksum))

def restore_bytecode(dex_file, dex_code, cache):
    restored = 0
    with open(dex_file, 'r+b') as f:
        for insn in dex_code.instructions:
            offset = get_method_offset(dex_file, insn.method_index, cache)
            if offset is None:
                continue
            f.seek(offset)
            f.write(insn.data)
            restored += 1
    fix_checksums(dex_file)
    return restored, len(dex_code.instructions)


# ============================================================
#  MODERN GUI APPLICATION
# ============================================================

# Color palette
BG_DARK      = "#0d1117"
BG_CARD      = "#161b22"
BG_CARD_HOVER= "#1c2333"
BG_INPUT     = "#0d1117"
ACCENT       = "#58a6ff"
ACCENT_GLOW  = "#1f6feb"
ACCENT_GREEN = "#3fb950"
ACCENT_RED   = "#f85149"
ACCENT_AMBER = "#d29922"
TEXT_PRIMARY  = "#e6edf3"
TEXT_SECONDARY= "#8b949e"
TEXT_DIM      = "#484f58"
BORDER       = "#30363d"
BORDER_ACCENT= "#58a6ff"

class AnimatedButton(tk.Canvas):
    """Custom animated button with hover glow effect."""
    def __init__(self, parent, text, command=None, width=280, height=52,
                 bg=ACCENT_GLOW, fg="#ffffff", font_size=12, icon=None, **kwargs):
        super().__init__(parent, width=width, height=height,
                        bg=BG_DARK, highlightthickness=0, **kwargs)
        self.command = command
        self.btn_bg = bg
        self.btn_fg = fg
        self.btn_width = width
        self.btn_height = height
        self._hover = False
        self._text = text
        self._icon = icon
        self._font_size = font_size
        self._draw()
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<Button-1>", self._on_click)

    def _draw(self):
        self.delete("all")
        r = 10
        w, h = self.btn_width, self.btn_height
        color = self.btn_bg if not self._hover else ACCENT
        # Glow effect on hover
        if self._hover:
            self.create_rectangle(2, 2, w-2, h-2, fill="", outline=ACCENT, width=2)
        # Rounded rectangle
        self.create_rectangle(4, 4, w-4, h-4, fill=color, outline="", width=0)
        # Text
        display_text = self._text
        if self._icon:
            display_text = f"{self._icon}  {self._text}"
        self.create_text(w//2, h//2, text=display_text, fill=self.btn_fg,
                        font=("Segoe UI Semibold", self._font_size))

    def _on_enter(self, e):
        self._hover = True
        self._draw()
        self.config(cursor="hand2")

    def _on_leave(self, e):
        self._hover = False
        self._draw()

    def _on_click(self, e):
        if self.command:
            self.command()


class FileEntry(tk.Frame):
    """Custom styled file picker row."""
    def __init__(self, parent, label_text, filetypes=None, **kwargs):
        super().__init__(parent, bg=BG_CARD, **kwargs)
        self.filepath = tk.StringVar()
        self.filetypes = filetypes or [("All files", "*.*")]

        lbl = tk.Label(self, text=label_text, font=("Segoe UI", 10),
                       fg=TEXT_SECONDARY, bg=BG_CARD, anchor="w")
        lbl.pack(fill="x", padx=12, pady=(8, 2))

        row = tk.Frame(self, bg=BG_CARD)
        row.pack(fill="x", padx=12, pady=(0, 8))

        entry = tk.Entry(row, textvariable=self.filepath, font=("Consolas", 10),
                        bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=ACCENT,
                        relief="flat", highlightthickness=1, highlightcolor=ACCENT,
                        highlightbackground=BORDER)
        entry.pack(side="left", fill="x", expand=True, ipady=6)

        btn = tk.Button(row, text="Browse", font=("Segoe UI", 9),
                       bg=BG_CARD_HOVER, fg=ACCENT, relief="flat",
                       activebackground=ACCENT_GLOW, activeforeground="#fff",
                       cursor="hand2", command=self._browse)
        btn.pack(side="right", padx=(8, 0), ipady=4, ipadx=10)

    def _browse(self):
        path = filedialog.askopenfilename(filetypes=self.filetypes)
        if path:
            self.filepath.set(path)

    def get(self):
        return self.filepath.get()


class StatusBadge(tk.Label):
    """Colored status indicator."""
    def __init__(self, parent, **kwargs):
        super().__init__(parent, text="", font=("Segoe UI", 9),
                        bg=BG_CARD, fg=TEXT_DIM, **kwargs)
        self.set_idle()

    def set_idle(self):
        self.config(text="  WAITING", fg=TEXT_DIM)

    def set_running(self):
        self.config(text="  RUNNING", fg=ACCENT_AMBER)

    def set_done(self):
        self.config(text="  DONE", fg=ACCENT_GREEN)

    def set_error(self, msg="ERROR"):
        self.config(text=f"  {msg}", fg=ACCENT_RED)


class DPTUnpackerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DPT-Shell Unpacker")
        self.geometry("820x720")
        self.configure(bg=BG_DARK)
        self.resizable(True, True)
        self.minsize(820, 720)

        # Try to center on screen
        self.update_idletasks()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = (sw - 820) // 2
        y = (sh - 720) // 2
        self.geometry(f"820x720+{x}+{y}")

        self._build_home()

    # ── HOME SCREEN ──────────────────────────────────────────
    def _build_home(self):
        self._clear()

        # Header
        header = tk.Frame(self, bg=BG_DARK)
        header.pack(fill="x", pady=(40, 10))

        tk.Label(header, text="DPT-SHELL UNPACKER", font=("Segoe UI Black", 24),
                fg=ACCENT, bg=BG_DARK).pack()
        tk.Label(header, text="Dynamic Packer Reverse Engineering Tool",
                font=("Segoe UI", 11), fg=TEXT_SECONDARY, bg=BG_DARK).pack(pady=(4, 0))

        # Separator line
        sep = tk.Frame(self, bg=ACCENT_GLOW, height=2)
        sep.pack(fill="x", padx=160, pady=(20, 40))

        # Mode selection label
        tk.Label(self, text="SELECT MODE", font=("Segoe UI Semibold", 13),
                fg=TEXT_PRIMARY, bg=BG_DARK).pack(pady=(0, 24))

        # Cards container
        cards = tk.Frame(self, bg=BG_DARK)
        cards.pack()

        # Card 1 - APK Mode
        self._build_mode_card(
            cards,
            icon="\u2B1B",
            title="Select APK",
            desc="Auto-extract all required files\nfrom a protected APK package",
            command=self._show_apk_mode,
            col=0
        )

        # Spacer
        tk.Frame(cards, bg=BG_DARK, width=32).grid(row=0, column=1)

        # Card 2 - Manual Mode
        self._build_mode_card(
            cards,
            icon="\u2699",
            title="Select Files Manually",
            desc="Pick individual files yourself:\n.so, classes.dex, OoooooOooo, config",
            command=self._show_manual_mode,
            col=2
        )

        # Footer
        footer = tk.Frame(self, bg=BG_DARK)
        footer.pack(side="bottom", fill="x", pady=20)
        
        self.recompile_var = tk.BooleanVar(value=False)
        cb = tk.Checkbutton(footer, text="Auto Recompile & Sign APK (APK Mode)", variable=self.recompile_var, 
                           bg=BG_DARK, fg=TEXT_PRIMARY, selectcolor=BG_CARD, 
                           activebackground=BG_DARK, activeforeground=ACCENT, font=("Segoe UI", 10))
        cb.pack(pady=(0, 10))
        
        tk.Label(footer, text="Powered by Reverse Engineering Research",
                font=("Segoe UI", 9), fg=TEXT_DIM, bg=BG_DARK).pack()

    def _build_mode_card(self, parent, icon, title, desc, command, col):
        card = tk.Frame(parent, bg=BG_CARD, highlightbackground=BORDER,
                       highlightthickness=1, width=320, height=260)
        card.grid(row=0, column=col, sticky="nsew")
        card.grid_propagate(False)

        inner = tk.Frame(card, bg=BG_CARD)
        inner.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(inner, text=icon, font=("Segoe UI", 36),
                fg=ACCENT, bg=BG_CARD).pack(pady=(0, 12))
        tk.Label(inner, text=title, font=("Segoe UI Semibold", 15),
                fg=TEXT_PRIMARY, bg=BG_CARD).pack()
        tk.Label(inner, text=desc, font=("Segoe UI", 10),
                fg=TEXT_SECONDARY, bg=BG_CARD, justify="center").pack(pady=(8, 20))

        btn = AnimatedButton(inner, text="Select", command=command,
                           width=200, height=42, font_size=11)
        btn.pack()

        # Hover effect on entire card
        def on_enter(e):
            card.config(highlightbackground=ACCENT)
        def on_leave(e):
            card.config(highlightbackground=BORDER)
        card.bind("<Enter>", on_enter)
        card.bind("<Leave>", on_leave)

    # ── APK MODE ─────────────────────────────────────────────
    def _show_apk_mode(self):
        apk_path = filedialog.askopenfilename(
            title="Select Protected APK",
            filetypes=[("APK files", "*.apk"), ("All files", "*.*")]
        )
        if not apk_path:
            return

        self._clear()
        self._build_processing_screen("APK Mode", apk_path)

        # Extract files from APK in background
        threading.Thread(target=self._process_apk, args=(apk_path,), daemon=True).start()

    def _process_apk(self, apk_path):
        try:
            self._log("Extracting files from APK...")
            self._set_step_status(0, "running")

            temp_dir = os.path.join(os.path.dirname(apk_path), "_dpt_temp_extract")
            os.makedirs(temp_dir, exist_ok=True)

            classes_dex = None
            payload = None
            config_file = None
            so_file = None
            manifest_file = None

            with zipfile.ZipFile(apk_path, 'r') as zf:
                for name in zf.namelist():
                    base = os.path.basename(name)
                    name_lower = base.lower()

                    if name_lower == 'classes.dex' and '/' not in name:
                        out = os.path.join(temp_dir, base)
                        with open(out, 'wb') as f:
                            f.write(zf.read(name))
                        classes_dex = out
                        self._log(f"  Found: {name}")

                    elif name_lower == 'oooooooooo':
                        out = os.path.join(temp_dir, base)
                        with open(out, 'wb') as f:
                            f.write(zf.read(name))
                        payload = out
                        self._log(f"  Found: {name}")

                    elif 'd_shell_data' in name_lower:
                        out = os.path.join(temp_dir, base)
                        with open(out, 'wb') as f:
                            f.write(zf.read(name))
                        config_file = out
                        self._log(f"  Found: {name}")

                    elif 'vwwwwwvwww/arm64' in name and name_lower.endswith('.so'):
                        out = os.path.join(temp_dir, base)
                        with open(out, 'wb') as f:
                            f.write(zf.read(name))
                        so_file = out
                        self._log(f"  Found: {name}")
                        
                    elif name_lower == 'androidmanifest.xml' and '/' not in name:
                        out = os.path.join(temp_dir, base)
                        with open(out, 'wb') as f:
                            f.write(zf.read(name))
                        manifest_file = out
                        self._log(f"  Found: {name}")

            # Verify all files found
            missing = []
            if not classes_dex: missing.append("classes.dex")
            if not payload: missing.append("OoooooOooo")
            if not config_file: missing.append("d_shell_data_*")
            if not so_file: missing.append("lib*.so (arm64)")

            if missing:
                self._set_step_status(0, "error")
                self._log(f"ERROR: Missing files: {', '.join(missing)}")
                return

            self._set_step_status(0, "done")
            self._log("All files extracted successfully!")

            output_dir = os.path.join(os.path.dirname(apk_path), "unpacked_dex")
            self._run_unpacker(classes_dex, payload, config_file, so_file, output_dir, manifest_file, apk_path, self.recompile_var.get())

        except Exception as e:
            self._set_step_status(0, "error")
            self._log(f"ERROR: {str(e)}")

    # ── MANUAL MODE ──────────────────────────────────────────
    def _show_manual_mode(self):
        self._clear()

        # Header
        header = tk.Frame(self, bg=BG_DARK)
        header.pack(fill="x", pady=(24, 0))

        back_btn = tk.Label(header, text="\u2190  Back", font=("Segoe UI", 11),
                          fg=ACCENT, bg=BG_DARK, cursor="hand2")
        back_btn.pack(side="left", padx=24)
        back_btn.bind("<Button-1>", lambda e: self._build_home())

        tk.Label(header, text="MANUAL FILE SELECTION", font=("Segoe UI Black", 18),
                fg=TEXT_PRIMARY, bg=BG_DARK).pack(pady=(0, 4))
        tk.Label(header, text="Select each required file individually",
                font=("Segoe UI", 10), fg=TEXT_SECONDARY, bg=BG_DARK).pack()

        sep = tk.Frame(self, bg=BORDER, height=1)
        sep.pack(fill="x", padx=40, pady=(16, 20))

        # File pickers
        picker_frame = tk.Frame(self, bg=BG_DARK)
        picker_frame.pack(fill="x", padx=40)

        self.manual_dex = FileEntry(picker_frame, "classes.dex (Stub DEX file)",
                                   filetypes=[("DEX files", "*.dex"), ("All", "*.*")])
        self.manual_dex.pack(fill="x", pady=4)

        self.manual_payload = FileEntry(picker_frame, "OoooooOooo (Encrypted payload)",
                                       filetypes=[("All files", "*.*")])
        self.manual_payload.pack(fill="x", pady=4)

        self.manual_config = FileEntry(picker_frame, "d_shell_data_001 (Encrypted config)",
                                      filetypes=[("All files", "*.*")])
        self.manual_config.pack(fill="x", pady=4)

        self.manual_so = FileEntry(picker_frame, "lib*.so (Native library, arm64)",
                                  filetypes=[("SO files", "*.so"), ("All", "*.*")])
        self.manual_so.pack(fill="x", pady=4)

        self.manual_manifest = FileEntry(picker_frame, "AndroidManifest.xml (Raw or Decompiled) [OPTIONAL]",
                                        filetypes=[("XML files", "*.xml"), ("All", "*.*")])
        self.manual_manifest.pack(fill="x", pady=4)

        # Output folder
        out_frame = tk.Frame(picker_frame, bg=BG_CARD)
        out_frame.pack(fill="x", pady=(12, 0))

        tk.Label(out_frame, text="Output Folder", font=("Segoe UI", 10),
                fg=TEXT_SECONDARY, bg=BG_CARD, anchor="w").pack(fill="x", padx=12, pady=(8, 2))

        out_row = tk.Frame(out_frame, bg=BG_CARD)
        out_row.pack(fill="x", padx=12, pady=(0, 8))

        self.manual_output = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "Desktop", "unpacked_dex"))
        entry = tk.Entry(out_row, textvariable=self.manual_output, font=("Consolas", 10),
                        bg=BG_INPUT, fg=TEXT_PRIMARY, insertbackground=ACCENT,
                        relief="flat", highlightthickness=1, highlightcolor=ACCENT,
                        highlightbackground=BORDER)
        entry.pack(side="left", fill="x", expand=True, ipady=6)

        btn = tk.Button(out_row, text="Browse", font=("Segoe UI", 9),
                       bg=BG_CARD_HOVER, fg=ACCENT, relief="flat",
                       activebackground=ACCENT_GLOW, activeforeground="#fff",
                       cursor="hand2", command=self._browse_output)
        btn.pack(side="right", padx=(8, 0), ipady=4, ipadx=10)

        # Start button
        start_frame = tk.Frame(self, bg=BG_DARK)
        start_frame.pack(pady=24)

        self.start_btn = AnimatedButton(start_frame, text="START UNPACKING",
                                       command=self._start_manual, width=300,
                                       height=50, font_size=13, bg=ACCENT_GREEN)
        self.start_btn.pack()

    def _browse_output(self):
        path = filedialog.askdirectory()
        if path:
            self.manual_output.set(path)

    def _start_manual(self):
        dex = self.manual_dex.get()
        payload = self.manual_payload.get()
        config = self.manual_config.get()
        so = self.manual_so.get()
        manifest = self.manual_manifest.get()
        output = self.manual_output.get()

        if not all([dex, payload, config, so]):
            messagebox.showerror("Missing Files", "Please select all 4 required files.")
            return
        if not output:
            messagebox.showerror("Missing Output", "Please specify an output folder.")
            return

        self._clear()
        self._build_processing_screen("Manual Mode", "Selected files")
        threading.Thread(target=self._run_unpacker,
                        args=(dex, payload, config, so, output, manifest if manifest else None, None, False), daemon=True).start()

    # ── PROCESSING SCREEN ────────────────────────────────────
    def _build_processing_screen(self, mode_name, source):
        # Header
        header = tk.Frame(self, bg=BG_DARK)
        header.pack(fill="x", pady=(24, 0))

        tk.Label(header, text="UNPACKING IN PROGRESS", font=("Segoe UI Black", 18),
                fg=ACCENT, bg=BG_DARK).pack()
        tk.Label(header, text=f"Mode: {mode_name}",
                font=("Segoe UI", 10), fg=TEXT_SECONDARY, bg=BG_DARK).pack(pady=(4, 0))

        sep = tk.Frame(self, bg=BORDER, height=1)
        sep.pack(fill="x", padx=40, pady=(16, 20))

        # Steps panel
        steps_frame = tk.Frame(self, bg=BG_CARD, highlightbackground=BORDER,
                              highlightthickness=1)
        steps_frame.pack(fill="x", padx=40, pady=(0, 12))

        self.step_labels = []
        self.step_badges = []

        steps = [
            "Extracting files",
            "Parsing ELF & extracting AES key",
            "Decrypting configuration",
            "Extracting DEX structures",
            "Decrypting instructions",
            "Patching DEX files",
            "Patching AndroidManifest.xml",
            "Recompiling & Signing APK"
        ]

        for i, step_text in enumerate(steps):
            row = tk.Frame(steps_frame, bg=BG_CARD)
            row.pack(fill="x", padx=16, pady=4)

            num = tk.Label(row, text=f"  {i+1}.", font=("Consolas", 10),
                          fg=TEXT_DIM, bg=BG_CARD, width=4, anchor="e")
            num.pack(side="left")

            lbl = tk.Label(row, text=step_text, font=("Segoe UI", 10),
                          fg=TEXT_SECONDARY, bg=BG_CARD, anchor="w")
            lbl.pack(side="left", padx=(8, 0))

            badge = StatusBadge(row)
            badge.pack(side="right")

            self.step_labels.append(lbl)
            self.step_badges.append(badge)

        # Config display area
        self.config_frame = tk.Frame(self, bg=BG_DARK)
        self.config_frame.pack(fill="x", padx=40, pady=(8, 0))

        # Log console
        log_label = tk.Label(self, text="CONSOLE OUTPUT", font=("Segoe UI Semibold", 10),
                           fg=TEXT_DIM, bg=BG_DARK, anchor="w")
        log_label.pack(fill="x", padx=44, pady=(12, 4))

        log_frame = tk.Frame(self, bg=BG_INPUT, highlightbackground=BORDER,
                           highlightthickness=1)
        log_frame.pack(fill="both", expand=True, padx=40, pady=(0, 20))

        self.log_text = tk.Text(log_frame, bg=BG_INPUT, fg=ACCENT_GREEN,
                               font=("Consolas", 9), relief="flat",
                               insertbackground=ACCENT, wrap="word",
                               state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)

        scrollbar = tk.Scrollbar(self.log_text, command=self.log_text.yview,
                                bg=BG_CARD, troughcolor=BG_INPUT)
        scrollbar.pack(side="right", fill="y")
        self.log_text.config(yscrollcommand=scrollbar.set)

    def _log(self, msg):
        def _update():
            self.log_text.config(state="normal")
            self.log_text.insert("end", msg + "\n")
            self.log_text.see("end")
            self.log_text.config(state="disabled")
        self.after(0, _update)

    def _set_step_status(self, idx, status):
        def _update():
            if status == "running":
                self.step_badges[idx].set_running()
                self.step_labels[idx].config(fg=TEXT_PRIMARY)
            elif status == "done":
                self.step_badges[idx].set_done()
                self.step_labels[idx].config(fg=ACCENT_GREEN)
            elif status == "error":
                self.step_badges[idx].set_error()
                self.step_labels[idx].config(fg=ACCENT_RED)
        self.after(0, _update)

    def _show_config(self, config):
        def _update():
            card = tk.Frame(self.config_frame, bg=BG_CARD, highlightbackground=BORDER,
                          highlightthickness=1)
            card.pack(fill="x")
            tk.Label(card, text="DECRYPTED CONFIG", font=("Segoe UI Semibold", 9),
                    fg=ACCENT, bg=BG_CARD).pack(anchor="w", padx=12, pady=(6, 2))
            for key, val in config.items():
                row = tk.Frame(card, bg=BG_CARD)
                row.pack(fill="x", padx=12, pady=1)
                tk.Label(row, text=f"{key}:", font=("Consolas", 9),
                        fg=TEXT_SECONDARY, bg=BG_CARD, width=18, anchor="e").pack(side="left")
                tk.Label(row, text=str(val), font=("Consolas", 9, "bold"),
                        fg=TEXT_PRIMARY, bg=BG_CARD, anchor="w").pack(side="left", padx=(8, 0))
            tk.Frame(card, bg=BG_CARD, height=6).pack()
        self.after(0, _update)

    def _show_done(self, output_dir):
        def _update():
            done_frame = tk.Frame(self, bg=BG_DARK)
            done_frame.pack(fill="x", padx=40, pady=(0, 12))

            tk.Label(done_frame, text="UNPACKING COMPLETE!",
                    font=("Segoe UI Black", 14), fg=ACCENT_GREEN, bg=BG_DARK).pack(pady=(4, 8))

            btn_row = tk.Frame(done_frame, bg=BG_DARK)
            btn_row.pack()

            open_btn = AnimatedButton(btn_row, text="Open Output Folder",
                                    command=lambda: os.startfile(output_dir),
                                    width=220, height=40, font_size=11, bg=ACCENT_GREEN)
            open_btn.pack(side="left", padx=8)

            home_btn = AnimatedButton(btn_row, text="Back to Home",
                                    command=self._build_home,
                                    width=180, height=40, font_size=11, bg=ACCENT_GLOW)
            home_btn.pack(side="left", padx=8)
        self.after(0, _update)

    # ── CORE UNPACKER RUNNER ─────────────────────────────────
    def _run_unpacker(self, dex_path, payload_path, config_path, so_path, output_dir, manifest_path=None, apk_path=None, recompile=False):
        try:
            # Step 1: Extract AES Key
            self._set_step_status(1, "running")
            self._log("Parsing ELF binary to extract AES key...")
            aes_key = get_elf_key(so_path)
            self._log(f"  AES Key: {aes_key.hex()}")
            self._set_step_status(1, "done")

            # Step 2: Decrypt Config
            self._set_step_status(2, "running")
            self._log("Decrypting configuration payload...")
            config = decrypt_config(config_path, aes_key)
            self._log(f"  App: {config.get('app_name')}")
            self._log(f"  XOR Key: {config.get('insns_xor_key')}")
            self._set_step_status(2, "done")
            self._show_config(config)

            real_app = config.get("app_name", "")
            real_acf = config.get("acf_name", "")
            xor_key = config.get("insns_xor_key")

            if not xor_key:
                raise ValueError("No XOR key found in config")

            # Step 3: Extract DEX structures
            self._set_step_status(3, "running")
            self._log("Extracting packaged DEX files from classes.dex...")
            os.makedirs(output_dir, exist_ok=True)
            extract_embedded_zip(dex_path, output_dir)
            dex_files = [f for f in os.listdir(output_dir) if f.endswith('.dex')]
            self._log(f"  Extracted {len(dex_files)} DEX files")
            self._set_step_status(3, "done")

            # Step 4: Read & decrypt instructions
            self._set_step_status(4, "running")
            self._log(f"Decrypting instructions with XOR key {xor_key}...")
            multi_dex = read_encrypted_payload(payload_path, xor_key)
            total_methods = sum(dc.method_count for dc in multi_dex.dex_codes)
            self._log(f"  Total encrypted methods: {total_methods}")
            self._set_step_status(4, "done")

            # Step 5: Patch DEX files
            self._set_step_status(5, "running")
            self._log("Patching decrypted instructions into DEX files...")
            cache = {}
            for idx, dex_code in enumerate(multi_dex.dex_codes):
                dex_name = "classes.dex" if idx == 0 else f"classes{idx + 1}.dex"
                dex_file_path = os.path.join(output_dir, dex_name)
                if os.path.exists(dex_file_path):
                    restored, total = restore_bytecode(dex_file_path, dex_code, cache)
                    self._log(f"  {dex_name}: {restored}/{total} methods restored")
            self._set_step_status(5, "done")

            # Step 6: Generate manifest guide and automatically process manifest
            self._set_step_status(6, "running")
            
            guide = f"""============================================================
 AndroidManifest.xml Modification Guide
============================================================
To make your unpacked application run natively:

1. Decode your APK's AndroidManifest.xml using apktool.
2. Search for the <application> tag.
3. Find the 'android:name' attribute and REPLACE it:
   OLD: android:name="pvrRJPMRyeWPzkslh.ProxyApplication"
   NEW: android:name="{real_app}"

4. Search for 'android:appComponentFactory':
   OLD: android:appComponentFactory="pvrRJPMRyeWPzkslh.ProxyComponentFactory"
   NEW: android:appComponentFactory="{real_acf}"
============================================================
"""
            guide_path = os.path.join(output_dir, "AndroidManifest_Guide.txt")
            with open(guide_path, 'w') as f:
                f.write(guide)
            self._log(f"  Guide saved to: AndroidManifest_Guide.txt")
            
            if manifest_path:
                process_manifest(manifest_path, real_app, real_acf, output_dir, apk_path, self._log)
                
            self._set_step_status(6, "done")

            # Step 7: Recompile APK
            if recompile and apk_path:
                self._set_step_status(7, "running")
                self._log("Building new Unprotected APK...")
                unprotect_dir = os.path.join(os.path.dirname(apk_path), "UnprotectApk")
                os.makedirs(unprotect_dir, exist_ok=True)
                
                final_apk = os.path.join(unprotect_dir, "Unprotected_" + os.path.basename(apk_path))
                unaligned_apk = os.path.join(unprotect_dir, "unaligned_" + os.path.basename(apk_path))
                
                # Copy original APK and replace files
                with zipfile.ZipFile(apk_path, 'r') as zin:
                    with zipfile.ZipFile(unaligned_apk, 'w', zipfile.ZIP_DEFLATED) as zout:
                        for item in zin.infolist():
                            name = item.filename
                            name_lower = name.lower()
                            if name_lower.startswith("meta-inf/"): continue
                            if name_lower.startswith("classes") and name_lower.endswith(".dex"): continue
                            if name_lower == "oooooooooo" or "d_shell_data" in name_lower or "vwwwwwvwww" in name_lower: continue
                            if name_lower == "androidmanifest.xml": continue
                            zout.writestr(item, zin.read(item.filename))
                        
                        for f in os.listdir(output_dir):
                            if f.endswith(".dex"):
                                zout.write(os.path.join(output_dir, f), f)
                        
                        patched_manifest = os.path.join(output_dir, "AndroidManifest.xml")
                        if os.path.exists(patched_manifest):
                            zout.write(patched_manifest, "AndroidManifest.xml")
                            
                self._log("Zipaligning APK...")
                zipalign_cmd = shutil.which("zipalign")
                if zipalign_cmd:
                    subprocess.run([zipalign_cmd, "-f", "-p", "4", unaligned_apk, final_apk], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    os.remove(unaligned_apk)
                else:
                    self._log("Warning: zipalign not found in PATH. Skipping alignment.")
                    shutil.move(unaligned_apk, final_apk)
                
                self._log("Signing APK with debug key...")
                keystore = "debug.keystore"
                keytool_cmd = shutil.which("keytool")
                if keytool_cmd and not os.path.exists(keystore):
                    subprocess.run([keytool_cmd, "-genkey", "-v", "-keystore", keystore, "-alias", "androiddebugkey", "-storepass", "android", "-keypass", "android", "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    
                apksigner_cmd = shutil.which("apksigner")
                if apksigner_cmd and os.path.exists(keystore):
                    subprocess.run([apksigner_cmd, "sign", "--ks", keystore, "--ks-pass", "pass:android", final_apk], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    self._log("Warning: apksigner or keystore not found. APK is unsigned.")
                
                self._log(f"Final Unprotected APK saved to: {final_apk}")
                
                self._log("Cleaning up temporary extracting folder...")
                temp_dir = os.path.join(os.path.dirname(apk_path), "_dpt_temp_extract")
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir, ignore_errors=True)
                if os.path.exists(output_dir):
                    shutil.rmtree(output_dir, ignore_errors=True)
                
                self._set_step_status(7, "done")
                output_dir = unprotect_dir
            elif len(self.step_badges) > 7:
                self._set_step_status(7, "done")

            self._log("\nAll operations completed successfully!")
            self._show_done(output_dir)

        except Exception as e:
            self._log(f"\nERROR: {str(e)}")
            for i in range(7):
                if hasattr(self, 'step_badges') and i < len(self.step_badges):
                    pass  # Leave current states

    # ── UTILITIES ────────────────────────────────────────────
    def _clear(self):
        for widget in self.winfo_children():
            widget.destroy()


# ============================================================
#  ENTRY POINT
# ============================================================
if __name__ == '__main__':
    if not HAS_CRYPTO:
        print("ERROR: 'cryptography' module is required. Install with: pip install cryptography")
        sys.exit(1)
    if not HAS_ANDROGUARD:
        print("ERROR: 'androguard' module is required.")
        sys.exit(1)

    app = DPTUnpackerGUI()
    app.mainloop()
