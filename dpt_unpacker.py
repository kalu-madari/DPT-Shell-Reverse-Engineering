import os
import sys
import struct
import json
import hashlib
import zlib
import re
import zipfile
import io
from typing import List
from androguard.core.bytecodes.dvm import DalvikVMFormat
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

def log(msg: str):
    print(f"[*] {msg}")

def log_success(msg: str):
    print(f"[+] {msg}")

def log_error(msg: str):
    print(f"[-] {msg}")

def find_files_by_pattern() -> dict:
    """Detects needed files in the current folder. Auto-extracts from an APK if present."""
    files = os.listdir('.')
    found = {
        'dex': None,
        'payload': None,
        'so': None,
        'config': None,
        'manifest': None,
        'apk': None
    }
    
    # Check for APK mode first
    apk_file = next((f for f in files if f.lower().endswith('.apk')), None)
    if apk_file:
        found['apk'] = apk_file
        print(f"[*] Detected APK file: {apk_file}. Entering auto-extract mode...")
        import zipfile
        temp_dir = "_dpt_temp_extract"
        os.makedirs(temp_dir, exist_ok=True)
        with zipfile.ZipFile(apk_file, 'r') as zf:
            for name in zf.namelist():
                base = os.path.basename(name)
                name_lower = base.lower()
                if name_lower == 'classes.dex' and '/' not in name:
                    out = os.path.join(temp_dir, base)
                    with open(out, 'wb') as f: f.write(zf.read(name))
                    found['dex'] = out
                elif name_lower == 'oooooooooo':
                    out = os.path.join(temp_dir, base)
                    with open(out, 'wb') as f: f.write(zf.read(name))
                    found['payload'] = out
                elif 'd_shell_data' in name_lower:
                    out = os.path.join(temp_dir, base)
                    with open(out, 'wb') as f: f.write(zf.read(name))
                    found['config'] = out
                elif 'vwwwwwvwww/arm64' in name and name_lower.endswith('.so'):
                    out = os.path.join(temp_dir, base)
                    with open(out, 'wb') as f: f.write(zf.read(name))
                    found['so'] = out
                elif name_lower == 'androidmanifest.xml' and '/' not in name:
                    out = os.path.join(temp_dir, base)
                    with open(out, 'wb') as f: f.write(zf.read(name))
                    found['manifest'] = out
        if all([found['dex'], found['payload'], found['config'], found['so']]):
            print("[+] Successfully extracted all required files from the APK.")
            return found
        else:
            print("[-] APK found but missing some required packed files. Falling back to manual mode...")

    # Manual mode fallback
    for f in files:
        f_lower = f.lower()
        if f_lower == 'classes.dex':
            found['dex'] = f
        elif f_lower == 'oooooooooo':
            found['payload'] = f
        elif f_lower.endswith('.so'):
            found['so'] = f
        elif 'd_shell_data' in f_lower or f_lower.endswith('.dat') and len(f_lower) < 25:
            if os.path.getsize(f) < 1000:
                found['config'] = f
        elif f_lower == 'androidmanifest.xml':
            found['manifest'] = f

    # Generic search for a ~224 byte config file if not matched by name
    if not found['config']:
        for f in files:
            if os.path.isfile(f) and 100 < os.path.getsize(f) < 400:
                found['config'] = f
                break

    return found

def get_elf_key(so_path: str) -> bytes:
    """Parses ELF file to locate DPT_UNKNOWN_DATA directly in dynamic symbols and extract the 16-byte key."""
    log(f"Reading ELF header from {so_path}...")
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
        if p_type == 1: # PT_LOAD
            p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack('<QQQQQQ', elf_data[offset+8:offset+56])
            pt_load_segments.append((p_offset, p_vaddr, p_filesz))
        elif p_type == 2: # PT_DYNAMIC
            dynamic_offset, _, _, dynamic_size = struct.unpack('<QQQQ', elf_data[offset+8:offset+40])

    def va_to_offset(va):
        for p_offset, p_vaddr, p_filesz in pt_load_segments:
            if p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None

    # Locate string table offset via PT_DYNAMIC entry
    dynstr_offset = 0
    for r_off in range(dynamic_offset, dynamic_offset + dynamic_size, 16):
        tag, val = struct.unpack('<QQ', elf_data[r_off:r_off+16])
        if tag == 5: # DT_STRTAB
            dynstr_offset = val
            break

    # Locate dynamic symbol table (SHT_DYNSYM = 11)
    shoff, = struct.unpack('<Q', elf_data[40:48])
    shnum = struct.unpack('<H', elf_data[62:64])[0]
    shentsize = struct.unpack('<H', elf_data[58:60])[0]

    dynsym_offset, dynsym_size = 0, 0
    for i in range(shnum):
        entry = shoff + i * shentsize
        sh_type, = struct.unpack('<I', elf_data[entry+4:entry+8])
        if sh_type == 11: # SHT_DYNSYM
            dynsym_offset, dynsym_size = struct.unpack('<QQ', elf_data[entry+24:entry+40])
            break

    if not dynsym_offset or not dynstr_offset:
        raise ValueError("Could not find dynamic symbol table or string table in ELF")

    # Iterate through dynamic symbols to find DPT_UNKNOWN_DATA
    val_offset = None
    for sym_idx in range(dynsym_size // 24):
        sym_off = dynsym_offset + sym_idx * 24
        name_offset, = struct.unpack('<I', elf_data[sym_off:sym_off+4])
        curr_val_offset, = struct.unpack('<Q', elf_data[sym_off+8:sym_off+16])
        
        if name_offset < len(elf_data) - dynstr_offset:
            name_end = elf_data.find(b'\x00', dynstr_offset + name_offset)
            sym_name = elf_data[dynstr_offset + name_offset : name_end].decode('utf-8', errors='ignore')
            if sym_name == "DPT_UNKNOWN_DATA":
                val_offset = curr_val_offset
                log(f"Resolved symbol name: {sym_name} at Virtual Address: 0x{val_offset:x}")
                break

    if val_offset is None:
        raise ValueError("Symbol DPT_UNKNOWN_DATA not found in dynamic symbols table")

    off_key = va_to_offset(val_offset)
    if not off_key:
        raise ValueError(f"Could not map symbol address 0x{val_offset:x} to file offset")

    key_bytes = elf_data[off_key:off_key+16]
    return key_bytes

def decrypt_config(config_path: str, key: bytes) -> dict:
    """Decrypts configuration payload using key and calculated dynamic IV candidates."""
    with open(config_path, 'rb') as f:
        ciphertext = f.read()

    candidates = []
    for first_part in ['A', 'B']:
        for second_part in ['X', 'Y']:
            iv = bytearray(16)
            
            # Bytes 0-3
            if first_part == 'A':
                iv[0] = 0x2f
                iv[1] = key[0]
                iv[2] = key[1]
                iv[3] = key[2]
            else: # B
                iv[0] = key[0]
                iv[1] = key[1]
                iv[2] = key[2]
                iv[3] = 0x2f
                
            # Bytes 4-7
            iv[4:8] = key[4:8]
            
            # Bytes 8-9
            if second_part == 'X':
                iv[8] = 0x76
                iv[9] = key[8]
            else: # Y
                iv[8] = key[8]
                iv[9] = 0x76
                
            # Bytes 10-15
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
    raise ValueError("Failed to decrypt configuration using candidate IVs")

import subprocess
import shutil

def process_manifest(manifest_path: str, real_app: str, real_acf: str, output_dir: str, apk_path: str = None):
    log("Processing AndroidManifest.xml...")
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
        log("APK and apktool provided. Decompiling resources...")
        temp_dir = os.path.join(output_dir, "apktool_temp")
        subprocess.run(apktool_cmd + ["d", "-s", "-f", apk_path, "-o", temp_dir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        target_xml = os.path.join(temp_dir, "AndroidManifest.xml")
        if os.path.exists(target_xml):
            patch_manifest_text(target_xml, real_app, real_acf)
            log("Recompiling patched resources using apktool...")
            out_apk = os.path.join(output_dir, "patched_temp.apk")
            subprocess.run(apktool_cmd + ["b", temp_dir, "-o", out_apk], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            if os.path.exists(out_apk):
                import zipfile
                with zipfile.ZipFile(out_apk, 'r') as zf:
                    with open(out_manifest, 'wb') as mf:
                        mf.write(zf.read("AndroidManifest.xml"))
                os.remove(out_apk)
                log_success(f"Compiled patched AndroidManifest.xml extracted to: {out_manifest}")
            else:
                log_error("Failed to recompile using apktool. Saving readable text instead.")
                shutil.copy(target_xml, out_manifest)
        else:
            log_error("apktool failed to extract AndroidManifest.xml.")
            
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)
            
    else:
        if apk_path and not apktool_cmd:
            log_error("apktool or Java is not installed/found! Skipping binary recompilation.")
        
        if not is_raw:
            patch_manifest_text(manifest_path, real_app, real_acf)
            shutil.copy(manifest_path, out_manifest)
            log_success(f"Patched decompiled AndroidManifest.xml saved to: {out_manifest}")
        else:
            log("Decoding raw binary manifest to text using androguard...")
            try:
                from androguard.core.bytecodes.axml import AXMLPrinter
                with open(manifest_path, 'rb') as f:
                    ap = AXMLPrinter(f.read())
                xml_text = ap.get_buff()
                with open(out_manifest, 'wb') as f:
                    f.write(xml_text)
                patch_manifest_text(out_manifest, real_app, real_acf)
                log_success(f"Decoded and patched AndroidManifest.xml saved as text to: {out_manifest}")
                log("Note: Recompilation to binary requires apktool.")
            except Exception as e:
                log_error(f"Failed to decode raw manifest with androguard: {e}")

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
        # If no real ComponentFactory exists, remove proxy definition
        content = re.sub(r'\s*android:appComponentFactory="[^"]*"', '', content)

    # Save changes
    with open(manifest_path, 'w', encoding='utf-8') as f:
        f.write(content)

class Instruction:
    def __init__(self, method_index: int, size: int, data: bytes):
        self.method_index = method_index
        self.size = size
        self.data = data

class DexCode:
    def __init__(self, method_count: int, instructions: List[Instruction]):
        self.method_count = method_count
        self.instructions = instructions

class MultiDexCode:
    def __init__(self, version: int, dex_count: int, dex_codes: List[DexCode]):
        self.version = version
        self.dex_count = dex_count
        self.dex_codes = dex_codes

def extract_embedded_zip(dex_path: str, output_dir: str):
    """Extracts internal packaged classes ZIP from stub dex file."""
    with open(dex_path, 'rb') as f:
        data = f.read()

    zip_start = data.find(b'PK\x03\x04')
    if zip_start == -1:
        log_error("ZIP archive signature not found inside DEX.")
        return False

    zip_data = data[zip_start:]
    zip_buffer = io.BytesIO(zip_data)
    try:
        with zipfile.ZipFile(zip_buffer) as zf:
            os.makedirs(output_dir, exist_ok=True)
            zf.extractall(output_dir)
            log_success(f"Extracted packaging structures to {output_dir}")
            return True
    except zipfile.BadZipFile:
        log_error("Extracted payload signature is not a valid ZIP file.")
        return False

def read_encrypted_payload(file_path: str, xor_key: int) -> MultiDexCode:
    """Reads OoooooOooo structure and decrypts the methods byte arrays using XOR key."""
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

def get_method_offset(dex_file: str, method_index: int, cache: dict) -> int:
    if dex_file not in cache:
        cache[dex_file] = {}
        try:
            dex = DalvikVMFormat(open(dex_file, 'rb').read())
            for cls in dex.get_classes():
                for method in cls.get_methods():
                    if method.get_code_off() != 0:
                        cache[dex_file][method.get_method_idx()] = method.get_code_off() + 16
        except Exception as e:
            log_error(f"Error parsing DEX layout: {e}")
    return cache[dex_file].get(method_index)

def fix_checksums(dex_file: str):
    """Corrects file size, SHA-1 signature and Adler32 checksums of modified DEX file."""
    with open(dex_file, 'r+b') as f:
        data = f.read()
        file_size = len(data)
        f.seek(32)
        f.write(struct.pack('<I', file_size))
        sha1 = hashlib.sha1(data[32:]).digest()
        f.seek(12)
        f.write(sha1)
        checksum = zlib.adler32(data[12:]) & 0xffffffff
        f.seek(8)
        f.write(struct.pack('<I', checksum))

def restore_bytecode(dex_file: str, dex_code: DexCode, cache: dict):
    """Injects decrypted instruction bytes directly into the target empty class offsets."""
    restored = 0
    with open(dex_file, 'r+b') as f:
        for insn in dex_code.instructions:
            offset = get_method_offset(dex_file, insn.method_index, cache)
            if offset is None:
                continue
            f.seek(offset)
            f.write(insn.data)
            restored += 1
    log(f"Injected {restored}/{len(dex_code.instructions)} instructions into {os.path.basename(dex_file)}")
    fix_checksums(dex_file)

def main():
    print("="*60)
    print("      DPT-SHELL DYNAMIC PACKER AUTOMATED UNPACKER")
    print("="*60)
    
    found = find_files_by_pattern()
    # Check only absolute required files
    missing = [k for k, v in found.items() if not v and k != 'manifest']
    
    if missing:
        log_error(f"Missing required target files in this directory: {', '.join(missing)}")
        log("Make sure you place classes.dex, OoooooOooo, the config data file, and the wrapper .so library here.")
        sys.exit(1)

    log_success("All unpacking target components identified:")
    for k, v in found.items():
        if v:
            print(f"  -> {k.upper()}: {v}")

    # Step 1: Extract AES Key from native ELF (.so)
    try:
        aes_key = get_elf_key(found['so'])
        log_success(f"Successfully extracted AES Key: {aes_key.hex()}")
    except Exception as e:
        log_error(f"Failed to parse ELF key from library: {e}")
        sys.exit(1)

    # Step 2: Decrypt JSON Config
    try:
        config = decrypt_config(found['config'], aes_key)
        log_success("Decrypted Configuration block:")
        print(json.dumps(config, indent=4))
    except Exception as e:
        log_error(f"Failed to decrypt configuration payload: {e}")
        sys.exit(1)

    real_app = config.get("app_name")
    real_acf = config.get("acf_name")
    xor_key = config.get("insns_xor_key")

    if not xor_key:
        log_error("Could not locate method instruction XOR decryption key in config.")
        sys.exit(1)

    # Step 3: Extract packaged DEX layers from classes.dex
    output_dex_dir = "./unpacked_dex"
    log("Extracting packaged DEX files from classes.dex...")
    if not extract_embedded_zip(found['dex'], output_dex_dir):
        sys.exit(1)

    # Step 4: Patch AndroidManifest.xml (if provided)
    manifest_patched = False
    if found['manifest']:
        try:
            process_manifest(found['manifest'], real_app, real_acf, output_dex_dir, found.get('apk'))
            manifest_patched = True
        except Exception as e:
            log_error(f"Failed to automatically patch manifest: {e}")

    # Step 5: Read and decrypt instruction bytecode
    log(f"Decrypting code instructions using XOR key {xor_key}...")
    try:
        multi_dex = read_encrypted_payload(found['payload'], xor_key)
    except Exception as e:
        log_error(f"Failed to read instruction payload: {e}")
        sys.exit(1)

    # Step 6: Patch instruction layers back into output DEX files
    cache = {}
    for idx, dex_code in enumerate(multi_dex.dex_codes):
        dex_name = f"classes.dex" if idx == 0 else f"classes{idx + 1}.dex"
        dex_file_path = os.path.join(output_dex_dir, dex_name)
        if os.path.exists(dex_file_path):
            log(f"Patching {dex_name}...")
            restore_bytecode(dex_file_path, dex_code, cache)
        else:
            log_error(f"Extracted folder lacks matching file: {dex_name}")

    # Step 7: Create AndroidManifest.xml manual guide file inside unpacked_dex
    guide_content = f"""============================================================
 MANUAL ACTION REQUIRED: AndroidManifest.xml Modification Guide
============================================================
To make your unpacked application run natively on a device without the protector stubs:

1. Decode your APK's AndroidManifest.xml using apktool.
2. Search for the <application> tag.
3. Find the 'android:name' attribute and REPLACE it:
   OLD: android:name="pvrRJPMRyeWPzkslh.ProxyApplication"
   NEW: android:name="{real_app}"

4. Search for the 'android:appComponentFactory' attribute inside the <application> tag:
"""
    if real_acf:
        guide_content += f"""   OLD: android:appComponentFactory="pvrRJPMRyeWPzkslh.ProxyComponentFactory"
   NEW: android:appComponentFactory="{real_acf}"
"""
    else:
        guide_content += "   Action: REMOVE the 'android:appComponentFactory' attribute entirely.\n"
    
    guide_content += "============================================================\n"
    
    guide_file_path = os.path.join(output_dex_dir, "AndroidManifest_Guide.txt")
    with open(guide_file_path, 'w', encoding='utf-8') as gf:
        gf.write(guide_content)

    print("="*60)
    log_success(f"Decryption completed! Clean DEX files written to folder: {output_dex_dir}")
    log_success(f"AndroidManifest modification guide saved to: {guide_file_path}")
    print("="*60)
    
    # Guide the user on AndroidManifest.xml manual changes if not patched automatically
    if not manifest_patched:
        print("\n" + "!"*60)
        print(" MANUAL ACTION REQUIRED: AndroidManifest.xml Modification Guide")
        print("!"*60)
        print("To make your unpacked application run natively on a device without the protector stubs:")
        print("1. Decode your APK's AndroidManifest.xml using apktool.")
        print("2. Search for the <application> tag.")
        print(f"3. Find the 'android:name' attribute and REPLACE it:")
        print(f"   OLD: android:name=\"pvrRJPMRyeWPzkslh.ProxyApplication\"")
        print(f"   NEW: android:name=\"{real_app}\"")
        print("\n4. Search for the 'android:appComponentFactory' attribute inside the <application> tag:")
        if real_acf:
            print(f"   OLD: android:appComponentFactory=\"pvrRJPMRyeWPzkslh.ProxyComponentFactory\"")
            print(f"   NEW: android:appComponentFactory=\"{real_acf}\"")
        else:
            print(f"   Action: REMOVE the 'android:appComponentFactory' attribute entirely.")
        print("!"*60 + "\n")

if __name__ == '__main__':
    main()
