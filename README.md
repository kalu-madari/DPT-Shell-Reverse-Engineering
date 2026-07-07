# ⚡ DPT-Shell Automated Unpacker

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python Version">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-orange.svg" alt="Platforms">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License">
  <img src="https://img.shields.io/badge/GUI-Tkinter-purple.svg" alt="GUI">
</p>

```text
======================================================================
    ____  ____  ______   __  __                                
   / __ \/ __ \/_  __/  / / / /___  ____  ____ ______ ___  ___ 
  / / / / /_/ / / /    / / / / __ \/ __ \/ __ `/ ___/ / _ \/ _ \
 / /_/ / ____/ / /    / /_/ / / / / /_/ / /_/ / /__  /  __/  __/
/_____/_/     /_/     \____/_/ /_/ .___/\__,_/\___/_/\___/\___/ 
                                /_/                            
             A U T O M A T E D   D E C R Y P T O R
======================================================================
```

An advanced automated tool designed to unpack and analyze Android applications protected by the **DPT-Shell (Dynamic Packer)**. It automatically decrypts split DEX instruction blocks, recovers original method bytecodes, patches the application manifest, and optionally aligns and signs the final unprotected APK.

---

## ✨ Features

- **🔑 Automated Key Extraction**: Dynamically resolves and extracts the AES key from the native `.so` protector library.
- **📦 Zero-Setup Decompression**: Extract necessary components directly from raw APK packages or process individual files manually.
- **🛠️ Instruction Restoration**: Resolves proxy method structures and injects original code blocks back into split-DEX layouts.
- **📝 Manifest Autopatch**: Decodes, swaps `ProxyApplication` stub references for native app components, and rebuilds the binary `AndroidManifest.xml` back into the package.
- **🚀 One-Click Recompilation & Signing**: Rebuilds, zip-aligns, and signs (`apksigner`) clean APKs automatically.
- **🖥️ Premium GUI**: Beautiful dark-theme Tkinter interface featuring visual step-by-step progress tracking, console outputs, and dynamic configuration preview.

---

## 🎨 Interface Preview

> [!NOTE]
> Run `dpt_unpacker_gui.py` to launch the graphical user interface. The tool also operates in pure CLI mode via `dpt_unpacker.py` for headless environments.

## 📦 Installation

Clone the repository to your local machine:

```bash
git clone https://github.com/kalu-madari/DPT-Shell-Reverse-Engineering.git
cd DPT-Shell-Reverse-Engineering
```

---

## ⚙️ Prerequisites

To run this tool, ensure you have the following installed:

1. **Python 3.8+**
2. **Java (JRE/JDK)** (required for `apktool` and signing utilities)
3. **System Binaries** (Recommended to add these to your environment `PATH`):
   - `apktool` (for manifest recompilation)
   - `zipalign` (for APK optimization)
   - `apksigner` (for signature generation)

### Python Dependencies

Install python libraries via:

```bash
pip install -r requirements.txt
```

*Required packages:*
- `cryptography` (for AES decryption)
- `androguard` (for fallback AXML processing)

---

## 🚀 Usage

### 1. Graphical Mode (GUI)

Launch the interactive interface:

```bash
python dpt_unpacker_gui.py
```

- **APK Mode**: Select your protected `.apk` file. The tool handles extraction, decryption, manifest patching, alignment, and signing automatically.
- **Manual Mode**: Choose specific `.dex`, payload, config, and `.so` files to perform isolated decryption steps.

### 2. Command Line Mode (CLI)

Place your files or target APK inside the script directory and run:

```bash
python dpt_unpacker.py
```

The script will automatically detect the files and guide you through the process, outputting a fully decoded manifest patch guide alongside your clean DEX files.

---

## 📂 Output Structures

- **`./unpacked_dex`**: Contains the decrypted classes (`classes.dex`, `classes2.dex`, etc.) along with the decoded `AndroidManifest.xml` and instructions guide.
- **`./UnprotectApk`**: Holds the newly rebuilt, optimized, and signed production-ready APK (e.g. `Unprotected_App.apk`).

---

## ⚠️ Disclaimer

This tool is designed strictly for educational, security auditing, and reverse engineering research purposes. Do not use this tool on packages you do not own or do not have explicit authorization to audit.
