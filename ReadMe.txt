================================================================================
          DPT-SHELL DYNAMIC PACKER AUTOMATED UNPACKER
================================================================================

This automated tool reverses DPT-Shell protected Android applications. It parses the 
compiled native library (.so) directly to dynamically retrieve the correct AES key 
and dynamic IV configurations, decrypts the JSON config, and patches the target DEX 
files.

--------------------------------------------------------------------------------
HOW TO USE:
--------------------------------------------------------------------------------

1. Install the required dependencies:
   pip install -r requirements.txt

2. Run the tool. You have two options:
   - For the Command Line Interface (CLI):
     python dpt_unpacker.py
   - For the graphical UI (GUI) with modern design and APK auto-extract mode:
     python dpt_unpacker_gui.py

3. If using the CLI, copy the following files into this folder first:
   - classes.dex
   - OoooooOooo
   - d_shell_data_001 (or whatever the configuration dat file is named)
   - lib*.so (the packer's native library from the APK, e.g. lib8acc8aaddd70b203.so)
   - AndroidManifest.xml (OPTIONAL - if you want it automatically patched)

4. Output:
   - The original unpacked DEX files will be created in: ./unpacked_dex/
   - If AndroidManifest.xml is placed in the folder, the script will automatically
     patch it with the real application parameters.
   - If AndroidManifest.xml is NOT present, the script will print a manual guide showing 
     exactly what attributes to manually change in the manifest.
