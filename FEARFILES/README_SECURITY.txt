FearLock - Encryption & Isolated Zero-Footprint Media Viewer
=============================================================

Included files
--------------
- fearlock.py        : Core AES-256-GCM encryption/decryption + isolated FearLock Viewer
- installer.py       : Windows & Linux installer (custom .fearfile/.fearfiles icons,
                       right-click menus, Open With FearLock Viewer, Send To shortcuts)
- uninstaller.py     : Cleanly removes all registry keys, icons, menus, and sandboxes
- fearfiles.png      : 256x256 transparent custom icon (Linux Freedesktop + app windows)
- fearfiles.ico      : Multi-resolution Windows Explorer icon (16px to 256px)

Quick install
-------------
Windows:
  1. Extract all files from this ZIP into one folder.
  2. Run:  python installer.py
  3. Optional (for video/audio playback in FearLock Viewer):
     winget install mpv.net   (or install VLC)

Linux (Kali / Parrot / Debian / KDE Dolphin / XFCE Thunar / GNOME Nautilus):
  1. Extract all files from this ZIP into one folder.
  2. Run:  python3 installer.py
     (Auto-installs python3-tk, python3-cryptography, python3-argon2, python3-pil, and mpv.)

How FearLock Viewer works
-------------------------
- Right-click any .fearfile or .fearfiles -> "Open with FearLock Viewer" (or double-click).
- Enter the password; FearLock decrypts metadata and sniffs magic bytes in RAM to auto-detect
  MP4, MKV, WebM, AVI, MOV, MP3, FLAC, ALAC, M4A, WAV, OGG, Opus, PNG, JPG, WebP, GIF, PDF, TXT.
- Video/Audio plays via an authenticated loopback-only (127.0.0.1) HTTP/1.1 206 byte-range
  server that decrypts 4 MiB chunks strictly on demand in RAM and zeroes evicted chunks.
- Images and text files render directly from RAM in a built-in dark Tkinter window.
- External players (mpv > VLC > ffplay) run inside an owner-only sandbox (/dev/shm on Linux,
  private temp on Windows) with redirected config/cache/temp paths, disabled recent-files/
  watch-later history, masked titles, and stripped DBUS_SESSION_BUS_ADDRESS on Linux.
- Closing the viewer immediately stops the server, zeroes RAM buffers, and shreds/unlinks
  every file inside the sandbox directory.

Security notes & format compatibility
-------------------------------------
- New locked files remain FEARW3 (AES-256-GCM + PBKDF2-HMAC-SHA256, 2,400,000 iterations)
  for FEAR Web compatibility; FEARW2, FEARW3, and FEARW4 (Argon2id) are all supported for
  unlocking and viewing.
- All Windows ctypes calls (ShellExecuteW, IsUserAnAdmin, SHChangeNotify, OpenProcess) use
  explicit argtypes/restype definitions to prevent pointer conversion errors on 64-bit Python.
- Python cannot guarantee physical erasure of all memory pages or SSD flash blocks; test on
  copies first and maintain independent backups.
