#!/usr/bin/env python3
"""
FearLock - right-click file encryption and isolated zero-footprint media viewer
for Windows and Linux (Kali / Debian / KDE / XFCE / GNOME).

Everything runs locally. No network access, no external servers.

File formats:
    FEARW3: AES-256-GCM + PBKDF2-HMAC-SHA256 (new files; FEAR Web compatible).
    FEARW4: AES-256-GCM + Argon2id (unlock & view compatibility).
    FEARW2: legacy (unlock & view compatibility).
    4 MiB authenticated chunks, header + chunk index + final-chunk flag bound into tag.
    Original filename is stored *inside* the encrypted metadata.

Usage (wired into right-click menu by installer.py):
    fearlock lock   FILE [FILE ...]
    fearlock unlock FILE [FILE ...]
    fearlock view   FILE
"""
from __future__ import annotations

import atexit
import hashlib
import http.server
import io
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import signal
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections import OrderedDict
from pathlib import Path
from types import SimpleNamespace

try:  # GUI is optional so the crypto & viewer core can be imported/tested headless
    import tkinter as tk
    from tkinter import messagebox, ttk
except Exception:  # pragma: no cover
    tk = ttk = messagebox = None

# --------------------------------------------------------------------------------------
# FEAR encrypted format constants
# --------------------------------------------------------------------------------------
MAGIC_V4 = b"FEARW4"            # Argon2id format; unlock/view compatibility only
MAGIC_V3 = b"FEARW3"
MAGIC_V2 = b"FEARW2"            # legacy, unlock/view only
HEADER_LEN = 54
SALT_LEN, IV_LEN, TAG_LEN = 16, 12, 16
CHUNK_SIZE = 4 * 1024 * 1024
PBKDF2_ITERATIONS = 2_400_000   # FEARW3 writer + legacy FEARW2/3 reader
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PARALLELISM = 2
MIN_ITER, MAX_ITER = 600_000, 5_000_000
MIN_CHUNK, MAX_CHUNK = 64 * 1024, 16 * 1024 * 1024
MAX_META_CIPHER = 1024 * 1024
MIN_PASSWORD_BYTES = 16         # same rule as the web version

EXT = ".fearfile"
LOCKED_EXTS = (".fearfile", ".fearfiles")   # .fearfiles = web version extension
SANDBOX_PREFIX = ".fl_box_"


class FearError(Exception):
    pass


class NotFearFile(FearError):
    pass


class WrongPassword(FearError):
    pass


class CorruptFile(FearError):
    pass


class Cancelled(FearError):
    pass


# --------------------------------------------------------------------------------------
# Safe Win32 ctypes wrappers (explicit argtypes/restype to prevent pointer errors)
# --------------------------------------------------------------------------------------
def _windows_is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        fn = ctypes.windll.shell32.IsUserAnAdmin
        fn.argtypes = []
        fn.restype = ctypes.c_bool
        return bool(fn())
    except Exception:
        return False


def _windows_shell_execute(verb: str, file_path: str, params: str) -> int:
    import ctypes
    from ctypes import wintypes
    fn = ctypes.windll.shell32.ShellExecuteW
    fn.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    fn.restype = ctypes.c_void_p
    rc = fn(None, str(verb), str(file_path), str(params), None, 1)
    return int(rc or 0)


def _windows_relaunch_elevated(action: str, paths: list[str]) -> None:
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe":
        py = py.with_name("python.exe")
    params = subprocess.list2cmdline([str(Path(__file__).resolve()), action, *paths])
    rc = _windows_shell_execute("runas", str(py), params)
    if rc <= 32:
        raise FearError("Administrator permission was denied or could not be requested.")


def _windows_needs_elevation(paths: list[str], write_needed: bool = True) -> bool:
    for value in paths:
        p = Path(value)
        try:
            if not os.access(p, os.R_OK):
                return True
            if write_needed and (not os.access(p, os.W_OK) or not os.access(p.parent, os.W_OK)):
                return True
        except OSError:
            return True
    return False


# --------------------------------------------------------------------------------------
# Crypto core
# --------------------------------------------------------------------------------------
def _crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise FearError("The 'cryptography' package is missing. Run installer.py again.") from exc
    return AESGCM, InvalidTag


def derive_key(password: bytes, salt: bytes, iterations: int, *, argon2id: bool = False) -> bytes:
    if argon2id:
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as exc:
            raise FearError("Argon2id support is missing. Re-run installer.py to install argon2-cffi.") from exc
        if not 1 <= iterations <= 10:
            raise CorruptFile("Unsupported Argon2id time-cost in file header.")
        return hash_secret_raw(password, salt, time_cost=iterations,
                               memory_cost=ARGON2_MEMORY_KIB, parallelism=ARGON2_PARALLELISM,
                               hash_len=32, type=Type.ID, version=19)
    return hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=32)


def chunk_iv(base_iv: bytes, index: int) -> bytes:
    """baseIv with the 8-byte big-endian counter XORed into bytes 4..11 (as in the web code)."""
    iv = bytearray(base_iv)
    x = index
    for i in range(11, 3, -1):
        iv[i] ^= x & 0xFF
        x >>= 8
    return bytes(iv)


def chunk_aad(header: bytes, v3: bool, index: int, plain_len: int, final: bool) -> bytes:
    if v3:
        return header + struct.pack(">QIB", index, plain_len, 1 if final else 0)
    return MAGIC_V2 + struct.pack(">QI", index, plain_len)


def parse_header(fin, file_size: int):
    raw = fin.read(HEADER_LEN)
    if len(raw) < HEADER_LEN or raw[:6] not in (MAGIC_V4, MAGIC_V3, MAGIC_V2):
        raise NotFearFile("This is not a FEAR encrypted file.")
    iters, chunk, size, meta_len = struct.unpack(">IIQI", raw[34:54])
    is_v4 = raw[:6] == MAGIC_V4
    if (not (1 <= iters <= 10) if is_v4 else not (MIN_ITER <= iters <= MAX_ITER)) or not (MIN_CHUNK <= chunk <= MAX_CHUNK):
        raise CorruptFile("Unsupported or tampered header parameters.")
    data_off = HEADER_LEN + meta_len
    if not (TAG_LEN <= meta_len <= MAX_META_CIPHER) or data_off > file_size:
        raise CorruptFile("Corrupted FEAR header.")
    total = 1 if size == 0 else -(-size // chunk)
    if data_off + size + total * (4 + TAG_LEN) != file_size:
        raise CorruptFile("File length does not match the header (truncated or extra data).")
    return SimpleNamespace(
        raw=raw, v3=raw[:6] in (MAGIC_V3, MAGIC_V4), v4=is_v4, salt=raw[6:22], base_iv=raw[22:34],
        iters=iters, chunk=chunk, size=size, meta_len=meta_len,
        data_off=data_off, total=total,
    )


def open_meta(fin, h, aes) -> dict:
    _, InvalidTag = _crypto()
    fin.seek(HEADER_LEN)
    ct = fin.read(h.meta_len)
    try:
        pt = aes.decrypt(chunk_iv(h.base_iv, 0), ct, h.raw if h.v3 else None)
    except InvalidTag:
        raise WrongPassword("Wrong password, or the file header was tampered with.") from None
    try:
        meta = json.loads(pt.decode("utf-8"))
    except ValueError:
        raise CorruptFile("Corrupted metadata.") from None
    if not isinstance(meta, dict):
        raise CorruptFile("Corrupted metadata.")
    return meta


def decrypt_chunk_at(fin, h, aes, idx: int) -> bytes:
    """Random-access O(1) authenticated decryption of chunk `idx` directly from `fin`."""
    if not (0 <= idx < h.total):
        raise IndexError(f"Chunk index out of range: {idx}")
    _, InvalidTag = _crypto()
    expected = 0 if h.size == 0 else min(h.chunk, h.size - idx * h.chunk)
    offset = h.data_off + idx * (4 + h.chunk + TAG_LEN)
    fin.seek(offset)
    rec = fin.read(4 + expected + TAG_LEN)
    if len(rec) != 4 + expected + TAG_LEN:
        raise CorruptFile("Truncated encrypted file.")
    if struct.unpack(">I", rec[:4])[0] != expected:
        raise CorruptFile("Invalid chunk length or chunk order.")
    try:
        return aes.decrypt(
            chunk_iv(h.base_iv, idx + 1),
            rec[4:],
            chunk_aad(h.raw, h.v3, idx, expected, idx == h.total - 1),
        )
    except InvalidTag:
        raise CorruptFile("Chunk authentication failed (file corrupted or tampered).") from None


def iter_plain(fin, h, aes):
    """Yield (index, plaintext) for every chunk. Each chunk is authenticated before it is yielded."""
    _, InvalidTag = _crypto()
    fin.seek(h.data_off)
    remaining = h.size
    for idx in range(h.total):
        expected = 0 if h.size == 0 else min(h.chunk, remaining)
        rec = fin.read(4 + expected + TAG_LEN)
        if len(rec) != 4 + expected + TAG_LEN:
            raise CorruptFile("Truncated encrypted file.")
        if struct.unpack(">I", rec[:4])[0] != expected:
            raise CorruptFile("Invalid chunk length or chunk order.")
        try:
            plain = aes.decrypt(chunk_iv(h.base_iv, idx + 1), rec[4:],
                                chunk_aad(h.raw, h.v3, idx, expected, idx == h.total - 1))
        except InvalidTag:
            raise CorruptFile("Chunk authentication failed (file corrupted or tampered).") from None
        remaining -= expected
        yield idx, plain
    if fin.read(1):
        raise CorruptFile("Unexpected data after the final chunk.")


# --------------------------------------------------------------------------------------
# File & secure-erasure helpers
# --------------------------------------------------------------------------------------
def unique_path(p: Path) -> Path:
    if not p.exists() and not p.is_symlink():
        return p
    n = 1
    while True:
        cand = p.with_name(f"{p.stem} ({n}){p.suffix}")
        if not cand.exists() and not cand.is_symlink():
            return cand
        n += 1


def sanitize_filename(raw) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 4096 or "\0" in raw:
        raise CorruptFile("Missing or invalid file name in metadata.")
    base = raw.replace("\\", "/").split("/")[-1]
    base = "".join(c for c in base if ord(c) >= 32 and ord(c) != 127).strip()
    if os.name == "nt":
        base = "".join("_" if c in '<>:"|?*' else c for c in base).rstrip(" .")
        if base.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                                          *(f"LPT{i}" for i in range(1, 10))}:
            base = "_" + base
    if not base or base in (".", ".."):
        raise CorruptFile("Unsafe file name in metadata.")
    return base


def is_fear_file(path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(6) in (MAGIC_V4, MAGIC_V3, MAGIC_V2)
    except OSError:
        return False


def has_locked_ext(path) -> bool:
    return str(path).lower().endswith(LOCKED_EXTS)


def shred_and_remove(path: Path, expected_stat=None) -> None:
    """Best-effort overwrite via a no-follow descriptor, checking file identity."""
    flags = os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise OSError("source is no longer a regular file")
        if expected_stat is not None and (opened.st_dev, opened.st_ino) != (expected_stat.st_dev, expected_stat.st_ino):
            raise OSError("source file identity changed; original left untouched")
        if opened.st_nlink <= 1:
            if os.name != "nt":
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            with os.fdopen(fd, "wb", buffering=0, closefd=False) as f:
                f.seek(0)
                left = opened.st_size
                while left > 0:
                    n = min(left, 1 << 20)
                    f.write(os.urandom(n))
                    left -= n
                f.flush()
                os.fsync(fd)
    finally:
        os.close(fd)
    current = path.lstat()
    if expected_stat is not None and (current.st_dev, current.st_ino) != (expected_stat.st_dev, expected_stat.st_ino):
        raise OSError("source path changed before removal; original left untouched")
    path.unlink()


def _shred_tree(root_dir: Path) -> None:
    """Recursively overwrite and unlink every file inside an isolated sandbox directory."""
    if not root_dir.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for fn in filenames:
            p = dp / fn
            try:
                if p.is_symlink():
                    p.unlink()
                else:
                    try:
                        os.chmod(p, 0o600)
                    except OSError:
                        pass
                    shred_and_remove(p)
            except OSError:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
        for dn in dirnames:
            d = dp / dn
            try:
                if d.is_symlink():
                    d.unlink()
                else:
                    d.rmdir()
            except OSError:
                pass
    try:
        root_dir.rmdir()
    except OSError:
        shutil.rmtree(root_dir, ignore_errors=True)


def _secure_temp_open(path: Path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    if os.name != "nt":
        os.fchmod(fd, 0o600)
    return os.fdopen(fd, "wb")


def _publish_no_replace(tmp: Path, desired: Path) -> Path:
    """Publish without clobbering an existing file; supports FAT/exFAT without hard links."""
    candidate = desired
    n = 1
    while True:
        try:
            os.link(tmp, candidate)
        except FileExistsError:
            candidate = desired.with_name(f"{desired.stem} ({n}){desired.suffix}")
            n += 1
            continue
        except OSError as exc:
            import errno
            unsupported = {getattr(errno, name) for name in
                           ("EXDEV", "EPERM", "EOPNOTSUPP", "ENOTSUP", "EINVAL")
                           if hasattr(errno, name)}
            if exc.errno not in unsupported:
                raise FearError(f"Could not safely publish output without overwrite: {exc}") from exc
            break
        else:
            try:
                tmp.unlink()
            except OSError:
                pass
            return candidate

    candidate = desired
    n = 1
    while True:
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            candidate = desired.with_name(f"{desired.stem} ({n}){desired.suffix}")
            n += 1
    try:
        with os.fdopen(fd, "wb") as out, open(tmp, "rb") as src:
            while True:
                block = src.read(1024 * 1024)
                if not block:
                    break
                out.write(block)
            out.flush()
            os.fsync(out.fileno())
        tmp.unlink()
        return candidate
    except BaseException:
        try:
            candidate.unlink()
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------------------
# Lock / unlock one file
# --------------------------------------------------------------------------------------
def encrypt_file(src, password: str, on_progress=None, is_cancelled=None):
    """Encrypt `src` -> `src.fearfile`, verify the result, then securely delete the original."""
    AESGCM, _ = _crypto()
    prog = on_progress or (lambda t, f: None)
    cancelled = is_cancelled or (lambda: False)
    src = Path(src)
    st = src.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise FearError("Symbolic links are not supported.")
    if not stat.S_ISREG(st.st_mode):
        raise FearError("Only regular files can be locked.")
    pw = password.encode("utf-8")
    if len(pw) < MIN_PASSWORD_BYTES:
        raise FearError(f"Password must be at least {MIN_PASSWORD_BYTES} UTF-8 bytes.")

    size = st.st_size
    salt, base_iv = os.urandom(SALT_LEN), os.urandom(IV_LEN)
    prog("Deriving key", 0.0)
    key = derive_key(pw, salt, PBKDF2_ITERATIONS, argon2id=False)
    if cancelled():
        raise Cancelled("Cancelled.")
    aes = AESGCM(key)

    meta = json.dumps(
        {"name": src.name, "type": mimetypes.guess_type(src.name)[0] or "application/octet-stream"},
        separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    total = 1 if size == 0 else -(-size // CHUNK_SIZE)
    hdr = bytearray(HEADER_LEN)
    hdr[0:6], hdr[6:22], hdr[22:34] = MAGIC_V3, salt, base_iv
    struct.pack_into(">IIQI", hdr, 34, PBKDF2_ITERATIONS, CHUNK_SIZE, size, len(meta) + TAG_LEN)
    hdr = bytes(hdr)
    meta_ct = aes.encrypt(chunk_iv(base_iv, 0), meta, hdr)

    dest = unique_path(src.with_name(src.name + EXT))
    tmp = dest.with_name(dest.name + ".part")
    sha = hashlib.sha256()
    tmp_created = False
    try:
        src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        src_fd = os.open(src, src_flags)
        fout_ctx = _secure_temp_open(tmp)
        tmp_created = True
        with os.fdopen(src_fd, "rb") as fin, fout_ctx as fout:
            opened = os.fstat(fin.fileno())
            if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(opened.st_mode):
                raise FearError("The source file changed while opening; no data was removed.")
            fout.write(hdr)
            fout.write(meta_ct)
            for idx in range(total):
                if cancelled():
                    raise Cancelled("Cancelled.")
                want = 0 if size == 0 else min(CHUNK_SIZE, size - idx * CHUNK_SIZE)
                data = fin.read(want) if want else b""
                if len(data) != want:
                    raise FearError("The file changed while it was being encrypted.")
                ct = aes.encrypt(chunk_iv(base_iv, idx + 1), data,
                                 chunk_aad(hdr, True, idx, want, idx == total - 1))
                fout.write(struct.pack(">I", want))
                fout.write(ct)
                sha.update(data)
                prog("Encrypting", 0.02 + 0.50 * (idx + 1) / total)
            if fin.read(1):
                raise FearError("The file changed while it was being encrypted.")
            fout.flush()
            os.fsync(fout.fileno())

        check = hashlib.sha256()
        with open(tmp, "rb") as f:
            h = parse_header(f, tmp.stat().st_size)
            for idx, plain in iter_plain(f, h, aes):
                if cancelled():
                    raise Cancelled("Cancelled.")
                check.update(plain)
                prog("Verifying", 0.52 + 0.46 * (idx + 1) / total)
        if check.digest() != sha.digest():
            raise FearError("Verification failed, the original file was NOT touched.")
        dest = _publish_no_replace(tmp, dest)
    except BaseException:
        if tmp_created:
            tmp.unlink(missing_ok=True)
        raise

    warn = None
    try:
        now = src.lstat()
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise OSError("source path changed after encryption; original left untouched")
        shred_and_remove(src, st)
    except OSError as exc:
        warn = f"Locked, but the original could not be deleted ({exc.strerror or exc})."
    prog("Done", 1.0)
    return dest, warn


def decrypt_file(src, password: str, on_progress=None, is_cancelled=None):
    """Decrypt a .fearfile next to itself under its original name, then remove the .fearfile."""
    AESGCM, _ = _crypto()
    prog = on_progress or (lambda t, f: None)
    cancelled = is_cancelled or (lambda: False)
    src = Path(src)
    pw = password.encode("utf-8")
    if not pw:
        raise FearError("Enter the password.")
    src_st = src.lstat()
    if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISREG(src_st.st_mode):
        raise FearError("Only regular encrypted files are supported; symbolic links are rejected.")
    src_fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(src_fd, "rb") as fin:
        opened = os.fstat(fin.fileno())
        if (opened.st_dev, opened.st_ino) != (src_st.st_dev, src_st.st_ino):
            raise FearError("The encrypted file changed while opening.")
        h = parse_header(fin, opened.st_size)
        prog("Deriving key", 0.0)
        key = derive_key(pw, h.salt, h.iters, argon2id=h.v4)
        if cancelled():
            raise Cancelled("Cancelled.")
        aes = AESGCM(key)
        meta = open_meta(fin, h, aes)
        dest = unique_path(src.with_name(sanitize_filename(meta.get("name"))))
        tmp = dest.with_name(dest.name + ".part")
        tmp_created = False
        try:
            out_ctx = _secure_temp_open(tmp)
            tmp_created = True
            with out_ctx as out:
                for idx, plain in iter_plain(fin, h, aes):
                    if cancelled():
                        raise Cancelled("Cancelled.")
                    out.write(plain)
                    prog("Decrypting", 0.05 + 0.95 * (idx + 1) / h.total)
                out.flush()
                os.fsync(out.fileno())
            dest = _publish_no_replace(tmp, dest)
        except BaseException:
            if tmp_created:
                tmp.unlink(missing_ok=True)
            raise
    warn = None
    try:
        now = src.lstat()
        if (now.st_dev, now.st_ino) != (src_st.st_dev, src_st.st_ino):
            raise OSError("encrypted source path changed; source file left untouched")
        src.unlink()
    except OSError as exc:
        warn = f"Unlocked, but the .fearfile could not be removed ({exc.strerror or exc})."
    prog("Done", 1.0)
    return dest, warn


# --------------------------------------------------------------------------------------
# Isolated Zero-Footprint Media Viewer (RAM Range Stream + Ephemeral Shredded Sandbox)
# --------------------------------------------------------------------------------------
VIDEO_EXTS = {
    ".mp4": ("video/mp4", "MP4 Video"),
    ".m4v": ("video/x-m4v", "M4V Video"),
    ".mkv": ("video/x-matroska", "Matroska Video (MKV)"),
    ".webm": ("video/webm", "WebM Video"),
    ".avi": ("video/x-msvideo", "AVI Video"),
    ".mov": ("video/quicktime", "QuickTime Video (MOV)"),
    ".ts": ("video/mp2t", "MPEG-TS Video"),
    ".m2ts": ("video/mp2t", "M2TS Video"),
    ".wmv": ("video/x-ms-wmv", "WMV Video"),
    ".flv": ("video/x-flv", "FLV Video"),
    ".ogv": ("video/ogg", "Ogg Video"),
    ".mpg": ("video/mpeg", "MPEG Video"),
    ".mpeg": ("video/mpeg", "MPEG Video"),
    ".3gp": ("video/3gpp", "3GP Video"),
}

AUDIO_EXTS = {
    ".mp3": ("audio/mpeg", "MP3 Audio"),
    ".flac": ("audio/flac", "FLAC Lossless Audio"),
    ".alac": ("audio/mp4", "ALAC Lossless Audio"),
    ".m4a": ("audio/mp4", "M4A / ALAC Audio"),
    ".wav": ("audio/wav", "WAV Lossless Audio"),
    ".ogg": ("audio/ogg", "Ogg Audio"),
    ".opus": ("audio/opus", "Opus Audio"),
    ".aac": ("audio/aac", "AAC Audio"),
    ".wma": ("audio/x-ms-wma", "WMA Audio"),
    ".aiff": ("audio/aiff", "AIFF Lossless Audio"),
    ".aif": ("audio/aiff", "AIFF Lossless Audio"),
    ".caf": ("audio/x-caf", "CAF Audio"),
    ".mka": ("audio/x-matroska", "Matroska Audio (MKA)"),
}

IMAGE_EXTS = {
    ".png": ("image/png", "PNG Image"),
    ".jpg": ("image/jpeg", "JPEG Image"),
    ".jpeg": ("image/jpeg", "JPEG Image"),
    ".webp": ("image/webp", "WebP Image"),
    ".gif": ("image/gif", "GIF Image"),
    ".bmp": ("image/bmp", "BMP Image"),
    ".ico": ("image/x-icon", "ICO Image"),
    ".tif": ("image/tiff", "TIFF Image"),
    ".tiff": ("image/tiff", "TIFF Image"),
}

TEXT_EXTS = {
    ".txt", ".md", ".json", ".py", ".c", ".cpp", ".h", ".hpp", ".rs", ".js", ".ts",
    ".html", ".htm", ".css", ".csv", ".log", ".ini", ".cfg", ".yaml", ".yml",
    ".xml", ".sh", ".bat", ".toml", ".sql", ".env",
}


def detect_media_kind(name: str, declared_mime: str, head: bytes) -> tuple[str, str, str, str]:
    """Auto-detect actual file type using BOTH magic-byte signatures and extension.

    Returns (category, ext, mime_type, human_label) where category is one of:
        'video', 'audio', 'image', 'text', 'pdf', 'unknown'
    """
    ext = Path(name or "").suffix.lower()
    h = head or b""

    # 1. Magic-byte sniffing (takes precedence for media accuracy even if renamed)
    if h.startswith(b"fLaC"):
        return ("audio", ".flac", "audio/flac", "FLAC Lossless Audio")
    if h.startswith(b"ID3") or (len(h) >= 2 and h[0] == 0xFF and (h[1] & 0xE6) in (0xE2, 0xE4, 0xE6)):
        return ("audio", ".mp3", "audio/mpeg", "MP3 Audio")
    if h.startswith(b"RIFF") and len(h) >= 12:
        fourcc = h[8:12]
        if fourcc == b"WAVE":
            return ("audio", ".wav", "audio/wav", "WAV Lossless Audio")
        if fourcc == b"AVI ":
            return ("video", ".avi", "video/x-msvideo", "AVI Video")
        if fourcc == b"WEBP":
            return ("image", ".webp", "image/webp", "WebP Image")
    if h.startswith(b"FORM") and len(h) >= 12 and h[8:12] in (b"AIFF", b"AIFC"):
        return ("audio", ".aiff", "audio/aiff", "AIFF Lossless Audio")
    if h.startswith(b"OggS"):
        if ext == ".ogv" or b"theora" in h[:128].lower():
            return ("video", ".ogv", "video/ogg", "Ogg Video")
        if b"OpusHead" in h[:128]:
            return ("audio", ".opus", "audio/opus", "Opus Audio")
        return ("audio", ".ogg", "audio/ogg", "Ogg Audio")
    if h.startswith(b"\x1a\x45\xdf\xa3"):
        # Matroska / WebM EBML container
        low = h[:64].lower()
        if ext == ".mka":
            return ("audio", ".mka", "audio/x-matroska", "Matroska Audio (MKA)")
        if b"webm" in low or ext == ".webm":
            return ("video", ".webm", "video/webm", "WebM Video")
        return ("video", ".mkv", "video/x-matroska", "Matroska Video (MKV)")
    if len(h) >= 12 and h[4:8] == b"ftyp":
        brand = h[8:12]
        # Distinguish ALAC / M4A audio containers from MP4 / MOV video containers
        if ext in (".m4a", ".alac") or brand in (b"M4A ", b"M4B ", b"M4P ") or b"alac" in h[:4096]:
            label = "ALAC Lossless Audio" if (ext == ".alac" or b"alac" in h[:4096]) else "M4A Audio"
            return ("audio", ext if ext in (".m4a", ".alac") else ".m4a", "audio/mp4", label)
        if brand == b"qt  " or ext == ".mov":
            return ("video", ".mov", "video/quicktime", "QuickTime Video (MOV)")
        return ("video", ext if ext in VIDEO_EXTS else ".mp4", "video/mp4", "MP4 Video")
    if h.startswith(b"FLV\x01"):
        return ("video", ".flv", "video/x-flv", "FLV Video")
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("image", ".png", "image/png", "PNG Image")
    if h.startswith(b"\xff\xd8\xff"):
        return ("image", ".jpg", "image/jpeg", "JPEG Image")
    if h.startswith((b"GIF87a", b"GIF89a")):
        return ("image", ".gif", "image/gif", "GIF Image")
    if h.startswith(b"BM") and ext == ".bmp":
        return ("image", ".bmp", "image/bmp", "BMP Image")
    if h.startswith(b"%PDF-"):
        return ("pdf", ".pdf", "application/pdf", "PDF Document")

    # 2. Extension fallback
    if ext in VIDEO_EXTS:
        mime, label = VIDEO_EXTS[ext]
        return ("video", ext, mime, label)
    if ext in AUDIO_EXTS:
        mime, label = AUDIO_EXTS[ext]
        return ("audio", ext, mime, label)
    if ext in IMAGE_EXTS:
        mime, label = IMAGE_EXTS[ext]
        return ("image", ext, mime, label)
    if ext == ".pdf":
        return ("pdf", ".pdf", "application/pdf", "PDF Document")
    if ext in TEXT_EXTS or (declared_mime or "").startswith("text/"):
        return ("text", ext or ".txt", declared_mime or "text/plain", "Text Document")

    # 3. Heuristic plain-text check
    if h and b"\x00" not in h[:4096]:
        try:
            h[:4096].decode("utf-8")
            return ("text", ext or ".txt", "text/plain", "Text Document")
        except UnicodeDecodeError:
            pass

    return ("unknown", ext or ".bin", declared_mime or "application/octet-stream", "Protected File")


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_bool
            handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return False
            k32.CloseHandle(handle)
            return True
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _sandbox_roots() -> list[Path]:
    roots = []
    if os.name == "posix":
        shm = Path("/dev/shm")
        if shm.is_dir() and os.access(shm, os.W_OK | os.X_OK):
            roots.append(shm)
    roots.append(Path(tempfile.gettempdir()))
    return list(dict.fromkeys(roots))


def sweep_stale_sandboxes() -> None:
    """Shred and remove any orphaned FearLock sandbox folders left by a past crash/power loss."""
    for base in _sandbox_roots():
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        for p in entries:
            if not (p.is_dir() and p.name.startswith(SANDBOX_PREFIX)):
                continue
            pid_file = p / ".pid"
            alive = False
            try:
                pid = int(pid_file.read_text(encoding="utf-8").strip())
                alive = _pid_alive(pid)
            except Exception:
                alive = False
            if not alive:
                _shred_tree(p)


class _IsolatedSandbox:
    """Owner-only ephemeral container (RAM /dev/shm on Linux, private temp on Windows)
    that redirects all player config/cache/temp paths and shreds everything on exit."""

    def __init__(self):
        sweep_stale_sandboxes()
        base = _sandbox_roots()[0]
        self.root = Path(tempfile.mkdtemp(prefix=SANDBOX_PREFIX, dir=str(base)))
        if os.name != "nt":
            os.chmod(self.root, 0o700)
        self.cfg_dir = self.root / "cfg"
        self.cache_dir = self.root / "cache"
        self.data_dir = self.root / "data"
        self.tmp_dir = self.root / "tmp"
        for d in (self.cfg_dir, self.cache_dir, self.data_dir, self.tmp_dir):
            d.mkdir(mode=0o700, exist_ok=True)
        (self.root / ".pid").write_text(str(os.getpid()), encoding="utf-8")
        self._cleaned = False
        atexit.register(self.cleanup)

    def make_env(self, *, block_dbus: bool = True) -> dict[str, str]:
        env = dict(os.environ)
        if os.name == "nt":
            env["APPDATA"] = str(self.cfg_dir)
            env["LOCALAPPDATA"] = str(self.cache_dir)
            env["TEMP"] = str(self.tmp_dir)
            env["TMP"] = str(self.tmp_dir)
        else:
            env["XDG_CONFIG_HOME"] = str(self.cfg_dir)
            env["XDG_CACHE_HOME"] = str(self.cache_dir)
            env["XDG_DATA_HOME"] = str(self.data_dir)
            env["XDG_STATE_HOME"] = str(self.cache_dir)
            env["TMPDIR"] = str(self.tmp_dir)
            if block_dbus:
                # Prevents KDE Plasma / GNOME MPRIS widgets & lockscreen from seeing what plays.
                env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        return env

    def create_opaque_temp(self, ext: str, fin, h, aes) -> Path:
        """Fallback: decrypt into an opaque random filename inside the isolated container."""
        safe_ext = re.sub(r"[^a-zA-Z0-9.]", "", ext or ".bin")[:12] or ".bin"
        if not safe_ext.startswith("."):
            safe_ext = "." + safe_ext
        out_path = self.tmp_dir / f"0x{secrets.token_hex(12)}{safe_ext}"
        with _secure_temp_open(out_path) as out:
            for _idx, plain in iter_plain(fin, h, aes):
                out.write(plain)
            out.flush()
            os.fsync(out.fileno())
        return out_path

    def cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        _shred_tree(self.root)


class _FearStreamServer:
    """Loopback-only (127.0.0.1) authenticated HTTP/1.1 206 Byte-Range server that decrypts
    FEAR chunks strictly on demand in RAM. Zero plaintext bytes ever touch disk."""

    def __init__(self, fin, h, aes, mime_type: str, ext: str):
        self._fin = fin
        self._h = h
        self._aes = aes
        self._mime = mime_type or "application/octet-stream"
        self._ext = re.sub(r"[^a-zA-Z0-9.]", "", ext or ".bin")[:12] or ".bin"
        if not self._ext.startswith("."):
            self._ext = "." + self._ext
        self._token = secrets.token_urlsafe(32)
        self._lock = threading.Lock()
        self._cache: OrderedDict[int, bytearray] = OrderedDict()
        self._max_cached = 3  # max 12 MiB in RAM
        self._stop = threading.Event()
        self._server = self._build_server()
        self._port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._port}/{self._token}/stream{self._ext}"

    def _get_chunk(self, idx: int) -> bytearray:
        with self._lock:
            if idx in self._cache:
                self._cache.move_to_end(idx)
                return self._cache[idx]
            plain = bytearray(decrypt_chunk_at(self._fin, self._h, self._aes, idx))
            self._cache[idx] = plain
            while len(self._cache) > self._max_cached:
                _, old = self._cache.popitem(last=False)
                old[:] = b"\x00" * len(old)
            return plain

    def _parse_range(self, header_val: str | None) -> tuple[int, int, bool] | None:
        total = self._h.size
        if not header_val:
            return (0, max(0, total - 1), False)
        m = re.match(r"^\s*bytes=(\d*)-(\d*)\s*$", header_val)
        if not m:
            return None
        s_str, e_str = m.groups()
        if not s_str and not e_str:
            return None
        if total == 0:
            return None
        if not s_str:
            # Suffix range: bytes=-N (used heavily by MP4/MKV players to read moov/cues)
            suffix = int(e_str)
            if suffix <= 0:
                return None
            start = max(0, total - suffix)
            end = total - 1
        else:
            start = int(s_str)
            end = int(e_str) if e_str else total - 1
            if start >= total or start > end:
                return None
            end = min(end, total - 1)
        return (start, end, True)

    def _build_server(self):
        parent = self
        expected_path = f"/{self._token}/stream{self._ext}"

        class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = False

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                pass  # Zero stdout/stderr footprint

            def _send_common_headers(self, length: int, content_range: str | None = None):
                self.send_header("Content-Type", parent._mime)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(length))
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
                self.send_header("Pragma", "no-cache")
                if content_range:
                    self.send_header("Content-Range", content_range)
                self.end_headers()

            def _serve(self, head_only: bool):
                if self.path.split("?", 1)[0] != expected_path:
                    self.send_error(403)
                    return
                total = parent._h.size
                if total == 0:
                    self.send_response(200)
                    self._send_common_headers(0)
                    return
                parsed = parent._parse_range(self.headers.get("Range"))
                if parsed is None:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{total}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                start, end, partial = parsed
                length = end - start + 1
                self.send_response(206 if partial else 200)
                self._send_common_headers(length, f"bytes {start}-{end}/{total}" if partial else None)
                if head_only:
                    return
                pos = start
                remaining = length
                slice_cap = 256 * 1024
                try:
                    while remaining > 0 and not parent._stop.is_set():
                        c_idx = pos // parent._h.chunk
                        c_off = pos % parent._h.chunk
                        chunk_buf = parent._get_chunk(c_idx)
                        take = min(remaining, len(chunk_buf) - c_off, slice_cap)
                        if take <= 0:
                            break
                        self.wfile.write(memoryview(chunk_buf)[c_off:c_off + take])
                        pos += take
                        remaining -= take
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass

            def do_HEAD(self):
                self._serve(head_only=True)

            def do_GET(self):
                self._serve(head_only=False)

        return _ThreadingHTTPServer(("127.0.0.1", 0), _Handler)

    def close(self) -> None:
        self._stop.set()
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:
            pass
        with self._lock:
            for buf in self._cache.values():
                buf[:] = b"\x00" * len(buf)
            self._cache.clear()


def find_media_player() -> tuple[str, str] | None:
    """Locate the cleanest local media player supporting isolated streaming (mpv > vlc > ffplay)."""
    candidates: list[tuple[str, list[str]]] = [
        ("mpv", ["mpv"]),
        ("vlc", ["vlc"]),
        ("ffplay", ["ffplay"]),
    ]
    if os.name == "nt":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        la = os.environ.get("LOCALAPPDATA", "")
        here = str(Path(__file__).resolve().parent)
        candidates = [
            ("mpv", [
                "mpv.exe", "mpv",
                str(Path(here) / "mpv" / "mpv.exe"),
                str(Path(pf) / "mpv" / "mpv.exe"),
                str(Path(pf) / "mpv.net" / "mpv.exe"),
                str(Path(la) / "Programs" / "mpv" / "mpv.exe"),
                str(Path(la) / "Microsoft" / "WinGet" / "Links" / "mpv.exe"),
                r"C:\mpv\mpv.exe",
            ]),
            ("vlc", [
                "vlc.exe", "vlc",
                str(Path(pf) / "VideoLAN" / "VLC" / "vlc.exe"),
                str(Path(pf86) / "VideoLAN" / "VLC" / "vlc.exe"),
            ]),
            ("ffplay", [
                "ffplay.exe", "ffplay",
                str(Path(pf) / "ffmpeg" / "bin" / "ffplay.exe"),
                r"C:\ffmpeg\bin\ffplay.exe",
                str(Path(la) / "Microsoft" / "WinGet" / "Links" / "ffplay.exe"),
            ]),
        ]
    for kind, paths in candidates:
        for cand in paths:
            found = shutil.which(cand) if os.path.sep not in cand else (cand if Path(cand).is_file() else None)
            if found:
                return (kind, found)
    return None


def _build_player_cmd(kind: str, exe: str, target: str, sandbox: _IsolatedSandbox, is_audio: bool) -> list[str]:
    if kind == "mpv":
        cmd = [
            exe,
            "--no-config",
            "--load-scripts=no",
            "--no-resume-playback",
            "--save-position-on-quit=no",
            "--cache=yes",
            "--cache-on-disk=no",
            "--demuxer-max-bytes=64MiB",
            "--demuxer-max-back-bytes=16MiB",
            "--no-ytdl",
            "--osc=yes",
            "--keep-open=no",
            "--really-quiet",
            "--title=FearLock Viewer (Isolated)",
            "--force-media-title=FearLock Protected Media",
        ]
        if is_audio:
            cmd += ["--force-window=yes", "--geometry=560x220"]
        cmd.append(target)
        return cmd
    if kind == "vlc":
        vlcrc = sandbox.cfg_dir / "vlcrc"
        vlcrc.write_text("", encoding="utf-8")
        cmd = [
            exe,
            "--ignore-config",
            f"--config={vlcrc}",
            "--no-qt-recentplay",
            "--qt-privacy-ask=0",
            "--no-metadata-network-access",
            "--no-media-library",
            "--no-auto-preparse",
            "--play-and-exit",
            "--meta-title=FearLock Protected Media",
            "--video-title=FearLock Viewer (Isolated)",
        ]
        if os.name != "nt":
            cmd.append("--no-dbus")
        cmd.append(target)
        return cmd
    # ffplay
    cmd = [
        exe,
        "-window_title", "FearLock Viewer (Isolated)",
        "-autoexit",
        "-loglevel", "quiet",
    ]
    if is_audio:
        cmd += ["-showmode", "1", "-x", "640", "-y", "260"]
    cmd.append(target)
    return cmd


def _show_ram_image_viewer(root, raw_bytes: bytes, label: str) -> None:
    """Zero-footprint built-in image viewer directly from RAM (no temp files, no thumbnails)."""
    win = tk.Toplevel(root)
    win.title(f"FearLock Viewer (Isolated) — {label}")
    win.configure(bg="#111315")
    _apply_icon(win)

    photo = None
    try:
        from PIL import Image, ImageTk
        im = Image.open(io.BytesIO(raw_bytes))
        max_w = max(400, int(win.winfo_screenwidth() * 0.85))
        max_h = max(300, int(win.winfo_screenheight() * 0.85))
        im.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)
        photo = ImageTk.PhotoImage(im)
    except Exception:
        try:
            photo = tk.PhotoImage(data=raw_bytes)
        except Exception as exc:
            win.destroy()
            raise FearError(f"Could not render image in RAM (install Pillow for JPEG/WebP): {exc}") from exc

    lbl = tk.Label(win, image=photo, bg="#111315", bd=0)
    lbl.image = photo
    lbl.pack(fill="both", expand=True, padx=10, pady=10)
    win.bind("<Escape>", lambda e: win.destroy())
    _center(win)
    _bring_front(win)
    root.wait_window(win)


def _show_ram_text_viewer(root, raw_bytes: bytes, label: str) -> None:
    """Zero-footprint built-in text viewer directly from RAM."""
    win = tk.Toplevel(root)
    win.title(f"FearLock Viewer (Isolated) — {label}")
    win.configure(bg="#111315")
    win.geometry("820x580")
    _apply_icon(win)

    frame = tk.Frame(win, bg="#111315")
    frame.pack(fill="both", expand=True, padx=10, pady=10)
    sb = ttk.Scrollbar(frame, orient="vertical")
    txt = tk.Text(
        frame, bg="#181A1D", fg="#E6EAE7", insertbackground="#E6EAE7",
        relief="flat", wrap="word", font=("Consolas" if os.name == "nt" else "Monospace", 10),
        yscrollcommand=sb.set,
    )
    sb.config(command=txt.yview)
    sb.pack(side="right", fill="y")
    txt.pack(side="left", fill="both", expand=True)
    txt.insert("1.0", raw_bytes.decode("utf-8", errors="replace"))
    txt.configure(state="disabled")
    win.bind("<Escape>", lambda e: win.destroy())
    _center(win)
    _bring_front(win)
    root.wait_window(win)


def view_file_isolated(root, src_path: str, password: str) -> None:
    """Authenticate, auto-detect media type, play inside an isolated zero-footprint container,
    and shred every trace immediately when the viewer closes."""
    AESGCM, _ = _crypto()
    src = Path(src_path)
    src_st = src.lstat()
    if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISREG(src_st.st_mode):
        raise FearError("Only regular encrypted files are supported.")
    pw = password.encode("utf-8")
    if not pw:
        raise FearError("Enter the password.")

    src_fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    fin = os.fdopen(src_fd, "rb")
    sandbox: _IsolatedSandbox | None = None
    streamer: _FearStreamServer | None = None
    proc: subprocess.Popen | None = None
    key_buf: bytearray | None = None
    prev_sigint = prev_sigterm = None

    def _emergency_cleanup(*_args):
        nonlocal proc, streamer, sandbox
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if streamer:
            streamer.close()
        if sandbox:
            sandbox.cleanup()
        raise SystemExit(0)

    try:
        opened = os.fstat(fin.fileno())
        if (opened.st_dev, opened.st_ino) != (src_st.st_dev, src_st.st_ino):
            raise FearError("The encrypted file changed while opening.")
        h = parse_header(fin, opened.st_size)
        key_buf = bytearray(derive_key(pw, h.salt, h.iters, argon2id=h.v4))
        aes = AESGCM(bytes(key_buf))
        meta = open_meta(fin, h, aes)  # raises WrongPassword on mismatch
        orig_name = sanitize_filename(meta.get("name"))
        declared_mime = str(meta.get("type") or "")

        # Sniff chunk 0 in RAM to accurately detect mp4, mkv, mp3, flac, alac, png, pdf, etc.
        head = decrypt_chunk_at(fin, h, aes, 0) if h.total > 0 else b""
        category, ext, mime_type, label = detect_media_kind(orig_name, declared_mime, head[:4096])

        # Pure-RAM built-in viewers for images & text (zero temp files)
        if category in ("image", "text") and h.size <= 64 * 1024 * 1024:
            buf = bytearray(head)
            for idx in range(1, h.total):
                buf.extend(decrypt_chunk_at(fin, h, aes, idx))
            try:
                if category == "image":
                    _show_ram_image_viewer(root, bytes(buf), label)
                else:
                    _show_ram_text_viewer(root, bytes(buf), label)
            finally:
                buf[:] = b"\x00" * len(buf)
            return

        # Media playback (video / audio) inside isolated zero-footprint container
        if category in ("video", "audio"):
            player = find_media_player()
            if not player:
                hint = (
                    "Install mpv (recommended):\n  sudo apt install mpv"
                    if os.name != "nt" else
                    "Install mpv or VLC (recommended):\n  winget install mpv.net   or   winget install VideoLAN.VLC"
                )
                raise FearError(
                    f"Detected {label}, but no isolated media player (mpv, vlc, or ffplay) was found.\n\n{hint}"
                )
            p_kind, p_exe = player
            sandbox = _IsolatedSandbox()
            streamer = _FearStreamServer(fin, h, aes, mime_type, ext)

            try:
                prev_sigint = signal.signal(signal.SIGINT, _emergency_cleanup)
                if hasattr(signal, "SIGTERM"):
                    prev_sigterm = signal.signal(signal.SIGTERM, _emergency_cleanup)
            except Exception:
                pass

            env = sandbox.make_env(block_dbus=True)
            cmd = _build_player_cmd(p_kind, p_exe, streamer.url, sandbox, is_audio=(category == "audio"))
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            start_t = time.monotonic()
            proc = subprocess.Popen(
                cmd, env=env, cwd=str(sandbox.root),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            rc = proc.wait()

            # If a player failed immediately on HTTP streaming, transparently fall back once
            # to an opaque shredded temp file inside the isolated sandbox container.
            if rc != 0 and (time.monotonic() - start_t) < 1.5:
                streamer.close()
                streamer = None
                opaque_tmp = sandbox.create_opaque_temp(ext, fin, h, aes)
                cmd = _build_player_cmd(p_kind, p_exe, str(opaque_tmp), sandbox, is_audio=(category == "audio"))
                proc = subprocess.Popen(
                    cmd, env=env, cwd=str(sandbox.root),
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                )
                proc.wait()
            return

        # PDF / other isolated temp viewer (shredded immediately upon closing)
        sandbox = _IsolatedSandbox()
        opaque_tmp = sandbox.create_opaque_temp(ext, fin, h, aes)
        viewer_cmd = None
        if category == "pdf":
            for cand in ("mupdf", "zathura", "evince", "okular"):
                exe = shutil.which(cand)
                if exe:
                    viewer_cmd = [exe, str(opaque_tmp)]
                    break
        if viewer_cmd:
            env = sandbox.make_env(block_dbus=True)
            proc = subprocess.Popen(
                viewer_cmd, env=env, cwd=str(sandbox.root),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            proc.wait()
            return
        raise FearError(
            f"Unsupported format for isolated viewer ({label}).\n"
            "Use 'Unlock file' to decrypt non-media files normally."
        )
    finally:
        if prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except Exception:
                pass
        if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except Exception:
                pass
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if streamer:
            streamer.close()
        try:
            fin.close()
        except Exception:
            pass
        if key_buf is not None:
            key_buf[:] = b"\x00" * len(key_buf)
        if sandbox:
            sandbox.cleanup()


# --------------------------------------------------------------------------------------
# Windows: Explorer starts one process per selected file -> merge them into one dialog
# --------------------------------------------------------------------------------------
def collect_paths(action: str, paths: list[str]):
    """Return the merged list of paths if this process is the 'leader', else None (exit)."""
    qdir = Path(tempfile.gettempdir()) / "fearlock-queue"
    qdir.mkdir(exist_ok=True)
    queue_file, lock_file = qdir / f"{action}.queue", qdir / f"{action}.lock"

    line = "".join(f"{time.time()}\t{os.path.abspath(p)}\n" for p in paths)
    fd = os.open(queue_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)

    try:
        if time.time() - lock_file.stat().st_mtime > 30:
            lock_file.unlink()
    except OSError:
        pass
    try:
        os.close(os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except FileExistsError:
        return None

    last_size, quiet_since, deadline = -1, time.time(), time.time() + 15
    while time.time() < deadline:
        try:
            size = queue_file.stat().st_size
        except OSError:
            size = 0
        if size != last_size:
            last_size, quiet_since = size, time.time()
        elif time.time() - quiet_since >= 0.7:
            break
        time.sleep(0.1)

    taken = qdir / f"{action}.{os.getpid()}.taken"
    try:
        os.replace(queue_file, taken)
    except OSError:
        taken = queue_file
    try:
        lock_file.unlink()
    except OSError:
        pass

    found: dict[str, None] = {}
    try:
        for ln in taken.read_text(encoding="utf-8").splitlines():
            ts, _, p = ln.partition("\t")
            if p and time.time() - float(ts) < 60:
                found[p] = None
        taken.unlink()
    except (OSError, ValueError):
        pass
    return sorted(found, key=str.lower) or list(paths)


# --------------------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------------------
BRAND, BRAND_HOVER, BRAND_SOFT = "#1F5C43", "#174934", "#E7F0EB"
BG, WHITE, BORDER = "#F7F8F6", "#FFFFFF", "#D8DDD7"
TEXT, MUTED, DANGER = "#1A1D1A", "#5B615C", "#B3261E"
FONT = "Segoe UI"
_ICON_REF = None


def _find_icon_png() -> Path | None:
    for cand in (
        Path(__file__).resolve().parent / "fearfiles.png",
        Path("/opt/fearlock/fearfiles.png"),
        Path("/usr/share/pixmaps/fearlock.png"),
    ):
        if cand.is_file():
            return cand
    return None


def _apply_icon(win) -> None:
    global _ICON_REF
    if tk is None:
        return
    try:
        if _ICON_REF is None:
            icon_path = _find_icon_png()
            if icon_path:
                _ICON_REF = tk.PhotoImage(file=str(icon_path))
        if _ICON_REF is not None:
            win.iconphoto(True, _ICON_REF)
    except Exception:
        pass


def _shorten(s: str, n: int = 48) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def _setup_style(root) -> None:
    global FONT
    import tkinter.font as tkfont
    if os.name != "nt":
        FONT = tkfont.nametofont("TkDefaultFont").actual("family")
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
        tkfont.nametofont(name).configure(family=FONT, size=10)
    st = ttk.Style(root)
    st.theme_use("clam")
    st.configure(".", background=BG, foreground=TEXT, font=(FONT, 10))
    st.configure("TFrame", background=BG)
    st.configure("TLabel", background=BG, foreground=TEXT)
    st.configure("Title.TLabel", font=(FONT, 15, "bold"), foreground=BRAND)
    st.configure("Muted.TLabel", foreground=MUTED)
    st.configure("Error.TLabel", foreground=DANGER, font=(FONT, 10, "bold"))
    st.configure("TEntry", fieldbackground=WHITE, bordercolor=BORDER, lightcolor=BORDER,
                 darkcolor=BORDER, padding=6)
    st.map("TEntry", bordercolor=[("focus", BRAND)], lightcolor=[("focus", BRAND)],
           darkcolor=[("focus", BRAND)])
    st.configure("Primary.TButton", background=BRAND, foreground="#FFFFFF", borderwidth=0,
                 padding=(18, 8), font=(FONT, 10, "bold"))
    st.map("Primary.TButton", background=[("active", BRAND_HOVER), ("disabled", "#9DB8AB")])
    st.configure("Secondary.TButton", background=WHITE, foreground=TEXT, bordercolor=BORDER,
                 padding=(18, 8))
    st.map("Secondary.TButton", background=[("active", BRAND_SOFT)])
    st.configure("Link.TButton", background=BG, foreground=BRAND, borderwidth=0, padding=(0, 2),
                 font=(FONT, 10, "bold"))
    st.map("Link.TButton", foreground=[("active", BRAND_HOVER)], background=[("active", BG)])
    st.configure("TCheckbutton", background=BG)
    st.configure("Fear.Horizontal.TProgressbar", troughcolor=BRAND_SOFT, background=BRAND,
                 bordercolor=BRAND_SOFT, lightcolor=BRAND, darkcolor=BRAND)


def _center(win) -> None:
    win.update_idletasks()
    w, h = win.winfo_reqwidth(), win.winfo_reqheight()
    x = max(0, (win.winfo_screenwidth() - w) // 2)
    y = max(0, (win.winfo_screenheight() - h) // 3)
    win.geometry(f"+{x}+{y}")


def _bring_front(win) -> None:
    try:
        win.attributes("-topmost", True)
        win.after(400, lambda: win.attributes("-topmost", False))
        win.lift()
        win.focus_force()
    except tk.TclError:
        pass


def _check_new_password(pw: str, confirm: str, who: str):
    if len(pw.encode("utf-8")) < MIN_PASSWORD_BYTES:
        return f"{who} must be at least {MIN_PASSWORD_BYTES} UTF-8 bytes."
    if pw != confirm:
        return f"{who}: the two passwords do not match."
    return None


class PasswordDialog(tk.Toplevel if tk else object):
    """mode 'lock'   -> result = {path: password}   (with Advanced per-file option)
       mode 'unlock' -> result = password string
       mode 'view'   -> result = password string (isolated zero-footprint playback)"""

    def __init__(self, root, mode: str, paths: list[str], note: str = ""):
        super().__init__(root)
        self.mode, self.paths, self.result = mode, list(paths), None
        self.entries: list = []
        self.rows: dict = {}
        self.adv_open = False
        self.title("FearLock Viewer" if mode == "view" else "FearLock")
        self.configure(bg=BG)
        self.resizable(False, False)
        _apply_icon(self)
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.bind("<Escape>", lambda e: self._cancel())
        self.bind("<Return>", lambda e: self._submit())

        body = ttk.Frame(self, padding=(24, 20, 24, 18))
        body.pack(fill="both", expand=True)
        self.body = body
        lock = mode == "lock"
        view = mode == "view"
        n = len(self.paths)

        heading = (
            "Lock with encryption" if lock
            else "Open in FearLock Viewer" if view
            else "Unlock"
        )
        ttk.Label(body, text=heading, style="Title.TLabel").pack(anchor="w")
        if lock or view:
            sub = _shorten(Path(self.paths[0]).name, 56) if n == 1 else f"{n} files selected"
        else:
            names = [_shorten(Path(p).name, 56) for p in self.paths[:4]]
            sub = "\n".join(names) + (f"\n+ {n - 4} more" if n > 4 else "")
        ttk.Label(body, text=sub, style="Muted.TLabel", justify="left").pack(anchor="w", pady=(2, 6))
        if view:
            ttk.Label(
                body,
                text="Plays in an isolated zero-footprint container. All traces are wiped on close.",
                style="Muted.TLabel", wraplength=440, justify="left",
            ).pack(anchor="w", pady=(0, 8))
        if note:
            ttk.Label(body, text=note, style="Error.TLabel", wraplength=440, justify="left").pack(anchor="w", pady=(0, 8))

        ttk.Label(body, text="Password").pack(anchor="w")
        self.pw1 = ttk.Entry(body, show="•", width=48)
        self.pw1.pack(fill="x", pady=(3, 8))
        self.entries.append(self.pw1)
        self.pw2 = None
        if lock:
            ttk.Label(body, text="Confirm password").pack(anchor="w")
            self.pw2 = ttk.Entry(body, show="•", width=48)
            self.pw2.pack(fill="x", pady=(3, 6))
            self.entries.append(self.pw2)
            ttk.Label(body, text=f"At least {MIN_PASSWORD_BYTES} characters. A lost password cannot be recovered.",
                      style="Muted.TLabel", wraplength=440, justify="left").pack(anchor="w", pady=(0, 6))

        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(body, text="Show passwords", variable=self.show_var,
                        command=self._toggle_show).pack(anchor="w", pady=(2, 4))

        if lock:
            self.adv_btn = ttk.Button(body, text="Advanced  ▸", style="Link.TButton", command=self._toggle_adv)
            self.adv_btn.pack(anchor="w", pady=(6, 0))
            self.adv_frame = ttk.Frame(body)

        self.err = ttk.Label(body, text="", style="Error.TLabel", wraplength=440, justify="left")
        self.err.pack(anchor="w", pady=(8, 0))

        self.btns = ttk.Frame(body)
        self.btns.pack(fill="x", pady=(14, 0))
        btn_label = "Lock" if lock else ("Open Viewer" if view else "Unlock")
        ttk.Button(self.btns, text=btn_label, style="Primary.TButton",
                   command=self._submit).pack(side="right")
        ttk.Button(self.btns, text="Cancel", style="Secondary.TButton",
                   command=self._cancel).pack(side="right", padx=(0, 8))

        _center(self)
        _bring_front(self)
        self.after(80, self.pw1.focus_force)

    def _toggle_show(self):
        ch = "" if self.show_var.get() else "•"
        for e in self.entries:
            e.configure(show=ch)

    def _error(self, msg: str):
        self.err.configure(text=msg)
        self.bell()

    def _cancel(self):
        self.result = None
        self.destroy()

    def _toggle_adv(self):
        self.adv_open = not self.adv_open
        if self.adv_open:
            if not self.rows:
                self._build_adv()
            self.adv_frame.pack(fill="x", before=self.err)
            self.adv_btn.configure(text="Advanced  ▾")
        else:
            self.adv_frame.pack_forget()
            self.adv_btn.configure(text="Advanced  ▸")
        _center(self)

    def _build_adv(self):
        f = self.adv_frame
        ttk.Label(f, text="Tick a file to give it its own password. Unticked files use the main password above.",
                  style="Muted.TLabel", wraplength=440, justify="left").pack(anchor="w", pady=(6, 6))
        box = tk.Frame(f, bg=WHITE, highlightthickness=1, highlightbackground=BORDER)
        box.pack(fill="x")
        canvas = tk.Canvas(box, bg=WHITE, highlightthickness=0, width=440,
                           height=min(250, 44 * len(self.paths) + 12))
        sb = ttk.Scrollbar(box, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=WHITE)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        if len(self.paths) > 5:
            sb.pack(side="right", fill="y")

        def wheel(e):
            canvas.yview_scroll(-1 if (e.num == 4 or getattr(e, "delta", 0) > 0) else 1, "units")
        canvas.bind("<Enter>", lambda e: (self.bind_all("<MouseWheel>", wheel),
                                          self.bind_all("<Button-4>", wheel), self.bind_all("<Button-5>", wheel)))
        canvas.bind("<Leave>", lambda e: (self.unbind_all("<MouseWheel>"),
                                          self.unbind_all("<Button-4>"), self.unbind_all("<Button-5>")))

        for p in self.paths:
            row = tk.Frame(inner, bg=WHITE)
            row.pack(fill="x", padx=10, pady=(7, 0))
            row.columnconfigure(0, weight=1)
            var = tk.BooleanVar(value=False)
            cb = tk.Checkbutton(row, text=_shorten(Path(p).name, 40), variable=var, bg=WHITE,
                                activebackground=WHITE, anchor="w", bd=0, highlightthickness=0,
                                command=lambda p=p: self._toggle_row(p))
            cb.grid(row=0, column=0, sticky="w")
            state = tk.Label(row, text="main password", bg=WHITE, fg=MUTED, font=(FONT, 9))
            state.grid(row=0, column=1, sticky="e")
            sub = tk.Frame(row, bg=WHITE)
            tk.Label(sub, text="Password", bg=WHITE, fg=MUTED, font=(FONT, 9)).grid(row=0, column=0, sticky="w")
            tk.Label(sub, text="Confirm", bg=WHITE, fg=MUTED, font=(FONT, 9)).grid(row=0, column=1, sticky="w", padx=(8, 0))
            e1 = ttk.Entry(sub, show="•" if not self.show_var.get() else "", width=20)
            e2 = ttk.Entry(sub, show="•" if not self.show_var.get() else "", width=20)
            e1.grid(row=1, column=0, sticky="we")
            e2.grid(row=1, column=1, sticky="we", padx=(8, 0))
            sub.columnconfigure((0, 1), weight=1)
            self.entries += [e1, e2]
            self.rows[p] = {"var": var, "sub": sub, "e1": e1, "e2": e2, "state": state}
        tk.Frame(inner, bg=WHITE, height=7).pack()

    def _toggle_row(self, p: str):
        r = self.rows[p]
        if r["var"].get():
            r["sub"].grid(row=1, column=0, columnspan=2, sticky="we", pady=(4, 2))
            r["state"].configure(text="own password", fg=BRAND)
            r["e1"].focus_set()
        else:
            r["sub"].grid_remove()
            r["state"].configure(text="main password", fg=MUTED)
        _center(self)

    def _submit(self):
        if self.mode in ("unlock", "view"):
            pw = self.pw1.get()
            if not pw:
                return self._error("Enter the password.")
            self.result = pw
            return self.destroy()

        custom = {p: r for p, r in self.rows.items() if r["var"].get()}
        out = {}
        uses_main = [p for p in self.paths if p not in custom]
        if uses_main:
            msg = _check_new_password(self.pw1.get(), self.pw2.get(), "Password")
            if msg:
                return self._error(msg)
            for p in uses_main:
                out[p] = self.pw1.get()
        for p, r in custom.items():
            msg = _check_new_password(r["e1"].get(), r["e2"].get(), f"Password for “{_shorten(Path(p).name, 28)}”")
            if msg:
                return self._error(msg)
            out[p] = r["e1"].get()
        self.result = out
        self.destroy()


def run_batch(root, title: str, items: list[str], func):
    """Run func(path, on_progress, is_cancelled) for each item in a worker thread behind a
    progress window. Returns a list of SimpleNamespace(path, ok, msg, kind)."""
    win = tk.Toplevel(root)
    win.title("FearLock")
    win.configure(bg=BG)
    win.resizable(False, False)
    _apply_icon(win)
    frame = ttk.Frame(win, padding=(24, 20, 24, 18))
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text=title, style="Title.TLabel").pack(anchor="w")
    file_lbl = ttk.Label(frame, text="", width=58)
    file_lbl.pack(anchor="w", pady=(8, 0))
    stat_lbl = ttk.Label(frame, text="Starting…", style="Muted.TLabel")
    stat_lbl.pack(anchor="w", pady=(2, 10))
    bar = ttk.Progressbar(frame, style="Fear.Horizontal.TProgressbar", maximum=1000, length=420)
    bar.pack(fill="x")
    cancel_ev = threading.Event()
    cancel_btn = ttk.Button(frame, text="Cancel", style="Secondary.TButton", command=cancel_ev.set)
    cancel_btn.pack(anchor="e", pady=(14, 0))
    win.protocol("WM_DELETE_WINDOW", cancel_ev.set)
    _center(win)
    _bring_front(win)

    q: queue.Queue = queue.Queue()
    results: list = []
    n = len(items)

    def worker():
        for i, p in enumerate(items):
            if cancel_ev.is_set():
                results.append(SimpleNamespace(path=p, ok=False, msg="Cancelled.", kind="cancel"))
                continue
            q.put(("start", i, p))
            try:
                warn = func(p, lambda t, f, i=i: q.put(("prog", i, t, f)), cancel_ev.is_set)
                results.append(SimpleNamespace(path=p, ok=True, msg=warn or "", kind="ok"))
            except WrongPassword as e:
                results.append(SimpleNamespace(path=p, ok=False, msg=str(e), kind="wrongpw"))
            except Cancelled:
                results.append(SimpleNamespace(path=p, ok=False, msg="Cancelled.", kind="cancel"))
            except FearError as e:
                results.append(SimpleNamespace(path=p, ok=False, msg=str(e), kind="error"))
            except Exception as e:  # noqa: BLE001
                results.append(SimpleNamespace(path=p, ok=False, msg=f"{type(e).__name__}: {e}", kind="error"))
        q.put(("done",))

    def poll():
        try:
            while True:
                m = q.get_nowait()
                if m[0] == "start":
                    file_lbl.configure(text=f"[{m[1] + 1}/{n}]  {_shorten(Path(m[2]).name, 50)}")
                    bar["value"] = 1000 * m[1] / n
                elif m[0] == "prog":
                    stat_lbl.configure(text=m[2] + ("…" if m[2] != "Done" else ""))
                    bar["value"] = 1000 * (m[1] + m[3]) / n
                else:
                    bar["value"] = 1000
                    stat_lbl.configure(text="Done")
                    win.after(450 if all(r.ok for r in results) else 1, win.destroy)
                    return
        except queue.Empty:
            pass
        if cancel_ev.is_set():
            stat_lbl.configure(text="Cancelling after the current step…")
            cancel_btn.state(["disabled"])
        win.after(60, poll)

    threading.Thread(target=worker, daemon=True).start()
    win.after(60, poll)
    root.wait_window(win)
    return results


def _summary(root, ok_word: str, results, skipped) -> None:
    ok = [r for r in results if r.ok]
    bad = [r for r in results if not r.ok and r.kind not in ("cancel", "wrongpw")]
    warns = [r for r in ok if r.msg]
    lines = []
    for r in bad:
        lines.append(f"• {Path(r.path).name}: {r.msg}")
    for r in warns:
        lines.append(f"• {Path(r.path).name}: {r.msg}")
    for path, why in skipped:
        lines.append(f"• {Path(path).name}: {why}")
    if not lines:
        return
    head = f"{len(ok)} file(s) {ok_word}." if ok else "Nothing was changed."
    if bad:
        head += f" {len(bad)} failed."
    messagebox.showwarning("FearLock", head + "\n\n" + "\n".join(lines[:15]) +
                           (f"\n… and {len(lines) - 15} more" if len(lines) > 15 else ""), parent=root)


def _worker_operation(action: str, path: str, password: str):
    if action == "lock":
        return encrypt_file(path, password)
    if action == "unlock":
        return decrypt_file(path, password)
    raise FearError("Invalid privileged operation.")


def _run_with_linux_privilege(action: str, path: str, password: str, prog=None):
    pkexec = shutil.which("pkexec")
    if not pkexec:
        raise FearError("Permission denied. Install PolicyKit (pkexec) or choose a file you can access.")
    if prog:
        prog("Requesting administrator permission", 0.0)
    payload = json.dumps({"password": password}, ensure_ascii=False)
    cmd = [pkexec, sys.executable, str(Path(__file__).resolve()), "--worker", action, os.path.abspath(path)]
    try:
        proc = subprocess.run(cmd, input=payload, text=True, capture_output=True, check=False)
    except OSError as exc:
        raise FearError(f"Could not start the administrator helper: {exc}") from exc
    try:
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception:
        detail = (proc.stderr or proc.stdout or "Administrator permission was denied.").strip()
        raise FearError(detail[-700:])
    if not result.get("ok"):
        kind = result.get("kind")
        message = result.get("message", "Privileged operation failed.")
        if kind == "WrongPassword":
            raise WrongPassword(message)
        if kind == "CorruptFile":
            raise CorruptFile(message)
        raise FearError(message)
    if prog:
        prog("Done", 1.0)
    return result.get("warning") or None


def _operate(action: str, path: str, password: str, prog=None, cancelled=None):
    fn = encrypt_file if action == "lock" else decrypt_file
    try:
        return fn(path, password, prog, cancelled)[1]
    except PermissionError:
        if os.name == "posix" and sys.platform.startswith("linux") and os.geteuid() != 0:
            return _run_with_linux_privilege(action, path, password, prog)
        raise


def _privileged_worker(action: str, path: str) -> int:
    try:
        script_stat = os.stat(__file__)
        if script_stat.st_uid != 0 or (script_stat.st_mode & 0o022):
            raise FearError("Refusing privileged operation: installed FearLock worker is not root-owned and protected.")
        raw = sys.stdin.read(65536)
        obj = json.loads(raw)
        if not isinstance(obj, dict) or set(obj) != {"password"} or not isinstance(obj["password"], str):
            raise FearError("Invalid worker request.")
        output, warning = _worker_operation(action, path, obj["password"])
        uid_text = os.environ.get("PKEXEC_UID")
        if uid_text and os.name == "posix":
            uid = int(uid_text)
            import pwd
            account = pwd.getpwuid(uid)
            try:
                os.chown(output, uid, account.pw_gid)
            except OSError:
                pass
        sys.stdout.write(json.dumps({"ok": True, "warning": warning}) + "\n")
        return 0
    except WrongPassword as exc:
        sys.stdout.write(json.dumps({"ok": False, "kind": "WrongPassword", "message": str(exc)}) + "\n")
        return 1
    except CorruptFile as exc:
        sys.stdout.write(json.dumps({"ok": False, "kind": "CorruptFile", "message": str(exc)}) + "\n")
        return 1
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "kind": type(exc).__name__, "message": str(exc)}) + "\n")
        return 1


def flow_lock(root, paths: list[str]) -> None:
    files, skipped = [], []
    for p in dict.fromkeys(paths):
        if os.path.isdir(p):
            skipped.append((p, "folders are not supported (lock the files inside)"))
        elif not os.path.isfile(p):
            skipped.append((p, "file not found"))
        elif has_locked_ext(p) or is_fear_file(p):
            skipped.append((p, "already locked"))
        else:
            files.append(p)
    if not files:
        _summary(root, "locked", [], skipped)
        return
    dlg = PasswordDialog(root, "lock", files)
    root.wait_window(dlg)
    mapping = dlg.result
    if not mapping:
        return
    results = run_batch(root, "Locking…", files,
                        lambda p, prog, canc: _operate("lock", p, mapping[p], prog, canc))
    mapping.clear()
    _summary(root, "locked", results, skipped)


def flow_unlock(root, paths: list[str]) -> None:
    pending, skipped, all_results = [], [], []
    for p in dict.fromkeys(paths):
        if not os.path.isfile(p):
            skipped.append((p, "file not found"))
        elif not (has_locked_ext(p) or is_fear_file(p)):
            skipped.append((p, "not a FearLock file"))
        else:
            pending.append(p)
    note = ""
    while pending:
        dlg = PasswordDialog(root, "unlock", pending, note)
        root.wait_window(dlg)
        pw = dlg.result
        if pw is None:
            break
        results = run_batch(root, "Unlocking…", pending,
                            lambda p, prog, canc: _operate("unlock", p, pw, prog, canc))
        all_results += [r for r in results if r.kind != "wrongpw"]
        pending = [r.path for r in results if r.kind == "wrongpw"]
        if any(r.kind == "cancel" for r in results):
            break
        note = (f"Wrong password for {len(pending)} file(s). Try again." if len(pending) > 1
                else "Wrong password. Try again.")
    _summary(root, "unlocked", all_results, skipped)


def flow_view(root, paths: list[str]) -> None:
    target = next((p for p in paths if os.path.isfile(p)), None)
    if not target:
        messagebox.showerror("FearLock Viewer", "File not found.", parent=root)
        return
    if not (has_locked_ext(target) or is_fear_file(target)):
        messagebox.showerror("FearLock Viewer", "This is not a FearLock encrypted file.", parent=root)
        return

    note = ""
    while True:
        dlg = PasswordDialog(root, "view", [target], note)
        root.wait_window(dlg)
        pw = dlg.result
        if pw is None:
            return
        try:
            view_file_isolated(root, target, pw)
            return
        except WrongPassword:
            note = "Wrong password. Try again."
        except FearError as exc:
            messagebox.showerror("FearLock Viewer", str(exc), parent=root)
            return
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("FearLock Viewer", f"{type(exc).__name__}: {exc}", parent=root)
            return


def run_gui(action: str, paths: list[str]) -> None:
    if tk is None:
        sys.stderr.write("FearLock needs Tk (Linux: sudo apt install python3-tk).\n")
        raise SystemExit(1)
    root = tk.Tk()
    root.withdraw()
    _apply_icon(root)
    try:
        _setup_style(root)
        if action == "lock":
            flow_lock(root, paths)
        elif action == "view":
            flow_view(root, paths)
        else:
            flow_unlock(root, paths)
    finally:
        root.destroy()


# --------------------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------------------
def _fatal(text: str) -> None:
    try:
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror("FearLock", "FearLock hit an unexpected error:\n\n" + text[-900:])
        r.destroy()
    except Exception:  # noqa: BLE001
        sys.stderr.write(text)


def main(argv: list[str]) -> int:
    if len(argv) >= 4 and argv[1] == "--worker" and argv[2] in ("lock", "unlock"):
        return _privileged_worker(argv[2], argv[3])
    args = argv[1:]
    action = args.pop(0) if args and args[0] in ("lock", "unlock", "view") else None
    collect = "--collect" in args
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        sys.stderr.write("usage: fearlock [lock|unlock|view] FILE [FILE ...]\n")
        return 2
    if action is None:
        action = "unlock" if all(has_locked_ext(p) for p in paths) else "lock"
    if collect and os.name == "nt" and action in ("lock", "unlock"):
        merged = collect_paths(action, paths)
        if merged is None:
            return 0
        paths = merged
    if os.name == "nt" and not _windows_is_admin() and _windows_needs_elevation(paths, write_needed=(action != "view")):
        _windows_relaunch_elevated(action, paths)
        return 0
    run_gui(action, paths)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except SystemExit:
        raise
    except BaseException:  # noqa: BLE001
        _fatal(traceback.format_exc())
        sys.exit(1)
