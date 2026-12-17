#!/usr/bin/env python3
"""
FearLock uninstaller - removes everything installer.py added, on Windows and Linux.

    python uninstaller.py          asks for confirmation, then for Administrator / root
    python uninstaller.py --yes    no confirmation question

Standalone: it does not need installer.py or fearlock.py.
Your locked .fearfile / .fearfiles files are NEVER touched or deleted.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

IS_WIN = os.name == "nt"
LOCKED_EXTS = (".fearfile", ".fearfiles")
removed: list[str] = []
failed: list[str] = []


def say(msg: str) -> None:
    print(f"[FearLock] {msg}")


def finish(code: int = 0) -> None:
    if IS_WIN:
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass
    sys.exit(code)


def die(msg: str) -> None:
    say(f"ERROR: {msg}")
    finish(1)


def rm(path: Path) -> None:
    try:
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
        else:
            return
        removed.append(str(path))
        say(f"removed  {path}")
    except OSError as exc:
        failed.append(str(path))
        say(f"COULD NOT REMOVE {path}: {exc}")


# ======================================================================================
# Windows (strictly typed ctypes calls)
# ======================================================================================
WIN_KEY_LOCK = r"SOFTWARE\Classes\*\shell\FearLock.Lock"
WIN_KEY_PROGID = r"SOFTWARE\Classes\FearLock.File"
WIN_KEY_VIEWER_APP = r"SOFTWARE\Classes\Applications\FearLockViewer.exe"
WIN_KEY_EXTS = [r"SOFTWARE\Classes" + "\\" + e for e in LOCKED_EXTS]
WIN_SENDTO_NAMES = (
    "FearLock - Lock files.lnk",
    "FearLock - Unlock files.lnk",
    "FearLock - Open in Viewer.lnk",
)


def win_is_admin() -> bool:
    import ctypes
    try:
        fn = ctypes.windll.shell32.IsUserAnAdmin
        fn.argtypes = []
        fn.restype = ctypes.c_bool
        return bool(fn())
    except Exception:  # noqa: BLE001
        return False


def win_elevate(extra: list[str]) -> None:
    import ctypes
    from ctypes import wintypes
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe":
        py = py.with_name("python.exe")
    params = subprocess.list2cmdline([str(Path(__file__).resolve()), *extra])
    say("Asking Windows for Administrator permission (UAC)...")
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
    if int(fn(None, "runas", str(py), str(params), None, 1) or 0) <= 32:
        die("Administrator permission was denied.")
    sys.exit(0)


def _access():
    import winreg
    return winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY


def win_reg_exists(path: str) -> bool:
    import winreg
    try:
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, _access()).Close()
        return True
    except OSError:
        return False


def win_reg_default(path: str):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, _access()) as k:
            return winreg.QueryValueEx(k, "")[0]
    except OSError:
        return None


def win_reg_delete_tree(path: str) -> None:
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, _access())
    except OSError:
        return
    with key:
        while True:
            try:
                sub = winreg.EnumKey(key, 0)
            except OSError:
                break
            win_reg_delete_tree(path + "\\" + sub)
    try:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, path, _access(), 0)
        removed.append("HKLM\\" + path)
        say(f"removed  HKLM\\{path}")
    except OSError as exc:
        failed.append("HKLM\\" + path)
        say(f"COULD NOT REMOVE HKLM\\{path}: {exc}")


def win_profile_dirs() -> list[Path]:
    users = Path(os.environ.get("SystemDrive", "C:") + "\\Users")
    return [p for p in users.iterdir() if p.is_dir()] if users.exists() else []


def win_install_dirs() -> list[Path]:
    seen: dict[str, Path] = {}
    for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        base = os.environ.get(var)
        if base:
            seen[str(Path(base) / "FearLock").lower()] = Path(base) / "FearLock"
    return list(seen.values())


def win_uninstall() -> None:
    win_reg_delete_tree(WIN_KEY_LOCK)
    win_reg_delete_tree(WIN_KEY_PROGID)
    win_reg_delete_tree(WIN_KEY_VIEWER_APP)
    for key in WIN_KEY_EXTS:
        if win_reg_default(key) == "FearLock.File":
            win_reg_delete_tree(key)
    for d in win_install_dirs():
        rm(d)
    sendto = [Path(os.environ["APPDATA"]) / "Microsoft/Windows/SendTo"] if os.environ.get("APPDATA") else []
    sendto += [p / "AppData/Roaming/Microsoft/Windows/SendTo" for p in win_profile_dirs()]
    temps = [Path(tempfile.gettempdir())] + [p / "AppData/Local/Temp" for p in win_profile_dirs()]
    for d in dict.fromkeys(sendto):
        for name in WIN_SENDTO_NAMES:
            rm(d / name)
    for d in dict.fromkeys(temps):
        rm(d / "fearlock-queue")
        rm(d / "fearlock.log")
        if d.is_dir():
            for box in d.glob(".fl_box_*"):
                rm(box)
    try:
        import ctypes
        fn = ctypes.windll.shell32.SHChangeNotify
        fn.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        fn.restype = None
        fn(0x08000000, 0x0000, None, None)
    except Exception:  # noqa: BLE001
        pass


def win_leftovers() -> list[str]:
    left = [f"registry: HKLM\\{k}" for k in (WIN_KEY_LOCK, WIN_KEY_PROGID) if win_reg_exists(k)]
    left += [f"registry: HKLM\\{k}" for k in WIN_KEY_EXTS if win_reg_default(k) == "FearLock.File"]
    left += [f"folder: {d}" for d in win_install_dirs() if d.exists()]
    return left


# ======================================================================================
# Linux (Kali / Parrot / Debian): Dolphin, Thunar, Nautilus
# ======================================================================================
LINUX_FILES = [
    Path("/opt/fearlock"),
    Path("/usr/local/bin/fearlock"),
    Path("/usr/share/mime/packages/fearfile.xml"),
    Path("/usr/share/applications/fearlock.desktop"),
    Path("/usr/share/applications/fearlock-viewer.desktop"),
    Path("/usr/share/nautilus-python/extensions/fearlock_menu.py"),
    Path("/usr/share/kio/servicemenus/fearlock.desktop"),
    Path("/usr/share/kio/servicemenus/fearlock-view.desktop"),
    Path("/usr/share/kio/servicemenus/fearlock-unlock.desktop"),
    Path("/usr/share/kservices5/ServiceMenus/fearlock.desktop"),
    Path("/usr/share/kservices5/ServiceMenus/fearlock-view.desktop"),
    Path("/usr/share/kservices5/ServiceMenus/fearlock-unlock.desktop"),
    Path("/usr/share/icons/hicolor/256x256/mimetypes/application-x-fearfile.png"),
    Path("/usr/share/icons/hicolor/256x256/apps/fearlock.png"),
    Path("/usr/share/pixmaps/fearlock.png"),
    Path("/tmp/fearlock.log"),
    Path("/tmp/fearlock-queue"),
]
THUNAR_IDS = {"1700000000000001-1", "1700000000000002-2", "1700000000000003-3"}


def linux_python() -> str:
    return "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable


def linux_users() -> list:
    import pwd
    users = [pwd.getpwnam("root")]
    for p in pwd.getpwall():
        if 1000 <= p.pw_uid < 60000 and Path(p.pw_dir).is_dir() and not p.pw_shell.endswith(("nologin", "false")):
            users.append(p)
    return users


def _is_ours(action) -> bool:
    return (action.findtext("unique-id") or "") in THUNAR_IDS or "fearlock" in (action.findtext("command") or "")


def linux_clean_thunar(user) -> None:
    import xml.etree.ElementTree as ET
    uca = Path(user.pw_dir) / ".config" / "Thunar" / "uca.xml"
    if not uca.exists():
        return
    try:
        tree = ET.parse(uca)
    except ET.ParseError:
        say(f"skipped  {uca} (not valid XML, left untouched)")
        return
    root = tree.getroot()
    ours = [a for a in root.findall("action") if _is_ours(a)]
    if not ours:
        return
    for a in ours:
        root.remove(a)
    ET.indent(root)
    tree.write(uca, encoding="UTF-8", xml_declaration=True)
    removed.append(f"{uca} ({len(ours)} FearLock actions)")
    say(f"cleaned  {uca}")


def linux_clean_mimeapps(user) -> None:
    for rel in (".config/mimeapps.list", ".local/share/applications/mimeapps.list"):
        f = Path(user.pw_dir) / rel
        try:
            lines = f.read_text(encoding="utf-8").splitlines(keepends=True)
        except OSError:
            continue
        keep = [ln for ln in lines if not ln.strip().startswith("application/x-fearfile")]
        if keep != lines:
            try:
                f.write_text("".join(keep), encoding="utf-8")
                removed.append(f"{f} (.fearfile default-app entry)")
                say(f"cleaned  {f}")
            except OSError as exc:
                failed.append(str(f))
                say(f"COULD NOT CLEAN {f}: {exc}")


def linux_uninstall() -> None:
    for p in LINUX_FILES:
        rm(p)
    for base in (Path("/dev/shm"), Path("/tmp")):
        if base.is_dir():
            for box in base.glob(".fl_box_*"):
                rm(box)
    for user in linux_users():
        linux_clean_thunar(user)
        linux_clean_mimeapps(user)
    if shutil.which("update-mime-database"):
        subprocess.run(["update-mime-database", "/usr/share/mime"], capture_output=True)
    if shutil.which("update-desktop-database"):
        subprocess.run(["update-desktop-database", "/usr/share/applications"], capture_output=True)
    if shutil.which("gtk-update-icon-cache"):
        subprocess.run(["gtk-update-icon-cache", "-f", "-t", "/usr/share/icons/hicolor"], capture_output=True)


def linux_leftovers() -> list[str]:
    import xml.etree.ElementTree as ET
    left = [f"file: {p}" for p in LINUX_FILES if p.exists() or p.is_symlink()]
    for user in linux_users():
        uca = Path(user.pw_dir) / ".config" / "Thunar" / "uca.xml"
        try:
            if any(_is_ours(a) for a in ET.parse(uca).getroot().findall("action")):
                left.append(f"Thunar actions in {uca}")
        except (OSError, ET.ParseError):
            pass
    return left


def main() -> None:
    yes = "--yes" in sys.argv
    if not yes:
        print("This removes FearLock completely: the program, the custom icons, the right-click\n"
              "menu entries, FearLock Viewer, and the .fearfile / .fearfiles association.\n"
              "Your locked files are NEVER touched.\n")
        try:
            answer = input("Remove FearLock? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            say("Cancelled. Nothing was changed.")
            finish(0)

    if IS_WIN:
        if not win_is_admin():
            win_elevate(["--yes"])
        win_uninstall()
        left = win_leftovers()
    else:
        if os.geteuid() != 0:
            say("Root permission is needed. Asking via sudo...")
            if not shutil.which("sudo"):
                die("sudo not found. Run this uninstaller as root.")
            os.execvp("sudo", ["sudo", linux_python(), str(Path(__file__).resolve()), "--yes"])
        linux_uninstall()
        left = linux_leftovers()

    print()
    if not removed and not left:
        say("FearLock was not installed (nothing to remove).")
    elif left or failed:
        say("Finished, but these items are still there (close any program using them and run again):")
        for item in left or failed:
            print(f"   - {item}")
        finish(1)
    else:
        say(f"FearLock is completely removed ({len(removed)} items). Nothing is left behind.")
    if not IS_WIN:
        say("Restart your file manager (dolphin / thunar -q / nautilus -q) to refresh icons and menus.")
    finish(0)


if __name__ == "__main__":
    main()
