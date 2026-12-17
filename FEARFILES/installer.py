#!/usr/bin/env python3
"""
FearLock installer - Windows and Linux (Kali / Parrot / Debian / KDE / XFCE / GNOME).

    python installer.py              install
    python installer.py --uninstall  remove everything it added

Keep this file next to fearlock.py (and fearfiles.png / fearfiles.ico).
It asks for Administrator (Windows) or root (Linux) permission automatically.

After installing:
    - All .fearfile and .fearfiles files display the fearfiles icon/logo
    - Right-click any file                  -> "Lock file with encryption"
    - Right-click any .fearfile/.fearfiles  -> "Open with FearLock Viewer" (isolated zero-footprint container)
    - Right-click any .fearfile/.fearfiles  -> "Unlock file"
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP_SRC = HERE / "fearlock.py"
ICON_PNG_SRC = HERE / "fearfiles.png"
ICON_ICO_SRC = HERE / "fearfiles.ico"
IS_WIN = os.name == "nt"
LOCK_LABEL = "Lock file with encryption"
VIEW_LABEL = "Open with FearLock Viewer"
UNLOCK_LABEL = "Unlock file"
LOCKED_EXTS = (".fearfile", ".fearfiles")
UNINSTALL = "--uninstall" in sys.argv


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


# ======================================================================================
# Windows (strictly typed ctypes calls - prevents 'cannot be converted to pointer')
# ======================================================================================
WIN_KEY_LOCK = r"SOFTWARE\Classes\*\shell\FearLock.Lock"
WIN_KEY_PROGID = r"SOFTWARE\Classes\FearLock.File"
WIN_KEY_VIEWER_APP = r"SOFTWARE\Classes\Applications\FearLockViewer.exe"
WIN_KEY_EXTS = [r"SOFTWARE\Classes" + "\\" + e for e in LOCKED_EXTS]


def win_is_admin() -> bool:
    import ctypes
    try:
        fn = ctypes.windll.shell32.IsUserAnAdmin
        fn.argtypes = []
        fn.restype = ctypes.c_bool
        return bool(fn())
    except Exception:  # noqa: BLE001
        return False


def win_elevate() -> None:
    import ctypes
    from ctypes import wintypes
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe":
        py = py.with_name("python.exe")
    params = subprocess.list2cmdline([str(Path(__file__).resolve())] + sys.argv[1:])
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
    rc = int(fn(None, "runas", str(py), str(params), None, 1) or 0)
    if rc <= 32:
        die("Administrator permission was denied.")
    sys.exit(0)


def win_reg_default(path: str):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, "")[0]
    except OSError:
        return None


def win_reg_set(path: str, value: str, name: str = "") -> None:
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0,
                            winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def win_reg_delete_tree(path: str) -> None:
    import winreg
    access = winreg.KEY_ALL_ACCESS | winreg.KEY_WOW64_64KEY
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access)
    except FileNotFoundError:
        return
    with key:
        while True:
            try:
                sub = winreg.EnumKey(key, 0)
            except OSError:
                break
            win_reg_delete_tree(path + "\\" + sub)
    try:
        winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, path, access, 0)
    except OSError:
        pass


def win_shell_refresh() -> None:
    import ctypes
    fn = ctypes.windll.shell32.SHChangeNotify
    fn.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    fn.restype = None
    fn(0x08000000, 0x0000, None, None)   # SHCNE_ASSOCCHANGED, SHCNF_IDLIST


def win_sendto_dir() -> Path:
    return Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "SendTo"


def win_make_shortcut(lnk: Path, target: Path, args: str, icon_path: Path | None = None) -> None:
    q = lambda s: str(s).replace("'", "''")  # noqa: E731
    icon_stmt = f"$s.IconLocation='{q(icon_path)},0';" if icon_path and icon_path.exists() else ""
    ps = (
        f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{q(lnk)}');"
        f"$s.TargetPath='{q(target)}';$s.Arguments='{q(args)}';{icon_stmt}$s.Save()"
    )
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                   check=True, capture_output=True)


def win_ensure_deps() -> None:
    try:
        import tkinter  # noqa: F401
    except ImportError:
        die("This Python has no Tcl/Tk. Re-run the Python installer, choose Modify and tick 'tcl/tk and IDLE'.")
    missing = []
    for mod, pkg in (("cryptography", "cryptography"), ("argon2", "argon2-cffi"), ("PIL", "Pillow")):
        try:
            __import__(mod)
        except ImportError:
            missing.append(pkg)
    if missing:
        say("Installing required packages: " + ", ".join(missing))
        r = subprocess.run([sys.executable, "-m", "pip", "install", *missing])
        if r.returncode != 0:
            die("pip could not install required packages. Check internet / Python environment and retry.")


def _ensure_ico_from_png(png_path: Path, ico_path: Path) -> bool:
    if ico_path.is_file():
        return True
    if not png_path.is_file():
        return False
    try:
        from PIL import Image
        im = Image.open(png_path).convert("RGBA")
        im.save(ico_path, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
        return True
    except Exception as exc:  # noqa: BLE001
        say(f"Could not convert PNG to ICO ({exc}).")
        return False


def win_install() -> None:
    install_dir = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "FearLock"
    win_ensure_deps()
    install_dir.mkdir(parents=True, exist_ok=True)
    target = install_dir / "fearlock.py"
    shutil.copy2(APP_SRC, target)

    png_target = install_dir / "fearfiles.png"
    ico_target = install_dir / "fearfiles.ico"
    if ICON_PNG_SRC.is_file():
        shutil.copy2(ICON_PNG_SRC, png_target)
    if ICON_ICO_SRC.is_file():
        shutil.copy2(ICON_ICO_SRC, ico_target)
    elif png_target.is_file():
        _ensure_ico_from_png(png_target, ico_target)

    py = Path(sys.executable).resolve()
    pyw = py.with_name("pythonw.exe")
    pyw = pyw if pyw.exists() else py
    say(f"Copied app and icons to {install_dir}")

    cmd_collect = lambda action: f'"{pyw}" "{target}" {action} --collect "%1"'  # noqa: E731
    cmd_view = f'"{pyw}" "{target}" view "%1"'
    ico_reg = f'"{ico_target}",0' if ico_target.is_file() else ""

    # Context menu: Lock any non-locked file
    win_reg_set(WIN_KEY_LOCK, LOCK_LABEL)
    win_reg_set(WIN_KEY_LOCK, " AND ".join(f'NOT System.FileExtension:="{e}"' for e in LOCKED_EXTS), "AppliesTo")
    if ico_reg:
        win_reg_set(WIN_KEY_LOCK, ico_reg, "Icon")
    win_reg_set(WIN_KEY_LOCK + r"\command", cmd_collect("lock"))

    # ProgID for .fearfile and .fearfiles (custom skull icon + Open with FearLock Viewer + Unlock)
    win_reg_set(WIN_KEY_PROGID, "FearLock encrypted file")
    if ico_reg:
        win_reg_set(WIN_KEY_PROGID + r"\DefaultIcon", ico_reg)
    win_reg_set(WIN_KEY_PROGID + r"\shell", "view")                    # double-click opens isolated viewer
    win_reg_set(WIN_KEY_PROGID + r"\shell\view", VIEW_LABEL)
    if ico_reg:
        win_reg_set(WIN_KEY_PROGID + r"\shell\view", ico_reg, "Icon")
    win_reg_set(WIN_KEY_PROGID + r"\shell\view\command", cmd_view)

    win_reg_set(WIN_KEY_PROGID + r"\shell\unlock", UNLOCK_LABEL)
    if ico_reg:
        win_reg_set(WIN_KEY_PROGID + r"\shell\unlock", ico_reg, "Icon")
    win_reg_set(WIN_KEY_PROGID + r"\shell\unlock\command", cmd_collect("unlock"))

    # Register ProgID + OpenWithProgids on both .fearfile and .fearfiles
    for key in WIN_KEY_EXTS:
        win_reg_set(key, "FearLock.File")
        win_reg_set(key + r"\OpenWithProgids", "", "FearLock.File")

    say("Windows File Explorer icon & right-click menu registered (Lock / Open with FearLock Viewer / Unlock).")

    # "Send to" shortcuts (no 15-file limit)
    try:
        sd = win_sendto_dir()
        win_make_shortcut(sd / "FearLock - Lock files.lnk", pyw, f'"{target}" lock', ico_target)
        win_make_shortcut(sd / "FearLock - Unlock files.lnk", pyw, f'"{target}" unlock', ico_target)
        win_make_shortcut(sd / "FearLock - Open in Viewer.lnk", pyw, f'"{target}" view', ico_target)
        say("Added 'Send to > FearLock' shortcuts.")
    except Exception as exc:  # noqa: BLE001
        say(f"Could not add Send-to shortcuts ({exc}). The right-click menu still works.")

    has_player = any(
        shutil.which(p) or Path(p).is_file() for p in (
            "mpv.exe", "vlc.exe", "ffplay.exe",
            r"C:\Program Files\mpv\mpv.exe",
            r"C:\Program Files\VideoLAN\VLC\vlc.exe",
            r"C:\Program Files (x86)\VideoLAN\VLC\vlc.exe",
        )
    )
    if not has_player:
        say("NOTE: For video/audio playback inside FearLock Viewer, install mpv or VLC:")
        say("      winget install mpv.net    OR    winget install VideoLAN.VLC")

    win_shell_refresh()
    say("Done! If old file icons are cached by Explorer, restart Explorer once or press F5.")
    say("On Windows 11, classic entries are under 'Show more options' (or Shift+F10).")


def win_uninstall() -> None:
    win_reg_delete_tree(WIN_KEY_LOCK)
    win_reg_delete_tree(WIN_KEY_PROGID)
    win_reg_delete_tree(WIN_KEY_VIEWER_APP)
    for key in WIN_KEY_EXTS:
        if win_reg_default(key) == "FearLock.File":
            win_reg_delete_tree(key)
    for name in ("FearLock - Lock files.lnk", "FearLock - Unlock files.lnk", "FearLock - Open in Viewer.lnk"):
        try:
            (win_sendto_dir() / name).unlink()
        except OSError:
            pass
    shutil.rmtree(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "FearLock", ignore_errors=True)
    win_shell_refresh()
    say("FearLock removed.")


# ======================================================================================
# Linux (Kali / Parrot / Debian): Dolphin (KDE), Thunar (XFCE), Nautilus (GNOME)
# ======================================================================================
INSTALL_DIR = Path("/opt/fearlock")
LAUNCHER = Path("/usr/local/bin/fearlock")
MIME_XML = Path("/usr/share/mime/packages/fearfile.xml")
APP_DESKTOP = Path("/usr/share/applications/fearlock.desktop")
VIEWER_DESKTOP = Path("/usr/share/applications/fearlock-viewer.desktop")
NAUTILUS_EXT = Path("/usr/share/nautilus-python/extensions/fearlock_menu.py")
DOLPHIN_DIRS = [Path("/usr/share/kio/servicemenus"), Path("/usr/share/kservices5/ServiceMenus")]
ICON_MIME_PATH = Path("/usr/share/icons/hicolor/256x256/mimetypes/application-x-fearfile.png")
ICON_APP_PATH = Path("/usr/share/icons/hicolor/256x256/apps/fearlock.png")
ICON_PIXMAP_PATH = Path("/usr/share/pixmaps/fearlock.png")
THUNAR_IDS = {
    "lock": "1700000000000001-1",
    "unlock": "1700000000000002-2",
    "view": "1700000000000003-3",
}


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, **kw)


def linux_python() -> str:
    return "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable


def linux_can_import(py: str, mods: str) -> bool:
    return run([py, "-c", f"import {mods}"], capture_output=True).returncode == 0


def linux_ensure_deps() -> str:
    py = linux_python()
    need = []
    if not linux_can_import(py, "tkinter"):
        need.append("python3-tk")
    if not linux_can_import(py, "cryptography"):
        need.append("python3-cryptography")
    if not linux_can_import(py, "argon2"):
        need.append("python3-argon2")
    if not linux_can_import(py, "PIL"):
        need.append("python3-pil")
    if not any(shutil.which(p) for p in ("mpv", "vlc", "ffplay")):
        need.append("mpv")
    if need:
        if not shutil.which("apt-get"):
            die(f"Please install these with your package manager, then run again: {', '.join(need)}")
        say(f"Installing {', '.join(need)} (needs internet once)...")
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        if run(["apt-get", "install", "-y", *need], env=env).returncode != 0:
            run(["apt-get", "update"], env=env)
            if run(["apt-get", "install", "-y", *need], env=env).returncode != 0:
                die("apt could not install the dependencies. Check your internet connection.")
    if not all(linux_can_import(py, mod) for mod in ("tkinter", "cryptography", "argon2")):
        die(f"{py} still cannot import tkinter / cryptography / argon2 after installing.")
    return py


def linux_target_users() -> list:
    import pwd
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        return [pwd.getpwnam(sudo_user)]
    users = [pwd.getpwnam("root")]
    for p in pwd.getpwall():
        if 1000 <= p.pw_uid < 60000 and Path(p.pw_dir).is_dir() and not p.pw_shell.endswith(("nologin", "false")):
            users.append(p)
    return users


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def thunar_edit(user, add: bool) -> None:
    import xml.etree.ElementTree as ET
    cfg_dir = Path(user.pw_dir) / ".config" / "Thunar"
    uca = cfg_dir / "uca.xml"
    if not add and not uca.exists():
        return
    created = [d for d in (cfg_dir.parent, cfg_dir) if not d.exists()]
    cfg_dir.mkdir(parents=True, exist_ok=True)
    system_uca = Path("/etc/xdg/Thunar/uca.xml")
    src = uca if uca.exists() else (system_uca if system_uca.exists() and add else None)
    root = ET.parse(src).getroot() if src else ET.Element("actions")
    for act in list(root.findall("action")):
        if (act.findtext("unique-id") or "") in THUNAR_IDS.values():
            root.remove(act)
    if add:
        def action(kind: str, name: str, patterns: str, icon: str, arg_placeholder: str = "%F") -> None:
            a = ET.SubElement(root, "action")
            for tag, val in (("icon", icon), ("name", name), ("submenu", ""),
                             ("unique-id", THUNAR_IDS[kind]), ("command", f"{LAUNCHER} {kind} {arg_placeholder}"),
                             ("description", name), ("range", "*"), ("patterns", patterns)):
                ET.SubElement(a, tag).text = val
            for tag in ("audio-files", "image-files", "other-files", "text-files", "video-files"):
                ET.SubElement(a, tag)
        locked_pat = ";".join("*" + e for e in LOCKED_EXTS)
        action("lock", LOCK_LABEL, "*", "fearlock", "%F")
        action("view", VIEW_LABEL, locked_pat, "fearlock", "%f")
        action("unlock", UNLOCK_LABEL, locked_pat, "changes-allow", "%F")
    ET.indent(root)
    ET.ElementTree(root).write(uca, encoding="UTF-8", xml_declaration=True)
    for p in (*created, uca):
        os.chown(p, user.pw_uid, user.pw_gid)


NAUTILUS_CODE = """\
import subprocess
from gi.repository import GObject, Nautilus

LAUNCHER = "{launcher}"
LOCKED = {locked!r}


class FearLockMenu(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, *args):
        files = args[-1]
        paths = []
        for f in files:
            loc = f.get_location()
            if f.get_uri_scheme() == "file" and not f.is_directory() and loc is not None:
                paths.append(loc.get_path())
        if not paths:
            return []
        locked = [p for p in paths if p.lower().endswith(LOCKED)]
        items = []
        if len(locked) == len(paths):
            if len(paths) == 1:
                v = Nautilus.MenuItem(name="FearLock::View", label="{view}", tip="FearLock Isolated Viewer")
                v.connect("activate", self._run, "view", paths)
                items.append(v)
            u = Nautilus.MenuItem(name="FearLock::Unlock", label="{unlock}", tip="FearLock")
            u.connect("activate", self._run, "unlock", paths)
            items.append(u)
            return items
        if not locked:
            l = Nautilus.MenuItem(name="FearLock::Lock", label="{lock}", tip="FearLock")
            l.connect("activate", self._run, "lock", paths)
            return [l]
        return []

    def _run(self, _item, action, paths):
        subprocess.Popen([LAUNCHER, action] + paths, start_new_session=True)
"""


def dolphin_menu(kind: str) -> str:
    if kind == "lock":
        mime, label, icon, arg = "all/allfiles;", LOCK_LABEL, "fearlock", "%F"
    elif kind == "view":
        mime, label, icon, arg = "application/x-fearfile;", VIEW_LABEL, "fearlock", "%f"
    else:
        mime, label, icon, arg = "application/x-fearfile;", UNLOCK_LABEL, "object-unlocked", "%F"
    return (
        f"[Desktop Entry]\nType=Service\nMimeType={mime}\nActions=fearlock_{kind};\n"
        f"X-KDE-Priority=TopLevel\nX-KDE-StartupNotify=false\n\n"
        f"[Desktop Action fearlock_{kind}]\nName={label}\nIcon={icon}\nExec={LAUNCHER} {kind} {arg}\n"
    )


def linux_install() -> None:
    py = linux_ensure_deps()
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(APP_SRC, INSTALL_DIR / "fearlock.py")
    os.chmod(INSTALL_DIR, 0o755)
    os.chmod(INSTALL_DIR / "fearlock.py", 0o644)

    if ICON_PNG_SRC.is_file():
        shutil.copy2(ICON_PNG_SRC, INSTALL_DIR / "fearfiles.png")
        os.chmod(INSTALL_DIR / "fearfiles.png", 0o644)
        for dst in (ICON_MIME_PATH, ICON_APP_PATH, ICON_PIXMAP_PATH):
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ICON_PNG_SRC, dst)
            os.chmod(dst, 0o644)
        say("Installed custom fearfiles icon for .fearfile / .fearfiles files.")

    write(LAUNCHER, f'#!/bin/sh\nexec {py} {INSTALL_DIR / "fearlock.py"} "$@"\n', 0o755)
    say(f"Installed to {INSTALL_DIR}  (command: fearlock lock|unlock|view FILE...)")

    write(
        MIME_XML,
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">\n'
        '  <mime-type type="application/x-fearfile">\n'
        '    <comment>FearLock encrypted file</comment>\n'
        '    <icon name="application-x-fearfile"/>\n'
        '    <generic-icon name="application-x-fearfile"/>\n'
        + "".join(f'    <glob pattern="*{e}"/>\n' for e in LOCKED_EXTS)
        + '  </mime-type>\n</mime-info>\n',
    )

    write(
        VIEWER_DESKTOP,
        f"[Desktop Entry]\nType=Application\nName=FearLock Viewer\n"
        f"Comment=Open encrypted FearLock media in an isolated zero-footprint container\n"
        f"Exec={LAUNCHER} view %f\nMimeType=application/x-fearfile;\n"
        f"NoDisplay=false\nTerminal=false\nIcon=fearlock\nCategories=Utility;AudioVideo;\n",
    )
    write(
        APP_DESKTOP,
        f"[Desktop Entry]\nType=Application\nName=FearLock Unlock\nExec={LAUNCHER} unlock %F\n"
        f"MimeType=application/x-fearfile;\nNoDisplay=true\nTerminal=false\nIcon=fearlock\n"
        f"Categories=Utility;\n",
    )

    if shutil.which("update-mime-database"):
        run(["update-mime-database", "/usr/share/mime"], capture_output=True)
    if shutil.which("update-desktop-database"):
        run(["update-desktop-database", "/usr/share/applications"], capture_output=True)
    if shutil.which("gtk-update-icon-cache"):
        run(["gtk-update-icon-cache", "-f", "-t", "/usr/share/icons/hicolor"], capture_output=True)

    found = []
    if shutil.which("thunar") or Path("/etc/xdg/Thunar").exists():
        for user in linux_target_users():
            try:
                thunar_edit(user, add=True)
            except Exception as exc:  # noqa: BLE001
                say(f"Thunar: could not update {user.pw_name}'s actions ({exc})")
        found.append("Thunar (XFCE)")
    if shutil.which("nautilus"):
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        if shutil.which("apt-get"):
            run(["apt-get", "install", "-y", "python3-nautilus"], env=env, capture_output=True)
        write(
            NAUTILUS_EXT,
            NAUTILUS_CODE.format(
                launcher=LAUNCHER, locked=LOCKED_EXTS,
                lock=LOCK_LABEL, view=VIEW_LABEL, unlock=UNLOCK_LABEL,
            ),
        )
        found.append("Nautilus / GNOME Files")
    if shutil.which("dolphin"):
        for d in DOLPHIN_DIRS:
            write(d / "fearlock.desktop", dolphin_menu("lock"), 0o755)
            write(d / "fearlock-view.desktop", dolphin_menu("view"), 0o755)
            write(d / "fearlock-unlock.desktop", dolphin_menu("unlock"), 0o755)
        for user in linux_target_users():
            for tool in ("kbuildsycoca6", "kbuildsycoca5"):
                if shutil.which(tool):
                    run(["su", "-", user.pw_name, "-c", tool], capture_output=True)
        found.append("Dolphin (KDE)")

    if found:
        say("Right-click menu & Open With added for: " + ", ".join(found))
        say("Restart your file manager once (dolphin/thunar -q/nautilus -q) to see the new skull icon immediately.")
    else:
        say("Installed CLI & desktop integration. Use 'fearlock view FILE' or 'Open With > FearLock Viewer'.")


def linux_uninstall() -> None:
    targets = [
        LAUNCHER, MIME_XML, APP_DESKTOP, VIEWER_DESKTOP, NAUTILUS_EXT,
        ICON_MIME_PATH, ICON_APP_PATH, ICON_PIXMAP_PATH,
    ]
    for d in DOLPHIN_DIRS:
        targets += [d / "fearlock.desktop", d / "fearlock-view.desktop", d / "fearlock-unlock.desktop"]
    for p in targets:
        try:
            p.unlink()
        except OSError:
            pass
    shutil.rmtree(INSTALL_DIR, ignore_errors=True)
    for user in linux_target_users():
        try:
            thunar_edit(user, add=False)
        except Exception as exc:  # noqa: BLE001
            say(f"Thunar: could not clean {user.pw_name}'s actions ({exc})")
    if shutil.which("update-mime-database"):
        run(["update-mime-database", "/usr/share/mime"], capture_output=True)
    if shutil.which("update-desktop-database"):
        run(["update-desktop-database", "/usr/share/applications"], capture_output=True)
    if shutil.which("gtk-update-icon-cache"):
        run(["gtk-update-icon-cache", "-f", "-t", "/usr/share/icons/hicolor"], capture_output=True)
    say("FearLock removed. Restart your file manager to refresh the menu.")


def main() -> None:
    if not APP_SRC.exists():
        die(f"fearlock.py must be in the same folder as installer.py ({HERE}).")
    if IS_WIN:
        if not win_is_admin():
            win_elevate()
        win_uninstall() if UNINSTALL else win_install()
    else:
        if os.geteuid() != 0:
            say("Root permission is needed. Asking via sudo...")
            if not shutil.which("sudo"):
                die("sudo not found. Run this installer as root.")
            os.execvp("sudo", ["sudo", linux_python(), str(Path(__file__).resolve()), *sys.argv[1:]])
        linux_uninstall() if UNINSTALL else linux_install()
    finish(0)


if __name__ == "__main__":
    main()
