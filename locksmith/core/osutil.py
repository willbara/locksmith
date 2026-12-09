"""Operating-system differences in one place (Linux and Windows)."""

from __future__ import annotations

import contextvars
import os
import re
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"

# Create a brand-new file only. O_EXCL refuses an existing path, including a planted
# symlink (on Windows this is CreateFile's CREATE_NEW). The other flags exist only on
# some systems: never follow a final symlink, don't leak the handle into children,
# and use binary mode on Windows.
NEW_FILE_FLAGS = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                  | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_BINARY", 0))


# Windows only: a FAT32 or exFAT drive keeps no access list, so nothing created there can be private.
# Such drives are refused, except inside ``shared_volumes_allowed`` (in the thread that entered it).
_shared_volumes = contextvars.ContextVar("shared_volumes", default=False)


@contextmanager
def shared_volumes_allowed() -> Iterator[None]:
    """Let files be created on drives that can't keep them private: for ciphertext, which is safe to share,
    or for plaintext once the user has agreed (see ``keeps_files_private``)."""
    token = _shared_volumes.set(True)
    try:
        yield
    finally:
        _shared_volumes.reset(token)


def keeps_files_private(folder: Path | str) -> bool:
    """Whether files created in ``folder`` can be made readable by this user alone."""
    if not IS_WINDOWS:
        return True
    from .winprivate import persistent_acls
    return persistent_acls(os.path.abspath(folder))


def open_new(path: Path | str, mode: int = 0o600) -> int:
    """Create exclusively, with private permissions from the first open."""
    if os.name == 'nt':
        from .winprivate import create_file
        return create_file(os.path.abspath(path))
    return os.open(path, NEW_FILE_FLAGS, mode)


def rename_new(src: Path, dest: Path):
    """Move ``src`` to ``dest`` in the same folder, raising FileExistsError instead of replacing
    anything already there."""
    if os.name == 'nt':
        from .winprivate import move
        move(src, dest)  # WRITE_THROUGH without REPLACE_EXISTING
        return
    import errno
    if sys.platform.startswith("linux"):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if hasattr(libc, "renameat2"):
            if libc.renameat2(-100, os.fsencode(src), -100, os.fsencode(dest), 1) == 0:  # RENAME_NOREPLACE
                return
            err = ctypes.get_errno()
            # NFS, SMB and many FUSE file systems don't take the flag: use the fallbacks below.
            if err not in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
                raise OSError(err, os.strerror(err), str(dest))
    exists = FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(dest))
    if os.path.isdir(src) and not os.path.islink(src):
        # rename() can't replace a file or a non-empty folder, so only an empty folder created after
        # this check could be lost.
        if os.path.lexists(dest):
            raise exists
        os.rename(src, dest)
        return
    try:
        os.link(src, dest, follow_symlinks=False)   # exclusive for regular files
    except FileExistsError:
        raise
    except OSError as e:
        if e.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
            raise
        # No hard links either (some SMB shares): only here is there a window between check and rename.
        if os.path.lexists(dest):
            raise exists from None
        os.rename(src, dest)
        return
    src.unlink()   # a crash before this leaves two names; shred() only unlinks a file with several


def temp_path(folder: Path | str) -> Path:
    """A hidden temporary name in ``folder``, for a file that is moved into place once it is complete.
    It never holds the final name: a name built from that one can be too long for the file system
    where the final name itself still fits."""
    return Path(folder) / f".locksmith-{secrets.token_hex(6)}.part"


def is_link(path: Path | str) -> bool:
    """A symlink, or on Windows a junction: anything that points somewhere else."""
    path = Path(path)
    return path.is_symlink() or path.is_junction()


def fsync_dir(path: Path) -> bool:
    """Make a rename in ``path`` durable, and say whether that was confirmed. Windows
    has no directory fsync; a filesystem journal is not confirmation of a flush."""
    if IS_WINDOWS:
        return False  # directory durability was not independently confirmed
    if not hasattr(os, "O_DIRECTORY"):
        return False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        return False
    return True


def fsync_tree(root: Path) -> bool:
    """Flush every regular file and folder under ``root`` (links are not followed), and
    say whether all of it was confirmed. Windows can only flush a file opened for writing."""
    flags = (os.O_RDWR if IS_WINDOWS else os.O_RDONLY) | getattr(os, "O_NOFOLLOW", 0) \
        | getattr(os, "O_BINARY", 0)
    ok = True
    for folder, _, files in os.walk(root):
        for name in files:
            path = os.path.join(folder, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                fd = os.open(path, flags)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                ok = False
        ok = fsync_dir(Path(folder)) and ok
    return ok


INTERNET_ZONE_MARK = b"[ZoneTransfer]\r\nZoneId=3\r\n"


def copy_zone_identifier(source: Path, target: Path):
    """Windows: give decrypted output the source file's Mark of the Web (the
    Zone.Identifier stream that downloads carry). Without it, a program or macro
    document received encrypted would open without SmartScreen or Office Protected
    View. For a folder, every file inside is marked. Best effort, like other
    archivers: file systems without alternate streams (FAT, network shares) skip it."""
    inherit_zone_identifier([source], target)


def zone_mark(path: Path) -> bytes | None:
    """Windows: a file's Mark of the Web (its Zone.Identifier stream), or None."""
    if not IS_WINDOWS:
        return None
    try:
        with open(f"{path}:Zone.Identifier", "rb") as f:
            return f.read(4096)
    except OSError:
        return None


def inherit_zone_identifier(sources: list[Path], target: Path):
    """Windows: give ``target``, made from ``sources`` (such as joined parts), the first mark any
    of them carries, so splitting a download and joining it can't remove its mark."""
    for source in sources:
        mark = zone_mark(source)
        if mark is not None:
            _write_zone_mark(target, mark)
            return


def mark_output(source: Path, target: Path, trusted: bool):
    """Windows: the Mark of the Web of what ``source`` decrypted to (``target``, a file or folder). It inherits
    the source's mark. Without one (files from USB drives, many chat apps, extractors that drop marks), any
    program, script or macro document in it is marked as from the internet, unless the file was signed by a
    key the user trusts: otherwise encrypting a program would be a way past SmartScreen (audit B10)."""
    if zone_mark(source) is not None:
        inherit_zone_identifier([source], target)
        return
    if not IS_WINDOWS or trusted:
        return
    files = [Path(root) / name for root, _, names in os.walk(target) for name in names] \
        if Path(target).is_dir() else [Path(target)]
    for path in files:
        if opens_as_program(path.name):
            _write_zone_mark(path, INTERNET_ZONE_MARK)


def mark_untrusted(target: Path):
    """Windows: mark output that came from someone else, with no file to inherit a mark
    from (a pasted message), as downloaded from the internet. Same rules as above."""
    if IS_WINDOWS:
        _write_zone_mark(target, INTERNET_ZONE_MARK)


def _write_zone_mark(target: Path, mark: bytes):
    files = [Path(root) / name for root, _, names in os.walk(target) for name in names] \
        if Path(target).is_dir() else [Path(target)]
    for path in files:
        if path.is_symlink():
            continue
        try:
            with open(f"{path}:Zone.Identifier", "wb") as f:
                f.write(mark)
        except OSError:
            pass


def config_base() -> Path:
    """Where Locksmith's settings and keys live. On Windows the local profile (%LOCALAPPDATA%), never
    the roaming one: managed networks copy roaming profiles to a server, keys included."""
    if IS_WINDOWS:
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    return Path(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"))


def legacy_config_base() -> Path | None:
    """Where Locksmith 4 and earlier kept them on Windows (the roaming profile), to move from."""
    if IS_WINDOWS:
        return Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    return None


_WINDOWS_BAD_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WINDOWS_RESERVED = re.compile(r"^(con|conin\$|conout\$|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$",
                                re.IGNORECASE)


def windows_unsafe(name: str) -> bool:
    """True if a single path component cannot be created safely on Windows.
    A colon would write into an NTFS alternate data stream; reserved device names
    (CON, CONIN$, NUL, COM1...) and trailing dots or spaces are invalid or ambiguous."""
    return bool(_WINDOWS_BAD_CHARS.search(name) or _WINDOWS_RESERVED.match(name)
                or name.endswith((".", " ")))


def portable_name(name: str) -> str:
    """Make a received file name safe for the local file system."""
    if not IS_WINDOWS:
        return name
    name = _WINDOWS_BAD_CHARS.sub("_", name).rstrip(". ")
    if _WINDOWS_RESERVED.match(name):
        name = "_" + name
    return name or "decrypted"


# File types that run code when opened through the desktop (Windows Explorer, or a Linux file
# manager or xdg-open): programs, scripts, shortcuts, installers, and files that start or configure
# them (remote desktop, themes, search connectors, disk images, macro documents). Decrypted files come
# from whoever made them, so opening one of these from Locksmith asks first.
PROGRAM_EXTENSIONS = frozenset("""
    .exe .com .scr .pif .cpl .msi .msp .msu .msix .appx .appxbundle .appinstaller .bat .cmd .ps1 .psm1 .ps1xml
    .psc1 .msh .msh1 .mshxml .vb .vbs .vbe .js .jse .ws .wsf .wsh .wsc .sct .hta .lnk .url .website .reg .inf .scf
    .chm .hlp .jar .jnlp .xbap .library-ms .settingcontent-ms .search-ms .searchconnector-ms .application
    .appref-ms .gadget .xll .msc .rdp .theme .themepack .deskthemepack .diagcab .cab .wsb .ppkg .one .onepkg
    .iso .img .vhd .vhdx .mht .mhtml .docm .dotm .xlsm .xltm .xlam .pptm .potm .ppam .accde .mdb .mde .ade .adp
    .desktop .sh .bash .run .appimage .flatpakref .flatpak .py .pyw .pyz .pl .rb .bin .elf .deb .rpm
""".split())


def opens_as_program(name: str) -> bool:
    """Whether opening a file of this name would run it rather than show it."""
    suffix = os.path.splitext(name.rstrip(". "))[1].lower()
    return suffix in PROGRAM_EXTENSIONS
