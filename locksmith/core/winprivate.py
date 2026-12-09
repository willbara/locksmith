"""Private Windows files and staging directories. DACL is supplied at creation."""
import ctypes as c
import msvcrt
import os
from ctypes import wintypes as w

kernel = c.WinDLL('kernel32', use_last_error=True)
advapi = c.WinDLL('advapi32', use_last_error=True)


class Attributes(c.Structure):
    _fields_ = [('length', w.DWORD), ('descriptor', w.LPVOID), ('inherit', w.BOOL)]


def api(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = args, result
    return fn


convert = api(advapi, 'ConvertStringSecurityDescriptorToSecurityDescriptorW', w.BOOL,
              w.LPCWSTR, w.DWORD, c.POINTER(w.LPVOID), c.POINTER(w.DWORD))
create = api(kernel, 'CreateFileW', w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(Attributes),
             w.DWORD, w.DWORD, w.HANDLE)
mkdir = api(kernel, 'CreateDirectoryW', w.BOOL, w.LPCWSTR, c.POINTER(Attributes))
free = api(kernel, 'LocalFree', w.HANDLE, w.HANDLE)
close = api(kernel, 'CloseHandle', w.BOOL, w.HANDLE)
volume = api(kernel, 'GetVolumePathNameW', w.BOOL, w.LPCWSTR, w.LPWSTR, w.DWORD)
info = api(kernel, 'GetVolumeInformationW', w.BOOL, w.LPCWSTR, w.LPWSTR, w.DWORD, c.POINTER(w.DWORD),
           c.POINTER(w.DWORD), c.POINTER(w.DWORD), w.LPWSTR, w.DWORD)


set_security = api(advapi, 'SetFileSecurityW', w.BOOL, w.LPCWSTR, w.DWORD, w.LPVOID)
movefile = api(kernel, 'MoveFileExW', w.BOOL, w.LPCWSTR, w.LPCWSTR, w.DWORD)


def move(src, dest, replace=False):
    if not movefile(str(src), str(dest), 8 | int(replace)):  # WRITE_THROUGH, optionally REPLACE_EXISTING
        raise c.WinError(c.get_last_error())


_DIR_DACL = 'D:P(A;OICI;FA;;;OW)'


def protect_directory(path):
    """Pin the inherited private ACL before moving an inner directory out of staging."""
    if not persistent_acls(os.path.dirname(os.path.abspath(path))):
        return   # no access lists to set: created here only with the user's agreement (create_file)
    sd = w.LPVOID()
    if not convert(_DIR_DACL, 1, c.byref(sd), None):
        raise c.WinError(c.get_last_error())
    try:
        if not set_security(str(path), 0x80000004, sd):  # PROTECTED_DACL_SECURITY_INFORMATION | DACL
            raise c.WinError(c.get_last_error())
    finally:
        free(sd)


def persistent_acls(folder):
    """Whether the volume holding ``folder`` keeps access lists (NTFS, ReFS; not FAT32 or exFAT)."""
    root, flags = c.create_unicode_buffer(32768), w.DWORD()
    if not volume(folder, root, len(root)) or not info(root.value, None, 0, None, None, c.byref(flags), None, 0):
        raise c.WinError(c.get_last_error())
    return bool(flags.value & 8)  # FILE_PERSISTENT_ACLS


def create_file(path, directory=False):
    if not persistent_acls(os.path.dirname(path)):
        from .errors import LocksmithError
        from .osutil import _shared_volumes
        if not _shared_volumes.get():
            raise LocksmithError(f"The drive holding {os.path.dirname(path)} can't keep files private (it is "
                                 "probably FAT32 or exFAT). Choose a folder on an NTFS drive.")
        if directory:
            os.mkdir(path)
            return None
        from .osutil import NEW_FILE_FLAGS
        return os.open(path, NEW_FILE_FLAGS, 0o600)
    sd = w.LPVOID()
    # Protected DACL: no permissions inherited from the destination. OWNER RIGHTS
    # applies to the object's owner. Child entries inherit the restriction in staging.
    acl = _DIR_DACL if directory else 'D:P(A;;FA;;;OW)'
    if not convert(acl, 1, c.byref(sd), None):
        raise c.WinError(c.get_last_error())
    try:
        attrs = Attributes(c.sizeof(Attributes), sd, False)
        if directory:
            if not mkdir(path, c.byref(attrs)):
                raise c.WinError(c.get_last_error())
            return
        handle = create(path, 0x40000000, 0, c.byref(attrs), 1, 0x80, None)  # GENERIC_WRITE, CREATE_NEW
        if handle == w.HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY | os.O_NOINHERIT)
        except BaseException:
            close(handle)
            raise
    finally:
        free(sd)
