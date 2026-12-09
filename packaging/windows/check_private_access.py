"""Native Windows release gate. Use two different non-administrator accounts.

On an NTFS share/directory where both accounts can read inherited files, as A:
    python packaging/windows/check_private_access.py owner C:\\shared\\unused-test-name
As B, after A's process exits and closes every handle:
    python packaging/windows/check_private_access.py peer C:\\shared\\unused-test-name
Require the control read to succeed and every private file read to fail with
ERROR_ACCESS_DENIED (not sharing violation or file not found). Delete the
throwaway test directory afterwards. Never use a real key or a real backup.
"""
import argparse
import os
import sys
from pathlib import Path

PRIVATE = ('store/keys.json', 'identity.json', 'keyfile', 'plain.part', 'staging/document')


def owner(root):
    from locksmith.core import engine, keys
    from locksmith.core.winprivate import create_file
    root.mkdir()  # must be a new name; don't modify an existing directory
    (root / 'control').write_bytes(b'public control')
    store = keys.KeyStore(root / 'store')
    store.export_identity(store.generate('disposable'), root / 'identity.json')
    keys.write_secret_file(root / 'keyfile', os.urandom(64))
    engine.write_private(root / 'plain.part', b'disposable plaintext')
    create_file(str(root / 'staging'), directory=True)
    (root / 'staging' / 'document').write_bytes(b'inherited staging ACL')
    for rel in PRIVATE:
        with (root / rel).open('rb') as f:
            assert f.read(1), rel
    print('Owner reads succeeded. Close this process and run peer as account B.')


def peer(root):
    import ctypes as c
    from ctypes import wintypes as w

    from locksmith.core.winprivate import close, create
    if (root / 'control').read_bytes() != b'public control':
        raise RuntimeError('Shared control file could not be read.')
    for rel in PRIVATE:
        handle = create(str(root / rel), 0x80000000, 7, None, 3, 0x80, None)  # read, share all, OPEN_EXISTING
        if handle == w.HANDLE(-1).value:
            err = c.get_last_error()
            if err == 5:
                continue
            raise c.WinError(err)
        close(handle)
        raise RuntimeError(f'Peer could open {rel} for reading; do not release.')
    print('Peer read control; every private read was denied.')


if __name__ == '__main__':
    if os.name != 'nt':
        sys.exit('Run on native Windows, not Linux or Wine.')
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('role', choices=['owner', 'peer'])
    cli.add_argument('directory', type=Path)
    args = cli.parse_args()
    (owner if args.role == 'owner' else peer)(args.directory.resolve())
