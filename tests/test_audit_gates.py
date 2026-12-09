"""Regression gates for the 5.1.1 audit. No release executables or external accounts needed."""
import gc
import io
import os
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from locksmith.core import age, engine, keys, openpgp, osutil, parity, scratch, sharecopy
from locksmith.core.errors import LocksmithError


def test_flagless_binding_needs_own_proof(monkeypatch):
    # Exercise the verifier policy independently of packet parsing or signature algorithms.
    primary, sub = object(), SimpleNamespace(bound_at=None)
    cert = SimpleNamespace(primary=primary, subkeys=[])
    binding = SimpleNamespace(sig_type=openpgp.SUBKEY_BINDING, subpackets={}, created=1)
    monkeypatch.setattr(openpgp, '_check', lambda *args: True)
    monkeypatch.setattr(openpgp, '_subkey_hash', lambda *args: None)
    openpgp._subkey_signature(cert, sub, binding, 100)
    assert not cert.subkeys


def test_expired_binding_is_not_current():
    binding = SimpleNamespace(subpackets={openpgp.SP_SIG_EXPIRES: [(15).to_bytes(4, 'big')]}, created=10)
    assert openpgp._current(binding, 24)
    assert not openpgp._current(binding, 25)


def test_readback_checks_bytes_before_using_keys(monkeypatch):
    monkeypatch.setattr(engine, '_open_source', lambda _: io.BytesIO(b'stored preamble'))
    with pytest.raises(LocksmithError, match='header on disk'):
        engine._verify_written(None, SimpleNamespace(preamble=b'expected preamble'), {}, None, None)


@pytest.mark.parametrize('writer', ['locked', 'age'])
def test_unconfirmed_sync_keeps_original(tmp_path, monkeypatch, writer):
    source = tmp_path / 'report'
    source.write_bytes(b'original')
    ident = keys.KeyStore(tmp_path / 'keys').generate('test', post_quantum=False)
    monkeypatch.setattr(engine, 'fsync_dir', lambda _: False)
    with pytest.raises(LocksmithError, match='sync'):
        if writer == 'locked':
            engine.encrypt_paths([source], tmp_path, engine.EncryptOptions(recipients=[ident.public_raw]), verify=True)
        else:
            age.encrypt_paths([source], tmp_path, [age.recipient_for(ident.public_raw)], verify=True)
    assert source.read_bytes() == b'original'


def test_removed_link_is_durable_before_publication(tmp_path, monkeypatch, needs_symlinks):
    """A link the extraction filter missed is removed against the published layout, and the folder it was
    removed from is synced before publication, so a crash can't bring it back."""
    photos = tmp_path / 'sender' / 'photos'
    (photos / 'sub').mkdir(parents=True)
    enc = engine.encrypt_paths([photos], tmp_path / 'enc', engine.EncryptOptions(password='pw', kdf='pbkdf2-sha512',
                                                                                  preset='fast'))
    real = engine.extract_archive

    def filter_misses_a_link(archive, dest, **kw):
        ext = real(archive, dest, **kw)
        os.symlink('../../outside', dest / 'photos' / 'sub' / 'esc')
        return ext
    monkeypatch.setattr(engine, 'extract_archive', filter_misses_a_link)
    synced = []
    monkeypatch.setattr(engine, 'fsync_dir', lambda p: synced.append(Path(p)) or True)
    res = engine.decrypt_path(enc, tmp_path / 'dec', engine.DecryptKeys(password='pw'))
    assert res.skipped == ['photos/sub/esc'] and not res.complete
    assert not os.path.lexists(res.path / 'sub' / 'esc')
    staged = synced[:synced.index(tmp_path / 'dec')]
    assert any(p.name == 'sub' and p.parent.name == 'photos' for p in staged)


def test_publish_preserves_intervening_entry(tmp_path, monkeypatch):
    src, wanted = tmp_path / 'tmp', tmp_path / 'wanted'
    src.write_bytes(b'new')
    original = osutil.rename_new

    def collide_once(source, dest):
        if dest == wanted:
            wanted.write_bytes(b'belongs to someone else')
        original(source, dest)
    monkeypatch.setattr(osutil, 'rename_new', collide_once)
    actual = engine.publish_new(src, wanted)
    assert actual != wanted and actual.read_bytes() == b'new'
    assert wanted.read_bytes() == b'belongs to someone else'
    assert not engine.safe_name(' .  . document').startswith('.')


@pytest.mark.skipif(osutil.IS_WINDOWS, reason='POSIX fallbacks')
@pytest.mark.parametrize('hard_links', [True, False])
def test_publish_without_noreplace_still_never_replaces(tmp_path, monkeypatch, hard_links):
    """NFS, SMB and FUSE reject RENAME_NOREPLACE; publishing there must work and still not replace."""
    monkeypatch.setattr(osutil.sys, 'platform', 'no-renameat2')
    if not hard_links:
        def no_links(*_a, **_k):
            raise PermissionError(1, 'Operation not permitted')
        monkeypatch.setattr(osutil.os, 'link', no_links)
    taken = tmp_path / 'taken'
    taken.write_bytes(b'someone else')
    for src in (tmp_path / 'file', tmp_path / 'folder'):
        if src.name == 'file':
            src.write_bytes(b'new')
        else:
            src.mkdir()
        with pytest.raises(FileExistsError):
            osutil.rename_new(src, taken)
        assert taken.read_bytes() == b'someone else' and src.exists()
        osutil.rename_new(src, tmp_path / f'{src.name}-out')
        assert not src.exists() and (tmp_path / f'{src.name}-out').exists()


def test_shared_snapshot_is_bound_to_writer_bytes(tmp_path):
    src = tmp_path / 'document'
    src.write_bytes(b'plaintext')
    ident = keys.KeyStore(tmp_path / 'keys').generate('test', post_quantum=False)
    out = engine.encrypt_paths([src], tmp_path, engine.EncryptOptions(recipients=[ident.public_raw]))
    good = out.read_bytes()
    folder, copy = sharecopy.snapshot(out)
    with folder:
        out.write_bytes(bytes(len(good)))
        assert copy.read_bytes() == good and copy != out
        with pytest.raises(LocksmithError, match='changed'):
            sharecopy.snapshot(out)


@pytest.mark.parametrize('fmt', ['locked', 'locked-armor', 'age', 'age-armor'])
def test_files_from_earlier_sessions_are_shared_only_when_whole(tmp_path, fmt):
    """M8: without a receipt, a file is shared only if every byte of it belongs to the encrypted format, so a
    cut-off armored message or plaintext appended to ciphertext is never sent as "encrypted"."""
    src = tmp_path / 'document'
    src.write_bytes(os.urandom(150_000))
    armored = fmt.endswith('armor')
    if fmt.startswith('age'):
        out = age.encrypt_paths([src], tmp_path / 'o', [], 'pw', armored=armored, work_factor=10)
    else:
        out = engine.encrypt_paths([src], tmp_path / 'o', engine.EncryptOptions(
            password='pw', kdf='pbkdf2-sha512', preset='fast', armor=armored))
    good = out.read_bytes()
    earlier = tmp_path / f'earlier{out.suffix}'   # no receipt: as if from another session or another person
    earlier.write_bytes(good)
    assert not sharecopy.known(earlier)
    folder, copy = sharecopy.snapshot(earlier)
    with folder:
        assert copy.read_bytes() == good
    damaged = {'appended': good + b'\nmy plaintext notes\n' * 50}
    if fmt == 'age':
        # Binary age chunks can't be told apart from extra bytes without the key: only the header is checked.
        damaged = {'no header end': good[:good.index(b'\n---')]}
    elif armored:
        lines = good.decode().splitlines(keepends=True)
        damaged['cut off'] = ''.join(lines[:len(lines) // 2]).encode()
    else:
        damaged['cut off'] = good[:len(good) - 1000]
    for data in damaged.values():
        earlier.write_bytes(data)
        with pytest.raises(LocksmithError, match='nothing was shared'):
            sharecopy.snapshot(earlier)
    earlier.write_bytes(b'just a text file')
    with pytest.raises(LocksmithError, match="isn't an encrypted"):
        sharecopy.check_structure(earlier)


def test_store_rejects_stale_writer_and_serializes_workers(tmp_path):
    owner, stale = keys.KeyStore(tmp_path), keys.KeyStore(tmp_path)
    with ThreadPoolExecutor(2) as pool:
        names = list(pool.map(lambda n: owner.generate(n, post_quantum=False).name, ['one', 'two']))
    with pytest.raises(LocksmithError, match='changed on disk'):
        stale.generate('obsolete', post_quantum=False)
    assert not stale.identities
    assert sorted(i.name for i in keys.KeyStore(tmp_path).identities) == sorted(names)


def test_unseal_draft_not_exposed_on_save_failure(tmp_path, monkeypatch):
    store = keys.KeyStore(tmp_path)
    identity = store.generate('mine', post_quantum=False)
    raw = identity.private
    identity.private, identity.sealed = None, 'mock-seal'
    store.save()
    monkeypatch.setattr(keys.Identity, 'unsealed', lambda _: {'private': raw})

    def fail(*args):
        assert store.identities[0].private is None
        raise OSError('cannot save')
    with monkeypatch.context() as patch:
        patch.setattr(keys, 'write_secret_file', fail)
        with pytest.raises(OSError):
            store.unseal(identity)
    store.generate('another', post_quantum=False)
    assert keys.KeyStore(tmp_path).identities[0].sealed == 'mock-seal'


def test_cleanup_retries_and_skips_live_work(tmp_path, monkeypatch):
    monkeypatch.setattr(scratch, '_journal', tmp_path / 'journal')
    volume = tmp_path / 'volume'
    volume.mkdir()
    tmp = volume / '.locksmith-0123456789ab.part'
    with scratch.tracked(tmp):
        tmp.write_bytes(b'temporary')
        assert scratch.clean_leftovers() == 0 and tmp.exists()
    with monkeypatch.context() as patch:
        patch.setattr(scratch, 'discard', lambda *args, **kw: None)
        assert scratch.clean_leftovers() == 0 and scratch._read()
    volume.rename(tmp_path / 'offline')
    assert scratch.clean_leftovers() == 0 and scratch._read()
    (tmp_path / 'offline').rename(volume)
    assert scratch.clean_leftovers() == 1 and not tmp.exists() and not scratch._read()


@pytest.mark.parametrize('content', [b'{not json', b'{"a": 1}'])
def test_unreadable_journal_is_kept_but_does_not_block_decryption(tmp_path, monkeypatch, content):
    journal = tmp_path / 'scratch.json'
    journal.write_bytes(content)
    monkeypatch.setattr(scratch, '_journal', journal)
    tmp = tmp_path / '.locksmith-0123456789ab.part'
    folder = tmp_path.stat()
    with scratch.tracked(tmp):
        assert scratch._read() == [[str(tmp), folder.st_dev, folder.st_ino]]
    kept = list(tmp_path.glob('scratch.json.unreadable-*'))
    assert len(kept) == 1 and kept[0].read_bytes() == content


def test_repair_pins_preview_and_keeps_both_inputs(tmp_path):
    src = tmp_path / 'data'
    src.write_bytes(os.urandom(8192))
    side = parity.create(src)
    src.write_bytes(src.read_bytes() + b'extra')
    preview = parity.check(src)
    assert preview.old_size - preview.new_size == 5
    before = src.read_bytes()
    replacement = tmp_path / 'replacement'
    replacement.write_bytes(side.read_bytes())
    os.replace(replacement, side)
    with pytest.raises(LocksmithError, match='after the preview'):
        parity.repair(src, expected=preview)
    assert src.read_bytes() == before and side.exists() and not list(tmp_path.glob('*.repaired'))


@pytest.mark.parametrize('fail', [False, True])
def test_finished_worker_releases_work_and_callbacks(fail):
    from PySide6.QtWidgets import QApplication

    from locksmith.ui.workers import Task, run_task
    app = QApplication.instance() or QApplication([])

    class Secret:
        pass

    def start(secret):
        def work(report, cancel):
            if fail:
                raise LocksmithError('expected')
            return bool(secret)
        return run_task(work, lambda _: bool(secret), lambda *args: bool(secret))
    secret = Secret()
    ref = weakref.ref(secret)
    worker = start(secret)
    del secret
    assert worker.wait(5000)
    until = time.monotonic() + 5
    while worker in Task._live and time.monotonic() < until:
        app.processEvents()
    gc.collect()
    assert worker.fn is None and not worker.callbacks and ref() is None


def test_sensitive_copy_takes_protected_path():
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication

    from locksmith.ui.widgets import SensitiveTextEdit, clear_clipboard_secret
    app = QApplication.instance() or QApplication([])
    view = SensitiveTextEdit('sample text')
    view.selectAll()
    assert not view.createMimeDataFromSelection().hasText()
    QTest.keyClick(view, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    mime = app.clipboard().mimeData()
    assert mime.text() == 'sample text' and mime.hasFormat('x-kde-passwordManagerHint')
    clear_clipboard_secret()
    assert app.clipboard().text() != 'sample text'


def test_kdf_budget_compares_actual_header_before_derivation(monkeypatch):
    from locksmith.core import kdf
    from locksmith.core.errors import CorruptedError

    class _BeyondBudget:
        def __call__(self, *args):
            pytest.fail('key derivation must not run without matching approval')

    opts = engine.EncryptOptions(password='sample', kdf='pbkdf2-sha512', preset='fast')
    original = engine.encrypt_bytes(b'data', opts)
    f = io.BytesIO(original)
    h, raw, fmt = engine._read_header(f)
    # Pure policy fault injection: a different cost on the header being unlocked.
    approved = kdf.profile(engine._info_from_header(h, raw, fmt).password_slots)
    h['slots'][0]['p'] = {'i': 10_000_000}
    monkeypatch.setattr(kdf, 'derive', _BeyondBudget())
    with pytest.raises(CorruptedError, match='budget'):
        engine._unlock(h, raw, engine.DecryptKeys(password='sample', approved_kdf=approved),
                       engine._Checker(None, None), fmt)


@pytest.mark.parametrize('limit', ['members', 'depth'])
def test_every_archive_locksmith_writes_can_be_extracted(tmp_path, monkeypatch, limit):
    """The extraction budget refuses crafted archives, never a folder Locksmith itself archived: encryption
    refuses a folder past the same limits instead of writing a file that could never be opened."""
    monkeypatch.setattr(engine, 'MAX_ARCHIVE_MEMBERS', 6 if limit == 'members' else 1000)
    monkeypatch.setattr(engine, 'MAX_ARCHIVE_DEPTH', 1000 if limit == 'members' else 3)
    opts = engine.EncryptOptions(password='pw', kdf='pbkdf2-sha512', preset='fast')
    folder = tmp_path / 'f'
    if limit == 'members':
        (folder / 'sub').mkdir(parents=True)
        for i in range(4):
            (folder / 'sub' / f'{i}.txt').write_text('x', encoding='utf-8')   # 6 members: f, f/sub and 4 files
    else:
        (folder / 'a' / 'b').mkdir(parents=True)
        (folder / 'a' / 'b' / 'c.txt').write_text('x', encoding='utf-8')     # f/a/b/c.txt: depth 3
    for strip in (False, True):
        opts.strip_metadata = strip
        enc = engine.encrypt_paths([folder], tmp_path / f'enc{strip}', opts)
        assert engine.decrypt_path(enc, tmp_path / f'dec{strip}', engine.DecryptKeys(password='pw')).complete
    deeper = folder / 'sub' / 'more.txt' if limit == 'members' else folder / 'a' / 'b' / 'd' / 'e.txt'
    deeper.parent.mkdir(parents=True, exist_ok=True)
    deeper.write_text('x', encoding='utf-8')
    for strip in (False, True):
        opts.strip_metadata = strip
        with pytest.raises(LocksmithError, match='Encrypt it in parts'):
            engine.encrypt_paths([folder], tmp_path / f'refused{strip}', opts)
        assert not list((tmp_path / f'refused{strip}').glob('*'))
