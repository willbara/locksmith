from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QApplication, QFileDialog, QVBoxLayout

from ...core import age, keys, pq, qrdecode
from ...core.errors import LocksmithError
from ...core.keys import fingerprint, tpm_available, write_secret_file
from ...core.osutil import IS_WINDOWS
from ...core.tools import open_regular, same_secret
from .. import dialogs
from ..dialogs import Sheet
from ..widgets import (
    Button,
    Card,
    Dropdown,
    Field,
    IconButton,
    LineEdit,
    Page,
    PasswordField,
    SensitiveTextEdit,
    fade_in,
    hrow,
    label,
    toast,
)
from ..workers import run_task
from .common import show_key_qr

MAX_IMAGE = 50 << 20


class _KeyRow(Card):
    def __init__(self, title, subtitle, detail):
        super().__init__(spacing=4)
        self.lay.setContentsMargins(18, 14, 12, 14)
        text = QVBoxLayout()
        text.setSpacing(3)
        t = label(title, "h2", wrap=False)
        text.addWidget(t)
        text.addWidget(label(subtitle, "mono", wrap=False))
        text.addWidget(label(detail, "caption", wrap=False))
        self.row = hrow(text, None, spacing=2)
        self.add(self.row)

    def action(self, icon, tip, fn=None):
        b = IconButton(icon, tip)
        if fn is None:
            b.setEnabled(False)   # shown greyed out, with the tooltip explaining why
        else:
            b.clicked.connect(fn)
        self.row.addWidget(b)


class KeysPage(Page):
    changed = Signal()

    def __init__(self, store):
        super().__init__("Keys", "Public-key encryption: share files with people without sharing a password.")
        self.store = store
        self.tpm = not IS_WINDOWS and tpm_available()

        how = Card()
        how.lay.setSpacing(6)
        how.add(label("How it works", "h2"))
        how.add(label(
            "1.  Create an identity. Its X25519 and ML-KEM keys are made on this device.\n"
            "2.  Send your public key to friends. It only lets people encrypt files for you.\n"
            "3.  Add their public keys as contacts, then pick them under Encrypt → Public keys.\n"
            "Only the matching private key can open the file. It stays on this device unless you back it up.\n"
            "Post-quantum identities also sign files (Tools), and their public key verifies the signatures.",
            "caption"))
        self.add(how)

        head = hrow(label("Your identities", "h2", False), None)
        imp = Button("Import", "download", "ghost")
        imp.clicked.connect(self._import)
        rest = Button("Restore", "refresh", "ghost")
        rest.clicked.connect(self._restore)
        new = Button("New identity", "plus", "primary")
        new.clicked.connect(self._new_identity)
        head.addWidget(imp)
        head.addWidget(rest)
        head.addWidget(new)
        self.add(head)
        self.ident_box = QVBoxLayout()
        self.ident_box.setSpacing(8)
        self.add(self.ident_box)

        self.lay.addSpacing(10)
        head = hrow(label("Contacts", "h2", False), None)
        add = Button("Add contact", "plus", "secondary")
        add.clicked.connect(self._add_contact)
        head.addWidget(add)
        self.add(head)
        self.contact_box = QVBoxLayout()
        self.contact_box.setSpacing(8)
        self.add(self.contact_box)
        self.finish()
        self.reload()

    def reload(self, animate_last=False):
        for box in (self.ident_box, self.contact_box):
            while box.count():
                w = box.takeAt(0).widget()
                if w:
                    w.deleteLater()
        if not self.store.identities:
            self.ident_box.addWidget(label("No identities yet. Create one to receive encrypted files.",
                                           "caption"))
        for ident in self.store.identities:
            kem = keys.kem_profile(ident.public_raw)
            created = time.strftime("%d %b %Y", time.localtime(ident.created))
            lock = "Passphrase protected" if ident.is_locked else "Not passphrase protected"
            needs_unlock = not ident.pair_checked or (ident.can_sign and ident.verify_raw is None)
            kind = ("Unverified; unlock to check key pair" if not ident.pair_checked else
                    "Post-quantum, unlock to add signing" if needs_unlock else
                    f"{kem.label}, signs" if kem else "Classical")
            sealed = "  ·  sealed to this device's TPM" if ident.is_sealed else ""
            row = _KeyRow(ident.name, fingerprint(ident.key_raw),
                          f"{kind}  ·  {lock}{sealed}  ·  created {created}")
            if IS_WINDOWS:
                row.action("chip", "TPM sealing: not available currently")
            elif self.tpm or ident.is_sealed:
                row.action("chip", "Remove TPM sealing" if ident.is_sealed else "Seal to this device's TPM",
                           lambda _=0, i=ident: self._toggle_seal(i))
            if not ident.is_post_quantum:
                row.action("shield", "Add post-quantum protection and signing (ML-KEM-768, ML-DSA-65)",
                           lambda _=0, i=ident: self._upgrade(i))
            if needs_unlock:
                row.action("fingerprint", "Unlock and check this identity's private/public pair",
                           lambda _=0, i=ident: self._remember_verify(i))
            row.action("lock", "Change the passphrase" if ident.is_locked else "Add a passphrase",
                       lambda _=0, i=ident: self._set_passphrase(i))
            if ident.pair_checked:
                row.action("copy", "Copy public key", lambda _=0, i=ident: self._copy(i.key_text))
                if kem is None or kem is pq.ML_KEM_768:
                    row.action("share", "Copy as an age recipient (for age and rage)",
                               lambda _=0, i=ident: self._copy_age(i))
                row.action("qr", "Show public key as QR", lambda _=0, i=ident: show_key_qr(i.name, i.key_raw))
            row.action("download", "Export backup", lambda _=0, i=ident: self._export(i))
            row.action("message", "Show backup words", lambda _=0, i=ident: self._backup_words(i))
            row.action("file", "Save a printable paper backup (QR code and words)",
                       lambda _=0, i=ident: self._paper_backup(i))
            row.action("scissors", "Split into Shamir shares", lambda _=0, i=ident: self._split_identity(i))
            row.action("trash", "Delete", lambda _=0, i=ident: self._delete_identity(i))
            self.ident_box.addWidget(row)
        if not self.store.contacts:
            self.contact_box.addWidget(label("No contacts yet. Ask a friend for their public key: a “locksmith…” "
                                             "key, an age key (age1…) or an SSH key.", "caption"))
        for c in self.store.contacts:
            added = time.strftime("%d %b %Y", time.localtime(c.added))
            checked = "fingerprint checked" if c.checked else "fingerprint not checked"
            row = _KeyRow(c.name, c.fingerprint, f"{c.kind}  ·  {checked}  ·  added {added}")
            if not c.checked:
                row.action("fingerprint", "Check this fingerprint with them",
                           lambda _=0, c=c: self._check_fingerprint(c))
            row.action("copy", "Copy public key", lambda _=0, c=c: self._copy(c.public))
            row.action("trash", "Remove", lambda _=0, c=c: self._delete_contact(c))
            self.contact_box.addWidget(row)
        if animate_last:
            for box in (self.ident_box, self.contact_box):
                for i in range(box.count()):
                    fade_in(box.itemAt(i).widget(), 260, delay=i * 40)
        self.changed.emit()

    def _copy(self, text):
        QApplication.clipboard().setText(text)
        toast("Public key copied", "copy")

    def _copy_age(self, ident):
        QApplication.clipboard().setText(age.recipient_text(ident.public_raw))
        toast("age recipient copied. Post-quantum ones (age1pq1…) need age 1.3 or later." if ident.is_post_quantum
              else "age recipient copied", "copy", 4000)

    def _new_identity(self):
        s = Sheet("New identity", "A key pair for receiving encrypted files.", icon="user")
        name = LineEdit("Name, e.g. “Work laptop”")
        s.add(name)
        kem = Dropdown({
            pq.ML_KEM_768.slot: "ML-KEM-768 · default and age compatible",
            pq.ML_KEM_1024.slot: "ML-KEM-1024 + ML-DSA-87 · higher strength",
        })
        s.add(Field("Post-quantum profile", kem, "The higher-strength profile requires a current Locksmith "
                    "version at both ends. Both profiles also use X25519 and Ed25519."))
        s.add(label("PASSPHRASE (RECOMMENDED)", "label"))
        pw = PasswordField("Protects the private key on this device", strength=True, generate=False)
        s.add(pw)
        again = PasswordField("Repeat passphrase", strength=False, generate=False)
        s.add(again)
        s.add_button("Cancel", None, "ghost")
        s.add_button("Create", True, "primary")
        if not s.exec():
            return
        if not same_secret(pw.text(), again.text()):
            dialogs.error("The passphrases don’t match. A typo here would lock you out of the key "
                          "for good, so nothing was created.", "Passphrases don’t match")
            return
        if not pw.text() and not self._confirm_no_passphrase():
            return
        n, p, profile = name.text(), pw.text() or None, pq.BY_SLOT[kem.value()]
        run_task(lambda r, c: self.store.generate(n, p, kem=profile),
                 lambda ident: (self.reload(True), toast(f"Created “{ident.name}”", "key")),
                 lambda m, k: dialogs.error(m), parent=self)

    @staticmethod
    def _confirm_no_passphrase() -> bool:
        return dialogs.confirm(
            "Store the key without a passphrase?",
            "Without a passphrase, the private key is saved as it is in Locksmith's key file. Any program running "
            "as you, a backup or a synced copy of that folder could then open every file sent to you. You can add "
            "a passphrase later on the Keys page.", ok="Store without one", icon="key")

    def _set_passphrase(self, ident):
        s = Sheet(("Change the passphrase of " if ident.is_locked else "Add a passphrase to ") + f"“{ident.name}”",
                  "The passphrase protects the private key stored on this device. Backups made before keep "
                  "whatever protection they had.", icon="key")
        current = None
        if ident.is_locked:
            s.add(label("CURRENT PASSPHRASE", "label"))
            current = PasswordField("Current passphrase", strength=False, generate=False)
            s.add(current)
        s.add(label("NEW PASSPHRASE", "label"))
        pw = PasswordField("New passphrase (empty: remove it)" if ident.is_locked else "New passphrase",
                           strength=True, generate=False)
        s.add(pw)
        again = PasswordField("Repeat the new passphrase", strength=False, generate=False)
        s.add(again)
        s.add_button("Cancel", None, "ghost")
        s.add_button("Save", True, "primary")
        if not s.exec():
            return
        if not same_secret(pw.text(), again.text()):
            dialogs.error("The new passphrases don’t match, so nothing was changed.", "Passphrases don’t match")
            return
        if not pw.text() and (not ident.is_locked or not self._confirm_no_passphrase()):
            return
        old, new = (current.text() or None) if current else None, pw.text() or None
        was_unprotected = ident.private is not None

        def done(i):
            self.reload(True)
            toast(f"Updated the passphrase of “{i.name}”" if new else f"Removed the passphrase of “{i.name}”", "lock")
            if new and was_unprotected:
                dialogs.info("Earlier copies aren't protected",
                             "Until now this key was stored without a passphrase. Copies made before stay that way: "
                             "backups, sync history and file-system snapshots (such as btrfs snapshots) may still "
                             "hold it. If someone may have copied one, create a new identity and ask your contacts "
                             "to use its key instead.", icon="key")

        run_task(lambda r, c: self.store.set_passphrase(ident, old, new), done, lambda m, k: dialogs.error(m),
                 parent=self)

    def _add_contact(self):
        s = Sheet("Add contact", "Paste the public key someone shared with you: a Locksmith key, or an SSH "
                  "Ed25519 or RSA key (one line of their .pub file).", icon="user")
        name = LineEdit("Name")
        key = LineEdit("locksmith…  or  ssh-ed25519 AAAA…", mono=True)
        key.add_action("paste", "Paste", lambda: key.setText(QApplication.clipboard().text().strip()))
        s.add(name)
        s.add(key)
        s.add_button("Cancel", None, "ghost")
        s.add_button("Add", True, "primary")
        if not s.exec():
            return
        try:
            raw = keys.decode_recipient(key.text())
            same = self.store.contact_with_encryption_key(raw)
            if same is not None and not same.can_verify and keys.can_verify(raw):
                # Nothing in a key shows its signing keys belong to the person whose encryption key it
                # carries, so this can't say "this is their key": it starts unchecked (audit A1).
                if not dialogs.confirm(
                        f"Add signing keys to “{same.name}”?",
                        f"This key encrypts to the key you saved as “{same.name}” and adds signing keys that claim "
                        f"to be theirs. Anyone can attach their own signing keys to someone else's key, so this "
                        f"proves nothing yet. Its new fingerprint is {fingerprint(raw)}: until you compare it with "
                        f"{same.name} and mark it as checked, signatures by it won't show as verified.",
                        ok="Add signing keys", icon="user"):
                    return
                c = self.store.update_contact_key(same, key.text())
                done = f"Updated {c.name}"
            else:
                c = self.store.add_contact(name.text(), key.text())
                done = f"Added {c.name}"
        except (LocksmithError, OSError) as e:
            dialogs.error(str(e))
            return
        self.reload(True)
        # Not asked here: right after pasting a key nobody has compared anything yet, and a question with a
        # one-click "It matches" invites a reflexive yes (audit B9). The row's fingerprint button checks it.
        toast(f"{done}. Compare its fingerprint with them, then check it with the fingerprint button.", "user", 5000)
        if c.ssh is not None:
            dialogs.info(f"Added {c.name}'s SSH key",
                         f"Files you encrypt to this key open with {c.name}'s SSH private key. Check its fingerprint "
                         f"with them: {c.fingerprint}. SSH keys are classical, so these files are not protected "
                         "against future quantum computers."
                         + (" Files with an SSH RSA recipient can't be opened by Locksmith 3.0 or earlier, even "
                            "with a password." if c.ssh.key_type == "ssh-rsa" else ""), icon="user")

    def _check_fingerprint(self, contact):
        """Mark a contact as checked once the user enters the fingerprint its owner gave them over another
        channel, and it matches. A button press alone isn't enough (audit B9)."""
        s = Sheet(f"Check {contact.name}'s fingerprint",
                  f"Ask {contact.name} for their key's fingerprint in person, by phone or over another channel you "
                  "trust, not in the message the key came in, and enter all of it here. You can also scan the QR "
                  "code of their public key. Until it matches, signatures by this key show as unverified.",
                  width=600, icon="fingerprint")
        typed = LineEdit("Their fingerprint, all of it", mono=True)
        s.add(typed)
        scan = s.add_button("Scan QR code…", None, "ghost", "qr", close=False)
        scan.clicked.connect(lambda: self._scan_image(lambda text: typed.setText(text.strip())))
        s.add_button("Cancel", None, "ghost")
        s.add_button("Check", True, "primary")
        if not s.exec():
            return
        if not contact.fingerprint_matches(typed.text()):
            dialogs.error(f"That isn't the fingerprint of the key you saved as {contact.name}. Check you have the whole "
                          "fingerprint. If it still differs, the key you saved may not be theirs: don't rely on it "
                          "until you find out why.", "Fingerprints don't match")
            return
        try:
            self.store.mark_checked(contact)
        except (LocksmithError, OSError) as e:
            dialogs.error(str(e), "Nothing was changed")
            return
        self.reload()
        toast(f"{contact.name}'s fingerprint matches. Marked as checked.", "fingerprint")

    def _export(self, ident):
        path, _ = QFileDialog.getSaveFileName(self, "Export identity backup",
                                              f"{ident.name}.locksmith-identity.json")
        if not path:
            return
        if not ident.is_locked and not dialogs.confirm(
                "Unprotected backup", "This identity has no passphrase, so the backup file contains the "
                "raw private key. Keep it somewhere safe.", ok="Export"):
            return
        if self._save_backup(ident, path):
            toast("Backup saved", "download")

    def _save_backup(self, ident, path) -> bool:
        """Export an identity, saying so when that fails: a backup the user believes in must exist."""
        try:
            self.store.export_identity(ident, Path(path))
        except (OSError, LocksmithError) as e:
            dialogs.error(str(e), "The backup was not saved")
            return False
        return True

    def _import(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import identity backup", "",
                                              "Identity backups (*.json);;All files (*)")
        if not path:
            return
        def attempt(password=None):
            def failed(message, kind):
                if kind == "WrongKeyError" and password is None:
                    secret = dialogs.prompt("Check identity backup", "Unlock the backup to verify that its private "
                                            "key matches the public key.", "Passphrase", secret=True, ok="Import")
                    if secret:
                        attempt(secret)
                else:
                    dialogs.error(message)
            run_task(lambda r, c: self.store.import_identity(Path(path), password),
                     lambda ident: (self.reload(True), toast(f"Imported “{ident.name}”", "download")),
                     failed, parent=self)
        attempt()

    # ── words and shares: the raw private key, for restoring on any device ──

    _RAW_WARNING = ("They are this identity's private key, without its passphrase or TPM sealing: anyone "
                    "who gets them can open every file sent to you. Keep them offline, and make sure "
                    "nobody can see your screen.")

    def _with_private_key(self, ident, then):
        """Unlock the identity (passphrase, TPM) off the UI thread and hand its raw key to ``then``."""
        passphrase = None
        if ident.is_locked:
            passphrase = dialogs.prompt("Identity passphrase", f"Unlock “{ident.name}” to back it up.",
                                        "Passphrase", secret=True, ok="Unlock")
            if not passphrase:
                return
        run_task(lambda r, c: ident.private_raw(passphrase), then, lambda m, k: dialogs.error(m), parent=self)

    def _backup_words(self, ident):
        if not dialogs.confirm("Show backup words?", "The words restore this identity on any device. "
                               + self._RAW_WARNING, ok="Show words", icon="key"):
            return

        def show(raw):
            words = keys.backup_words(raw)
            rows = "\n".join(" ".join(words[i:i + 6]) for i in range(0, len(words), 6))
            dialogs.text_view(f"Backup words for “{ident.name}”", rows,
                              f"{len(words)} words. Restore them under Keys → Restore.", secret=True)
        self._with_private_key(ident, show)

    def _paper_backup(self, ident):
        if not dialogs.confirm("Save a paper backup?", "Saves a one-page PDF with this identity's QR code and backup "
                               "words, to print and keep offline. " + self._RAW_WARNING + " Delete the PDF once it is "
                               "printed.", ok="Choose where", icon="key"):
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save paper backup", f"{ident.name} paper backup.pdf",
                                              "PDF documents (*.pdf)")
        if not path:
            return

        def save(raw):
            from .. import paper
            try:
                write_secret_file(Path(path),
                                  paper.render_pdf(ident.name, fingerprint(ident.key_raw), ident.created, raw))
            except OSError as e:
                dialogs.error(str(e), "The paper backup was not saved")
                return
            toast("Paper backup saved. Print it, then delete the PDF.", "download", 5000)
        self._with_private_key(ident, save)

    def _scan_qr(self, box):
        """Read a paper backup's QR code from a photo or scan into the restore box."""
        def done(text):
            if not keys.is_paper_text(text):
                dialogs.error("That QR code isn't a Locksmith paper backup.", "Not a paper backup")
                return
            box.setPlainText(text)
            toast("Paper backup read. Check the name and choose Restore.", "check")
        self._scan_image(done, "Choose a photo or scan of the paper backup")

    def _scan_image(self, then, title="Choose a photo or screenshot of the QR code"):
        """Read a QR code from an image the user picks, off the UI thread, and hand its text to ``then``."""
        path, _ = QFileDialog.getOpenFileName(self, title, "",
                                              "Images (*.png *.jpg *.jpeg *.bmp *.webp *.gif);;All files (*)")
        if not path:
            return
        from .. import paper
        try:
            with open_regular(Path(path)) as f:
                data = f.read(MAX_IMAGE + 1)
            if len(data) > MAX_IMAGE:
                raise LocksmithError("That image is too large.")
            w, h, gray = paper.gray_pixels(paper.load_image(data))
        except (LocksmithError, OSError, ValueError) as e:
            dialogs.error(str(e) if isinstance(e, LocksmithError) else "That image can't be read.")
            return
        run_task(lambda r, c: qrdecode.decode(w, h, gray), then, lambda m, k: dialogs.error(m, "No QR code found"),
                 parent=self)

    def _split_identity(self, ident):
        s = Sheet("Split into Shamir shares", "Give each share to a different person or place. Any chosen "
                  "number of them restores this identity; fewer reveal nothing.", icon="scissors")
        k = Dropdown({i: f"{i} shares" for i in range(2, 11)})
        n = Dropdown({i: f"{i} shares" for i in range(2, 16)})
        k.set_value(2)
        n.set_value(3)
        s.add(hrow(Field("Needed to restore", k), Field("Made in total", n)))
        s.add(label("Together, enough shares are the private key. " + self._RAW_WARNING, "caption"))
        s.add_button("Cancel", None, "ghost")
        s.add_button("Split", True, "primary")
        if not s.exec():
            return
        threshold, total = k.value(), n.value()
        if threshold > total:
            dialogs.error("You can't need more shares than you make.", "Not enough shares")
            return
        self._with_private_key(ident, lambda raw: dialogs.text_view(
            f"{total} shares of “{ident.name}”, any {threshold} restore it",
            "\n\n".join(keys.identity_shares(raw, threshold, total)),
            "Restore them under Keys → Restore.", secret=True))

    def _restore(self):
        s = Sheet("Restore an identity", "Type its backup words, scan its paper backup, paste enough of its Shamir "
                  "shares, or paste an age identity (AGE-SECRET-KEY-…).",
                  width=620, icon="refresh")
        name = LineEdit("Name, e.g. “Work laptop”")
        s.add(name)
        box = SensitiveTextEdit()
        box.setPlaceholderText("Backup words, or one share per line")
        box.setProperty("mono", "true")
        box.setMinimumHeight(160)
        s.add(box)
        scan = Button("Scan QR code…", "qr", "ghost")
        scan.setToolTip("Read the QR code of a paper backup from a photo or scan")
        scan.clicked.connect(lambda: self._scan_qr(box))
        s.add(hrow(scan, None))
        s.add(label("PASSPHRASE (RECOMMENDED)", "label"))
        pw = PasswordField("Protects the private key on this device", strength=True, generate=False)
        s.add(pw)
        again = PasswordField("Repeat passphrase", strength=False, generate=False)
        s.add(again)
        s.add_button("Cancel", None, "ghost")
        s.add_button("Restore", True, "primary")
        if not s.exec():
            return
        text, n, p = box.toPlainText(), name.text(), pw.text() or None
        if not same_secret(pw.text(), again.text()):
            dialogs.error("The passphrases don’t match, so nothing was restored.", "Passphrases don’t match")
            return
        if not pw.text() and not self._confirm_no_passphrase():
            return

        def work(r, c):
            if keys.is_paper_text(text):
                raw = keys.private_from_paper(text)
            elif age.is_identity_text(text):
                raw = age.parse_identity(text)
            elif "locksmithshare" in text:
                raw = keys.private_from_shares(text.split())
            else:
                raw = keys.private_from_words(text)
            return self.store.restore(n, raw, p)

        run_task(work, lambda ident: (self.reload(True), toast(f"Restored “{ident.name}”", "key")),
                 lambda m, k: dialogs.error(m, "Could not restore"), parent=self)

    def _toggle_seal(self, ident):
        if ident.is_sealed:
            if not dialogs.confirm("Remove TPM sealing?",
                                   "The key will be stored without the TPM again (any passphrase is kept).",
                                   ok="Remove sealing", icon="chip"):
                return
            job, done = (lambda r, c: self.store.unseal(ident)), "TPM sealing removed"
        else:
            if not dialogs.confirm(
                    "Seal to this device's TPM?",
                    "The private key becomes unusable if keys.json is copied to another machine, for example "
                    "from a stolen disk or a leaked backup. It also becomes unusable here if the TPM is reset "
                    "or the system reinstalled, so export a backup first. The next step asks where to save it.",
                    ok="Export backup and seal", icon="chip"):
                return
            path, _ = QFileDialog.getSaveFileName(self, "Save identity backup (keep it offline)",
                                                  f"{ident.name}.locksmith-identity.json")
            if not path or not self._save_backup(ident, path):
                return
            job, done = (lambda r, c: self.store.seal(ident)), "Sealed to this device's TPM. Backup saved."
        run_task(job, lambda _: (self.reload(), toast(done, "chip")), lambda m, k: dialogs.error(m), parent=self)

    def _remember_verify(self, ident):
        passphrase = None
        if ident.is_locked:
            passphrase = dialogs.prompt("Identity passphrase", f"Unlock “{ident.name}” to check its private/public pair.", "Passphrase", secret=True, ok="Unlock")
            if not passphrase:
                return
        run_task(lambda r, c: self.store.remember_verify(ident, passphrase),
                 lambda i: (self.reload(), toast(f"Checked the key pair for “{i.name}”.", "fingerprint")),
                 lambda m, k: dialogs.error(m), parent=self)

    def _upgrade(self, ident):
        if not dialogs.confirm(
                "Add post-quantum protection?",
                "Adds an ML-KEM-768 key to this identity, so files sent to it resist future quantum "
                "computers, and lets it sign files. Everything already encrypted to it still opens. Your "
                "public key changes: share the new one with your contacts.", ok="Upgrade", icon="shield"):
            return
        passphrase = None
        if ident.is_locked:
            passphrase = dialogs.prompt("Identity passphrase", f"Unlock “{ident.name}” to upgrade it.",
                                        "Passphrase", secret=True, ok="Upgrade")
            if not passphrase:
                return
        run_task(lambda r, c: self.store.upgrade(ident, passphrase),
                 lambda i: (self.reload(), toast(f"“{i.name}” is now post-quantum. Share its new public key.",
                                                 "shield")),
                 lambda m, k: dialogs.error(m), parent=self)

    def _delete_identity(self, ident):
        if dialogs.confirm(f"Delete “{ident.name}”?",
                           "Files encrypted to this identity can no longer be opened unless you have a "
                           "backup.", ok="Delete"):
            try:
                self.store.remove_identity(ident)
            except (LocksmithError, OSError) as e:
                dialogs.error(str(e), "Nothing was deleted")
                return
            self.reload()
            toast("Identity deleted", "trash")

    def _delete_contact(self, c):
        if dialogs.confirm(f"Remove {c.name}?", "You can add them again later.", ok="Remove"):
            try:
                self.store.remove_contact(c)
            except (LocksmithError, OSError) as e:
                dialogs.error(str(e), "Nothing was removed")
                return
            self.reload()
