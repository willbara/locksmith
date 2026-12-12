from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QMimeData, QUrl
from PySide6.QtWidgets import QApplication, QFileDialog, QGridLayout, QPlainTextEdit, QVBoxLayout

from ...core import age, engine, kdf, sharecopy, tools
from ...core.engine import DecryptKeys, EncryptOptions
from ...core.errors import LocksmithError
from ...core.keys import fingerprint, is_identity_secret
from ...core.osutil import shared_volumes_allowed
from .. import dialogs, host
from ..lock import mark_sensitive
from ..settings import settings
from ..widgets import (
    Button,
    Card,
    Dropdown,
    Field,
    LinkButton,
    Page,
    PasswordField,
    Segmented,
    SensitiveTextEdit,
    divider,
    fade_in,
    hrow,
    human_size,
    label,
    toast,
)
from ..workers import run_task
from .common import (
    confirm_kdf_cost,
    own_encryption_keys,
    reveal,
    saved_signers,
    show_key_qr,
    signature_text,
    signer_choices,
    unlock_signer,
)

PART_SIZES = {
    8 * 1000 * 1000: "8 MB (chat apps)",
    20 * 1000 * 1000: "20 MB (email)",
    100 * 1000 * 1000: "100 MB",
    500 * 1000 * 1000: "500 MB",
    2000 * 1000 * 1000: "2 GB",
}
ARMOR_LIMIT = 16 << 20


class SharePage(Page):
    def __init__(self, store):
        super().__init__("Share", "Send encrypted files, messages and secrets without exposing them.")
        self.store = store
        self.file: Path | None = None
        self._build_file_card()
        self._build_message_card()
        self._build_secret_card()
        self._build_pubkey_card()
        self.finish()

    # ── encrypted file ──

    def _build_file_card(self):
        self._handoffs = []
        card = Card("Send an encrypted file", "Sends a checked copy: a file encrypted in this session must match "
                    "what Encrypt wrote, and any other must be an encrypted file from its first byte to its last.")
        self.file_name = label("No file selected", "mono", wrap=False)
        self.file_meta = label("", "caption", wrap=False)
        choose = Button("Choose…", "file")
        choose.clicked.connect(self._choose_file)
        info = QVBoxLayout()
        info.setSpacing(2)
        info.addWidget(self.file_name)
        info.addWidget(self.file_meta)
        card.add(hrow(info, None, choose))
        grid = QGridLayout()
        grid.setSpacing(8)
        self.file_actions = [
            Button("Show in folder", "folder"),
            Button("Copy file", "copy"),
            Button("Email", "mail"),
            Button("Copy as text", "message"),
        ]
        for b, fn in zip(self.file_actions, (self._reveal, self._copy_file, self._email, self._copy_armor), strict=True):
            b.clicked.connect(fn)
        for i, b in enumerate(self.file_actions):
            grid.addWidget(b, i // 2, i % 2)
        card.add(grid)
        card.add(divider())
        self.part_size = Dropdown(PART_SIZES)
        self.split_btn = Button("Split", "scissors")
        self.split_btn.clicked.connect(self._split)
        join = Button("Join parts…", "link", "ghost")
        join.clicked.connect(self._join)
        card.add(Field("Split for size-limited uploads", hrow(self.part_size, self.split_btn, join)))
        self.add(card)
        self._update_file()

    def set_file(self, path: str):
        self.file = Path(path)
        self._update_file()

    def _update_file(self):
        ok = self.file is not None and self.file.exists()
        # The header only decides whether to offer sending (audit B6). What is sent is checked in full, on
        # the private copy that is handed off (sharecopy.snapshot).
        recorded = ok and sharecopy.known(self.file)
        encrypted = recorded or (ok and tools.is_encrypted_file(self.file))
        if ok:
            self.file_name.setText(self.file.name)
            where = f"{human_size(self.file.stat().st_size)}  ·  {self.file.parent}"
            self.file_meta.setText(where if recorded else f"{where}  ·  checked in full when sent" if encrypted else
                                   "Not encrypted, so it can't be sent from here. Encrypt it first.")
        else:
            self.file_name.setText("No file selected")
            self.file_meta.setText("Encrypt a file first, then share its saved output.")
        self.file_actions[0].setEnabled(ok)   # Show in folder
        for b in (*self.file_actions[1:], self.split_btn):
            b.setEnabled(encrypted)

    def _with_copy(self, use, retain=False):
        selected = self.file
        if not selected or not (sharecopy.known(selected) or tools.is_encrypted_file(selected)):
            dialogs.error("This file isn't a Locksmith or age file, so sending it would send its contents "
                          "unencrypted. Encrypt it first. Nothing was shared.", "Not encrypted")
            self._update_file()
            return

        def ready(result):
            folder, copy = result
            try:
                if self.file != selected:
                    return
                if retain:  # external apps may open the URI asynchronously
                    self._handoffs.append(folder)
                use(copy)
            finally:
                if folder not in self._handoffs:
                    folder.cleanup()
        run_task(lambda r, c: sharecopy.snapshot(selected, c), ready, lambda m, k: dialogs.error(m), parent=self)

    def _choose_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a saved encryption output", "",
                                              "Encrypted files (*.locked *.locked.txt *.age);;All files (*)")
        if path:
            self.set_file(path)

    def _reveal(self):
        reveal(self.file)

    def _copy_file(self):
        self._with_copy(self._copy_uri, retain=True)

    def _copy_uri(self, path):
        uri = QUrl.fromLocalFile(str(path))
        mime = QMimeData()
        mime.setUrls([uri])
        mime.setData("x-special/gnome-copied-files", f"copy\n{uri.toString()}".encode())
        QApplication.clipboard().setMimeData(mime)
        toast("File copied. Paste it into any app or folder.", "copy")

    def _email(self):
        self._with_copy(self._email_copy, retain=True)

    def _email_copy(self, path):
        try:
            attached = host.compose_email(
                f"Encrypted file: {path.name}",
                "Attached is a copy of the encrypted output.", path)
        except OSError:
            dialogs.error("No email program could be opened.")
            return
        if not attached:
            toast("Email started. Drag the highlighted file into it to attach it.", "mail", 5000)

    def _copy_armor(self):
        self._with_copy(self._armor_copy)

    def _armor_copy(self, path):
        size = path.stat().st_size
        if size > ARMOR_LIMIT:
            dialogs.error(f"Files over {human_size(ARMOR_LIMIT)} are too large to paste as text. "
                          "Send the file itself, or split it into parts.")
            return
        data = path.read_bytes()
        kind = tools.encrypted_kind(data[:64])
        if kind == 1 or age.is_armored(data[:64]):   # already text
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                dialogs.error("This file's text is damaged, so it can't be copied as text.")
                return
        else:
            text = age.armor(data) if kind == 2 else engine.armor(data)
        QApplication.clipboard().setText(text)
        toast(f"Copied {human_size(len(text))} of text. The recipient pastes it into Decrypt.", "message")

    def _split(self):
        size = self.part_size.value()
        f = self.file
        if not f or not (sharecopy.known(f) or tools.is_encrypted_file(f)):
            return
        if f.stat().st_size <= size:
            toast("The file already fits in one part", "check")
            return
        def split(r, c):
            folder, path = sharecopy.snapshot(f, c)
            with folder, shared_volumes_allowed():   # parts of an encrypted file
                return tools.split_file(path, size, out_dir=f.parent, cancel=c)
        run_task(split,
                 lambda parts: (toast(f"Split into {len(parts)} parts", "scissors"), reveal(parts[0])),
                 lambda m, k: dialogs.error(m), parent=self)

    def _join(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Choose all parts", "", "Parts (*.part*)")
        if not paths:
            return
        def join(r, c):
            with shared_volumes_allowed():   # beside its parts: nothing goes anywhere they are not already
                return tools.join_parts([Path(p) for p in paths], cancel=c)
        run_task(join,
                 lambda out: (toast(f"Joined into {out.name}", "link"), self.set_file(str(out))),
                 lambda m, k: dialogs.error(m), parent=self)

    # ── message ──

    def _build_message_card(self):
        card = Card("Secure message",
                    "Encrypt a short message into text you can paste anywhere: chat, email, notes.")
        self.msg = mark_sensitive(SensitiveTextEdit())
        self.msg.setPlaceholderText("Write a message…")
        self.msg.setFixedHeight(110)
        card.add(self.msg)
        self.msg_mode = Segmented(["Password", "Public key"])
        card.add(self.msg_mode)
        self.msg_pw = PasswordField("Password for this message", strength=True)
        card.add(self.msg_pw)
        self.msg_rcpt = Dropdown()
        self.msg_rcpt_field = Field("Recipient", self.msg_rcpt)
        self.msg_rcpt_field.setVisible(False)
        card.add(self.msg_rcpt_field)
        self.msg_mode.changed.connect(self._msg_mode)
        self.msg_sign = Dropdown()   # opt-in per message: signed messages can't be denied later
        self.msg_sign_field = Field("Sign as", self.msg_sign, "Off by default: a signed message proves you "
                                    "wrote it to anyone it's shown to.")
        card.add(self.msg_sign_field)
        enc = Button("Encrypt & copy", "lock", "primary")
        enc.clicked.connect(self._encrypt_message)
        dec = Button("Open a message…", "unlock", "secondary")
        dec.clicked.connect(self._open_message)
        card.add(hrow(enc, dec, None))
        self.msg_out = mark_sensitive(QPlainTextEdit())
        self.msg_out.setReadOnly(True)
        self.msg_out.setProperty("mono", "true")
        self.msg_out.setFixedHeight(130)
        self.msg_out.setVisible(False)
        card.add(self.msg_out)
        self.add(card)

    def _msg_mode(self, i):
        self.msg_pw.setVisible(i == 0)
        self.msg_rcpt_field.setVisible(i == 1)
        if i == 1:
            fade_in(self.msg_rcpt_field, 200)
        else:
            fade_in(self.msg_pw, 200)

    def _encrypt_message(self):
        text = self.msg.toPlainText()
        if not text.strip():
            toast("Write a message first", "alert")
            return
        # Not compressed: the ciphertext's size would follow how compressible the text is, which
        # leaks content when part of it comes from someone else (quoted replies). Padded, so the
        # size says less about the length.
        opts = EncryptOptions(suite=settings["suite"], kdf=settings["kdf"], preset=settings["preset"],
                              compression="none", padding="padme")
        if self.msg_mode.index() == 0:
            if not self.msg_pw.text():
                toast("Enter a password", "alert")
                return
            opts.password = self.msg_pw.text()
        else:
            if self.msg_rcpt.value() is None:
                toast("Add a contact on the Keys page first", "alert")
                return
            opts.recipients = [self.msg_rcpt.value()]
        signer = unlock_signer(self.store, self.msg_sign.value())
        if signer is None:
            return

        def work(r, c):
            ident, passphrase = signer
            opts.signer = ident.private_raw(passphrase) if ident else None
            # A signed message for a recipient lists them, so a copy passed on says so (audit B7).
            opts.address_to = opts.signer is not None and bool(opts.recipients)
            return engine.encrypt_bytes(text.encode(), opts)

        def done(blob):
            armored = engine.armor(blob)
            self.msg_out.setPlainText(armored)
            if not self.msg_out.isVisible():
                self.msg_out.setVisible(True)
                fade_in(self.msg_out, 260)
            QApplication.clipboard().setText(armored)
            toast("Encrypted message copied", "lock")

        run_task(work, done, lambda m, k: dialogs.error(m), parent=self)

    def _open_message(self):
        text = dialogs.text_input("Open a message", "Paste the encrypted text you received.", ok="Open")
        if not text:
            return
        try:
            blob = engine.dearmor(text)
            info = engine.inspect_bytes(blob)
        except LocksmithError as e:
            dialogs.error(str(e))
            return
        identities = self.store.unlocked_private_keys()
        password = None
        if info.password_slots and (not info.recipient_slots or not identities):
            if not confirm_kdf_cost([info]):
                return
            password = dialogs.prompt("Message password", "This message is protected by a password.",
                                      "Password", secret=True, ok="Decrypt")
            if password is None:
                return
        names = saved_signers(self.store)
        keys = DecryptKeys(password=password, identities=identities, verifiers=list(names),
                           own_keys=own_encryption_keys(self.store), approved_kdf=kdf.profile(info.password_slots))

        def done(res):
            if res.meta.get("kind") == "text":
                dialogs.text_view("Decrypted message", res.data.decode("utf-8", errors="replace"),
                                  signature_text(res.signature, names, res.intent, res.opened_with_key), mono=False, secret=True)
            else:
                dialogs.info("This is a file", "Use the Decrypt page to save files and folders.")

        def failed(msg, kind):
            if kind == "WrongKeyError":
                toast(msg, "alert")
            else:
                dialogs.error(msg)

        run_task(lambda r, c: engine.decrypt_bytes(blob, keys), done, failed, parent=self)

    # ── secrets ──

    def _build_secret_card(self):
        card = Card("Share a password",
                    "Hand a password to a phone in person, or split it so no single person can use it alone.")
        self.secret = PasswordField("Password or secret", strength=False)
        card.add(self.secret)
        qr = Button("Show QR code", "qr")
        qr.clicked.connect(self._secret_qr)
        card.add(hrow(qr, None))
        card.add(divider())
        self.k = Dropdown({i: f"{i} people" for i in range(2, 11)})
        self.n = Dropdown({i: f"{i} shares" for i in range(2, 16)})
        self.k.set_value(2)
        self.n.set_value(3)
        split = Button("Split", "scissors")
        split.clicked.connect(self._split_secret)
        combine = Button("Combine shares…", "link", "ghost")
        combine.clicked.connect(self._combine)
        card.add(Field("Shamir secret sharing: any", hrow(self.k, label("of", "caption", False), self.n, split),
                       "Each share alone reveals nothing. Any chosen number of them recovers the secret."))
        card.add(hrow(combine, None))
        self.add(card)

    def _secret_qr(self):
        if not self.secret.text():
            toast("Enter a secret first", "alert")
            return
        dialogs.qr_view("Scan to copy", self.secret.text(),
                        "Only show this to people you trust. Anyone who sees it can read the secret.",
                        secret=True)

    def _split_secret(self):
        secret, k, n = self.secret.text(), self.k.value(), self.n.value()
        if not secret:
            toast("Enter a secret first", "alert")
            return
        if k > n:
            toast("Need at least as many shares as people required", "alert")
            return
        if is_identity_secret(secret.encode()):
            # Combining would take it for an identity and never show it.
            dialogs.error("This secret has the exact shape of an identity backup, so its shares could only "
                          "be restored as one. Change it slightly and split it again.", "Can't split this")
            return
        shares = tools.shamir_split(secret.encode(), k, n)
        dialogs.text_view(f"{n} shares — any {k} recover the secret", "\n\n".join(shares),
                          "Give each person one share. Keep them separate.", secret=True)

    def _combine(self):
        text = dialogs.text_input("Combine shares", "Paste the shares, one per line.", ok="Combine", secret=True)
        if not text:
            return
        try:
            secret = tools.shamir_combine(text.split())
        except LocksmithError as e:
            dialogs.error(str(e))
            return
        if is_identity_secret(secret):
            # Never show a private key as text: it is restored, not read.
            dialogs.info("These shares hold an identity", "Restore it under Keys → Restore.", icon="key")
            return
        dialogs.text_view("Recovered secret", secret.decode("utf-8", errors="replace"), secret=True)

    # ── public key ──

    def _build_pubkey_card(self):
        card = Card("Your public key",
                    "Share this so people can encrypt files that only you can open, and verify files you sign. "
                    "It is safe to publish.")
        self.pub_ident = Dropdown()
        self.pub_ident.currentIndexChanged.connect(self._show_pub)
        card.add(self.pub_ident)
        self._pub_key = ""
        # A preview only: a locksmith3 key is over 4,000 characters. Copy and Show give all of it.
        self.pub_text = label("", "mono", wrap=False)
        card.add(self.pub_text)
        self.pub_fp = label("", "caption")
        card.add(self.pub_fp)
        self.pub_note = label("", "caption")
        card.add(self.pub_note)
        self.pub_copy = Button("Copy", "copy")
        self.pub_copy.clicked.connect(lambda: (QApplication.clipboard().setText(self._pub_key),
                                               toast("Public key copied", "copy")))
        self.pub_show = Button("Show", "eye")
        self.pub_show.clicked.connect(lambda: dialogs.text_view(
            "Your public key", self._pub_key, "Send all of it. Whoever receives it checks the fingerprint with you."))
        self.pub_qr = Button("QR code", "qr")
        self.pub_qr.clicked.connect(self._pub_qr)
        self.pub_link = LinkButton("Create an identity on the Keys page")
        card.add(hrow(self.pub_copy, self.pub_show, self.pub_qr, None))
        card.add(self.pub_link)
        self.pubkey_card = card
        self.add(card)

    def reload(self):
        verified = {i: ident.name for i, ident in enumerate(self.store.identities) if ident.pair_checked}
        self.pub_ident.set_items(verified)
        has = bool(verified)
        for w in (self.pub_ident, self.pub_text, self.pub_fp, self.pub_note, self.pub_copy, self.pub_show,
                  self.pub_qr):
            w.setVisible(has)
        self.pub_link.setVisible(not has)
        self._show_pub()
        rc = {i.public_raw: f"{i.name} (you)" for i in self.store.identities if i.pair_checked}
        rc.update({c.public_raw: c.name for c in self.store.contacts})
        self.msg_rcpt.set_items(rc)
        signers = signer_choices(self.store)
        self.msg_sign.set_items(signers)
        self.msg_sign_field.setVisible(len(signers) > 1)
        self._update_file()

    def _show_pub(self):
        i = self.pub_ident.value()
        if i is None or i >= len(self.store.identities):
            return
        ident = self.store.identities[i]
        self._pub_key = ident.key_text
        self.pub_text.setText(self._pub_key if len(self._pub_key) <= 80 else
                              f"{self._pub_key[:48]}…{self._pub_key[-16:]}")
        self.pub_fp.setText(f"Fingerprint  {fingerprint(ident.key_raw)}")
        note = ("Unlock this identity once on the Keys page to add its signing keys." if ident.can_sign
                and ident.verify_raw is None else "" if ident.can_sign else
                "A classical key: it can't sign. Upgrade it on the Keys page for post-quantum protection and signing.")
        self.pub_note.setText(note)
        self.pub_note.setVisible(bool(note))

    def _pub_qr(self):
        i = self.pub_ident.value()
        if i is not None and i < len(self.store.identities):
            ident = self.store.identities[i]
            show_key_qr("Your public key", ident.key_raw)
