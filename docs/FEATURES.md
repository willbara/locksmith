# Features

## Encryption

- **Ciphers:** AES-256-GCM, ChaCha20-Poly1305, AES-256-GCM-SIV, AES-256-OCB3 and AES-256-SIV. Two
  cascades are also available: AES + ChaCha20, and AES + ChaCha20 + OCB3. Each layer of a cascade has
  its own key.
- **Key derivation:** Argon2id, scrypt or PBKDF2-SHA512, with four strength presets (Fast to
  Paranoid).
- **Access:** a password, a keyfile (a second factor), public keys for one or more recipients, or a
  combination. Each of these wraps the same random file key. Thus you can change the password, the
  keyfile and the recipients later without encrypting the data again (Decrypt → Change who can open
  it). This change does not remove access from a person who could open the file before. To remove
  access, encrypt the file again.
- **Streaming:** Locksmith encrypts in chunks and compresses the chunks in parallel, with Zstandard,
  zlib, LZMA, bzip2 or an automatic choice.
- **Content:** files, folders, bundles of more than one item, and text messages. Each file can have an
  encrypted note. ASCII armor and a verify-only mode are also available.
- **Readback:** Verify saved output checks the serialized header and authenticates the payload. Encrypt and
  Decrypt keep originals and neighboring recovery files. Shredding is a separate action in Tools.

## Privacy

- **Defaults:** Padmé size padding, decoy recipient slots and padded metadata are on by default.
  Fresh desktop settings leave compression off to reduce size leakage. Saved settings keep their choice.
- **Size padding:** Padmé, a block size, or the next power of two. Padding hides the size fully only
  when compression is off ([SECURITY_MODEL.md](SECURITY_MODEL.md)).
- **Decoy slots:** decoy recipient slots hide the approximate number of recipients
  ([FORMAT.md](FORMAT.md) section 3).
- **Hidden file names:** the encrypted file gets a random name. The real name stays in the encrypted
  metadata.
- **Photo metadata:** Locksmith can remove location, camera data and dates from JPEG, PNG and WebP
  files without re-encoding the pixels. Only supported numerical colour-profile tags are preserved;
  removing a profile can change colour rendering. This does not anonymize the picture. Locksmith can also remove the file times. It also removes data that is
  after the image, for example the video of a motion photo or an HDR layer. Locksmith tells you when it
  removes such data, and it does not shred that original.
- **Folders:** folder archives never record user names or group names.
- **Text messages:** Locksmith pads text messages and does not compress them.

## Keys

- **Identities and contacts:** identities are your key pairs. Contacts are the public keys of other
  people.
- **Post-quantum:** Keys → New identity offers X25519 + ML-KEM-768 with Ed25519 + ML-DSA-65
  by default, or X25519 + ML-KEM-1024 with Ed25519 + ML-DSA-87. The latter needs Locksmith 5.2
  or later to read its keys, recipient slots and signatures. Use the default profile for age. You can upgrade an older
  classical identity to the default profile.
- **Protection:** you can protect an identity with a passphrase, or seal it to the TPM of the
  computer.
- **Backups:** you can export an identity as a backup file, as backup words, as Shamir shares, or as a
  printable paper backup. A paper backup has a QR code and the backup words. To restore it, take a photo
  of the page or scan it. Importing a protected backup asks for its passphrase, so Locksmith can check
  that the private and public keys belong together before the identity is used as "you".
- **Checked key pairs:** an identity is offered as "you" (a recipient, or proof that you can still open
  a file) only after its key pair has been checked. A passphrase-protected or TPM-sealed identity saved
  before this check existed shows as unverified until you unlock it once.
- **Sharing:** you can share a public key as text or as a QR code.
- **Recipients:** a file does not name its recipients. A signed file can include a list of its
  recipients inside the encryption ("Address it to the selected people" on the Encrypt page). This list
  is off by default. When it is on, each recipient can see if they were addressed. Each recipient can
  also find out if a person whose public key they have was a recipient.

## SSH and age

- **SSH keys:** SSH Ed25519 and RSA public keys can be recipients. The SSH private key opens the file,
  also when the key has a passphrase.
- **age keys:** you can add age keys (`age1…`, `age1pq1…`, `AGE-SECRET-KEY-…`) as contacts or restore
  them as identities.
- **age files:** Locksmith encrypts and decrypts `.age` files (age-encryption.org/v1), with the
  post-quantum recipients of age. Thus you can exchange files with age and rage. The test kit of the age
  authors checks this. age files have no size padding and no decoy recipients. Turn these off before you
  make an age file.

## Share

- Copy, email or paste an encrypted file. What is sent is a private copy, checked first: a file encrypted
  in this session must match what Encrypt wrote, byte for byte. Any other Locksmith or age file must be
  encrypted from its first byte to its last, so a cut-off armored message, or text added after the
  ciphertext, is not sent. Without the key the ciphertext itself can't be checked, and for a binary age
  file only its header and length are.
- Split a file into parts of a maximum size, and join the parts again.
- Send encrypted text messages.
- Show a password as a QR code.
- Split a password among people with Shamir secret sharing.
- Publish your public key.

## Tools

- A password and passphrase generator, and a strength test.
- Checksums, file comparison, and folder manifests (compatible with `sha256sum --tag`).
- Detached signatures (`.lsig`): sign and verify.
- Verification of minisign, SSH (`ssh-keygen -Y sign`) and OpenPGP signatures. OpenPGP verification
  uses GnuPG `.sig` or `.asc` files and one public key, with no keyring.
- Owner-private recovery files (`.lpar`). Repair confirms the input versions, size change and expected digest,
  then saves a separate `.repaired` copy without replacing either input.
- A keyfile generator and a shredder.

## Desktop

- **Integration:** Settings → Desktop integration opens `.locked` files with Locksmith. It also adds
  "Encrypt with Locksmith" to the right-click menu of GNOME Files, Dolphin, Nemo and Windows Explorer.
- **Interface:** dark, light or system theme, in monochrome.
