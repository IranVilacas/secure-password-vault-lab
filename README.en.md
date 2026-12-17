# Secure Password Vault Lab

> 🇬🇧 English · [🇧🇷 Português](README.md)

A **local, educational** password vault in Python using **only the
standard library** — zero external dependencies. A study/portfolio
project demonstrating how a password manager protects data at rest:
slow key derivation, authenticated encryption, secure password
generation, and strength/reuse auditing.

> ⚠️ **Educational use only.** Do not store real passwords here. The
> cryptography is hand-built for learning purposes (see limitations
> below); for real use, prefer an audited password manager and
> established cryptographic libraries. All examples use fictional data.

## Features

- **Encrypted JSON vault file**: titles, usernames, passwords, URLs,
  notes and tags live inside a single encrypted blob — only the public
  KDF parameters are visible from outside.
- **Master password → key** via PBKDF2-HMAC-SHA256, a random 16-byte
  salt and 600,000 iterations (OWASP recommendation for PBKDF2-SHA256).
- **Key separation**: distinct encryption and authentication keys are
  derived from the master key (HMAC with different labels).
- **Authenticated encryption (encrypt-then-MAC)**: an XOR keystream from
  HMAC-SHA256(key, nonce ‖ counter) plus an HMAC tag over
  header ‖ nonce ‖ ciphertext, verified with `hmac.compare_digest`
  **before** decrypting. Tampering with any byte — including weakening
  the stored iteration count — makes opening fail with a generic error
  (wrong password and tampering are indistinguishable).
- **Password generator** using `secrets` (OS CSPRNG): configurable
  length/classes, at least one character per class, optional exclusion
  of ambiguous characters (`Il1O0`), entropy estimate.
- **Passphrases** from a Portuguese word list, with bits-per-word estimate.
- **Heuristic strength audit** (score 0–4): length, character classes,
  common passwords, sequences (`abcd`, `qwerty`), repeats and years.
- **Vault audit**: per-entry score plus detection of passwords reused
  across entries.
- **Full CLI**: `init`, `add`, `list`, `search`, `show`, `remove`,
  `generate`, `audit`, `change-master`. Master password via `getpass`
  (no terminal echo).
- **Atomic persistence** (temp file + `fsync` + `os.replace`) and
  `0600` permissions where supported.

## Quick start

Requires Python 3.10+. Nothing to install.

```bash
python -m secure_vault --vault demo.vault.json init
python -m secure_vault --vault demo.vault.json add "Example Site" \
    --username example.user --url https://example.invalid \
    --tags demo,test --generate
python -m secure_vault --vault demo.vault.json list
python -m secure_vault --vault demo.vault.json show "Example Site"
python -m secure_vault --vault demo.vault.json audit --vault-audit
python -m secure_vault generate --length 24
python -m secure_vault generate --passphrase --words 6
python examples/demo.py
```

## Tests

```bash
python -m unittest discover -s tests -v
```

47 tests cover: round-trips and tampering (ciphertext, tag, nonce,
header/KDF), wrong password, key separation, generator (classes,
ambiguous characters, uniqueness), passphrases, auditing (common
passwords, sequences, reuse), CRUD/search, master-password change with
a fresh salt, file permissions, no plaintext in the vault file, and the
full CLI flow. CI (`.github/workflows/ci.yml`) runs the suite on
Python 3.10–3.13.

## Layout

```
secure_vault/
  crypto.py     PBKDF2, key separation, encrypt-then-MAC (educational)
  vault.py      file format, entries, atomic persistence
  generator.py  password/passphrase generator using `secrets`
  strength.py   heuristic strength audit (0–4)
  cli.py        command-line interface (argparse + getpass)
  errors.py     exceptions with generic authentication messages
tests/          unittest suite (crypto, generator/strength, vault, CLI)
docs/           architecture notes and an interview guide (Portuguese)
examples/demo.py
```

## Limitations (deliberate, for learning)

- **Hand-rolled cryptography**: the HMAC-CTR + XOR + HMAC construction
  demonstrates AEAD concepts but is not audited. In production: Argon2id
  for the master password and AES-GCM/ChaCha20-Poly1305 from an audited
  library (e.g. `cryptography`) — never roll your own.
- **PBKDF2 is not memory-hard**: GPUs/ASICs accelerate it more than
  Argon2id/scrypt. The 600k iterations follow OWASP, but Argon2id is
  the modern choice.
- **No in-memory protection**: the master password and unlocked entries
  live in Python strings (immutable, no reliable zeroing). Same-user
  malware, keyloggers and memory dumps are out of the threat model.
- **No sync, backup, TOTP, autofill or sharing** — a single-file local lab.
- **Heuristic auditing**: the 0–4 score is guidance; real tools (zxcvbn)
  use far larger dictionaries and attack models.
- Forget the master password and the vault is gone. There is no
  recovery — by design, only you hold the key.

## License

MIT — see [LICENSE](LICENSE).
