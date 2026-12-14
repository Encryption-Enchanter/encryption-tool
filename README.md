# 🔐 AES Encryption Tool v2

Real **AES-256-GCM** encryption for text and files, with the key derived
from your password using **scrypt**. Part of the Encryption Enchanter
security toolkit — built for learning, honest about its limits.

> *Hackers don't break in, they log in. So encrypt like you mean it.*

## ⚠️ What changed from v1 — and why v1 was weak

Version 1 was called "AES" but **did not use AES at all**. It XORed the
message with a repeated `SHA-256(password)` keystream. That means:

- **Deterministic:** the same message + password always produced the
  exact same ciphertext, leaking information.
- **Repeated key:** the keystream repeated every 32 bytes, so knowing a
  piece of plaintext reveals the key and exposes the rest.
- **No salt, no nonce, no authentication:** fast to brute-force on a
  GPU, and nothing detected a modified message. A wrong password was
  "detected" only by accident, when the result wasn't valid UTF-8.
- The old README claimed not even a quantum computer could read it.
  That was false. This README does not make that claim.

XOR is a fine concept to *learn* from. It is not protection. V2 fixes it.

## How v2 works

- **AES-256-GCM** (authenticated encryption): confidentiality **and**
  integrity. Wrong password or a single flipped bit in the ciphertext
  → decryption fails with a clear error. Guaranteed, not accidental.
- **scrypt key derivation** (n=2¹⁵, r=8, p=1, ~32 MiB) with a **random
  16-byte salt** per encryption, so brute-forcing passwords is slow and
  expensive, and precomputed tables are useless.
- **Random 12-byte nonce** per encryption: encrypting the same text
  twice gives two completely different tokens.
- Password is read with `getpass` (no echo on screen), confirmed when
  encrypting, and **never stored or logged**.
- File format: `ENC2` magic + version + salt + nonce + ciphertext,
  saved as `<file>.enc`. Text mode outputs a Base64 token.

## Install

```bash
pip install -r requirements.txt
```

One dependency, said honestly: [`cryptography`](https://cryptography.io),
because AES is not in Python's standard library. Rolling your own AES
would be worse than using the audited library.

## Usage

Encrypt a message (you'll be asked for a password, twice):

```bash
python encryption_tool.py encrypt "meet me at dawn"
```

```
Password:
Confirm password:

Encrypted token (share this, never the password):
RU5DMgF3q8...<base64 token>...
```

Decrypt it:

```bash
python encryption_tool.py decrypt RU5DMgF3q8...<base64 token>...
```

Encrypt / decrypt a file:

```bash
python encryption_tool.py encrypt --file secret.pdf
# -> creates secret.pdf.enc

python encryption_tool.py decrypt --file secret.pdf.enc
# -> restores secret.pdf
```

Options: `-o/--output PATH` to choose the output file, `--force` to
overwrite. A failed decryption never leaves a partial output file.
Run `python encryption_tool.py --help` for everything.

## Tests

```bash
python -m unittest -v
```

Covers text/file round-trips, unicode and empty input, wrong password
rejected, tampered ciphertext rejected, and same-text-different-token.

## Honest limits

- **A weak password stays weak.** AES-256 is strong; `password123` is
  not. Use a long passphrase.
- **Lose the password, lose the data.** There is no back door, no
  recovery, no reset. That's the point of encryption.
- This is a learning tool built on a solid library. For critical
  secrets, prefer audited, battle-tested tools such as
  [age](https://github.com/FiloSottile/age) or GPG.
- Encryption protects data at rest/in transit. It does not protect a
  compromised device, a keylogger, or a password you reuse everywhere.

## Ethical use

Encrypt only your own data, or data you have permission to protect.
This tool is for learning how modern authenticated encryption works
and for protecting your own files — nothing else.
