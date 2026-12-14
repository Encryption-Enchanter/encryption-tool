#!/usr/bin/env python3
"""
AES Encryption Tool v2 — real AES-256-GCM, by Encryption Enchanter.

Version 1 of this tool was NOT AES: it XORed the message with a repeated
SHA-256(password) keystream. That is deterministic, unauthenticated, and
easy to break. Version 2 does it properly:

  * AES-256-GCM authenticated encryption (confidentiality + integrity)
  * Key derived from your password with scrypt + a random salt
  * Random nonce for every encryption, so the same text encrypts
    differently every time
  * Password read with getpass (no echo), never stored or logged
  * Wrong password or tampered ciphertext -> clear error, guaranteed

Ethical / learning note: encrypt only your own data, or data you have
permission to protect. A weak password stays weak no matter how good
the cipher is, and if you lose the password the data is gone — there
is no back door and no recovery.
"""

import argparse
import base64
import getpass
import os
import sys

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    sys.exit(
        "Missing dependency: cryptography\n"
        "Install it with:  pip install -r requirements.txt"
    )

MAGIC = b"ENC2"          # file/token format identifier
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12           # recommended nonce size for AES-GCM
KEY_LEN = 32             # 256-bit key
# scrypt work factors: n=2^15, r=8, p=1 uses ~32 MiB and takes a
# noticeable fraction of a second per guess — painful for brute force,
# fine for a human typing a password once.
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1


class DecryptionError(Exception):
    """Raised when decryption fails: wrong password or tampered data."""


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Return MAGIC + VERSION + salt + nonce + ciphertext(+tag)."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, MAGIC)
    return MAGIC + bytes([VERSION]) + salt + nonce + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    header_len = len(MAGIC) + 1 + SALT_LEN + NONCE_LEN
    if len(blob) < header_len + 16:  # 16 = GCM tag
        raise DecryptionError("Data is too short or corrupted.")
    if blob[: len(MAGIC)] != MAGIC:
        raise DecryptionError("Not an AES Encryption Tool v2 file/token.")
    if blob[len(MAGIC)] != VERSION:
        raise DecryptionError(f"Unsupported format version: {blob[len(MAGIC)]}")
    salt = blob[len(MAGIC) + 1 : len(MAGIC) + 1 + SALT_LEN]
    nonce = blob[len(MAGIC) + 1 + SALT_LEN : header_len]
    ciphertext = blob[header_len:]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
    except InvalidTag:
        raise DecryptionError(
            "Decryption failed: wrong password or the data was modified."
        ) from None


def encrypt_text(text: str, password: str) -> str:
    """Encrypt text, return a Base64 token you can paste anywhere."""
    return base64.b64encode(encrypt_bytes(text.encode("utf-8"), password)).decode()


def decrypt_text(token: str, password: str) -> str:
    try:
        blob = base64.b64decode(token.strip(), validate=True)
    except Exception:
        raise DecryptionError("Token is not valid Base64.") from None
    return decrypt_bytes(blob, password).decode("utf-8")


def ask_password(confirm: bool = False) -> str:
    password = getpass.getpass("Password: ")
    if not password:
        sys.exit("Error: password must not be empty.")
    if confirm:
        again = getpass.getpass("Confirm password: ")
        if password != again:
            sys.exit("Error: passwords do not match.")
    return password


def cmd_encrypt(args) -> int:
    if args.file:
        if not os.path.isfile(args.file):
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            return 1
        out = args.output or args.file + ".enc"
        if os.path.exists(out) and not args.force:
            print(f"Error: {out} already exists (use --force to overwrite).",
                  file=sys.stderr)
            return 1
        password = ask_password(confirm=True)
        with open(args.file, "rb") as fh:
            blob = encrypt_bytes(fh.read(), password)
        with open(out, "wb") as fh:
            fh.write(blob)
        print(f"Encrypted: {args.file} -> {out}")
        return 0
    text = args.text if args.text is not None else input("Text to encrypt: ")
    password = ask_password(confirm=True)
    print("\nEncrypted token (share this, never the password):")
    print(encrypt_text(text, password))
    return 0


def cmd_decrypt(args) -> int:
    if args.file:
        if not os.path.isfile(args.file):
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            return 1
        out = args.output or (
            args.file[:-4] if args.file.endswith(".enc") else args.file + ".dec"
        )
        if os.path.exists(out) and not args.force:
            print(f"Error: {out} already exists (use --force to overwrite).",
                  file=sys.stderr)
            return 1
        password = ask_password()
        with open(args.file, "rb") as fh:
            blob = fh.read()
        try:
            plaintext = decrypt_bytes(blob, password)
        except DecryptionError as exc:
            # No output file is created on failure.
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        with open(out, "wb") as fh:
            fh.write(plaintext)
        print(f"Decrypted: {args.file} -> {out}")
        return 0
    token = args.text if args.text is not None else input("Token to decrypt: ")
    password = ask_password()
    try:
        print("\nDecrypted text:")
        print(decrypt_text(token, password))
    except DecryptionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="encryption_tool.py",
        description="AES-256-GCM encryption for text and files, "
                    "password-derived key (scrypt).",
        epilog="Examples:\n"
               "  python encryption_tool.py encrypt \"meet me at dawn\"\n"
               "  python encryption_tool.py decrypt <token>\n"
               "  python encryption_tool.py encrypt --file secret.pdf\n"
               "  python encryption_tool.py decrypt --file secret.pdf.enc\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, func, help_text in [
        ("encrypt", cmd_encrypt, "Encrypt text or a file"),
        ("decrypt", cmd_decrypt, "Decrypt a token or a .enc file"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("text", nargs="?", default=None,
                       help="Text to encrypt, or token to decrypt "
                            "(omit to type/paste it interactively)")
        p.add_argument("-f", "--file", metavar="PATH",
                       help="Encrypt/decrypt a file instead of text")
        p.add_argument("-o", "--output", metavar="PATH",
                       help="Output file (default: <file>.enc / stripped .enc)")
        p.add_argument("--force", action="store_true",
                       help="Overwrite the output file if it exists")
        p.set_defaults(func=func)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
