#!/usr/bin/env python3
"""Tests for AES Encryption Tool v2. Run: python -m unittest -v"""

import os
import tempfile
import unittest

from encryption_tool import (
    DecryptionError,
    decrypt_bytes,
    decrypt_text,
    encrypt_bytes,
    encrypt_text,
)

PASSWORD = "correct horse battery staple"


class TestText(unittest.TestCase):
    def test_round_trip(self):
        token = encrypt_text("meet me at dawn", PASSWORD)
        self.assertEqual(decrypt_text(token, PASSWORD), "meet me at dawn")

    def test_unicode_and_empty(self):
        for text in ["", "parolă cu diacritice 🐺 șțăîâ", "line1\nline2"]:
            token = encrypt_text(text, PASSWORD)
            self.assertEqual(decrypt_text(token, PASSWORD), text)

    def test_same_text_encrypts_differently(self):
        a = encrypt_text("same message", PASSWORD)
        b = encrypt_text("same message", PASSWORD)
        self.assertNotEqual(a, b)  # random salt + nonce

    def test_wrong_password_rejected(self):
        token = encrypt_text("secret", PASSWORD)
        with self.assertRaises(DecryptionError):
            decrypt_text(token, "wrong password")

    def test_tampered_token_rejected(self):
        import base64

        blob = bytearray(base64.b64decode(encrypt_text("secret", PASSWORD)))
        blob[-1] ^= 0x01  # flip one bit in the ciphertext/tag
        tampered = base64.b64encode(bytes(blob)).decode()
        with self.assertRaises(DecryptionError):
            decrypt_text(tampered, PASSWORD)

    def test_garbage_token_rejected(self):
        with self.assertRaises(DecryptionError):
            decrypt_text("not!base64!", PASSWORD)
        with self.assertRaises(DecryptionError):
            decrypt_text("aGVsbG8=", PASSWORD)  # valid b64, wrong format


class TestBytesAndFiles(unittest.TestCase):
    def test_file_round_trip(self):
        data = os.urandom(100_000)
        blob = encrypt_bytes(data, PASSWORD)
        self.assertTrue(blob.startswith(b"ENC2"))
        self.assertEqual(decrypt_bytes(blob, PASSWORD), data)

    def test_empty_file(self):
        blob = encrypt_bytes(b"", PASSWORD)
        self.assertEqual(decrypt_bytes(blob, PASSWORD), b"")

    def test_wrong_password_and_tamper_rejected(self):
        blob = encrypt_bytes(b"top secret", PASSWORD)
        with self.assertRaises(DecryptionError):
            decrypt_bytes(blob, "nope")
        bad = bytearray(blob)
        bad[10] ^= 0xFF  # flip a salt byte
        with self.assertRaises(DecryptionError):
            decrypt_bytes(bytes(bad), PASSWORD)

    def test_cli_file_round_trip_no_partial_output(self):
        import subprocess
        import sys

        script = os.path.join(os.path.dirname(__file__), "encryption_tool.py")
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "secret.txt")
            with open(src, "wb") as fh:
                fh.write(b"file contents here")
            # Feed password + confirmation via stdin is not possible with
            # getpass on a TTY, but getpass falls back to stdin when
            # there is no terminal.
            enc = subprocess.run(
                [sys.executable, script, "encrypt", "--file", src],
                input="pw12345\npw12345\n", capture_output=True, text=True,
            )
            self.assertEqual(enc.returncode, 0, enc.stderr)
            self.assertTrue(os.path.exists(src + ".enc"))

            os.remove(src)
            bad = subprocess.run(
                [sys.executable, script, "decrypt", "--file", src + ".enc"],
                input="wrong\n", capture_output=True, text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(os.path.exists(src),
                             "failed decrypt must not leave an output file")

            ok = subprocess.run(
                [sys.executable, script, "decrypt", "--file", src + ".enc"],
                input="pw12345\n", capture_output=True, text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            with open(src, "rb") as fh:
                self.assertEqual(fh.read(), b"file contents here")


if __name__ == "__main__":
    unittest.main()
