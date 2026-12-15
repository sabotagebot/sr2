"""Шифрування сирих байтів у п'яти режимах AES - для навчального порівняння.

Увага: ECB, CFB і OFB тут реалізовано ЛИШЕ для демонстрації їхніх властивостей.
Робочий модуль (engine.py) використовує GCM і CBC+HMAC. ECB не має вектора
ініціалізації і розкриває повторювані блоки (див. ecb_demo.py); CFB і OFB не
забезпечують цілісності. Жоден із цих трьох не слід застосовувати для реального
захисту даних без додаткових заходів.
"""
import os
import warnings

from cryptography.utils import CryptographyDeprecationWarning
warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)  # ECB/CFB/OFB лише для демо

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes as m
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOCK = 16


def _pad(data):
    p = padding.PKCS7(128).padder()
    return p.update(data) + p.finalize()


def _unpad(data):
    u = padding.PKCS7(128).unpadder()
    return u.update(data) + u.finalize()


def encrypt(mode: str, key: bytes, data: bytes):
    """Повертає (iv_or_nonce, ciphertext[, tag])."""
    mode = mode.lower()
    if mode == "ecb":
        enc = Cipher(algorithms.AES(key), m.ECB()).encryptor()           # noqa: S305 - навмисно, для демо
        return b"", enc.update(_pad(data)) + enc.finalize()
    if mode == "cbc":
        iv = os.urandom(BLOCK)
        enc = Cipher(algorithms.AES(key), m.CBC(iv)).encryptor()
        return iv, enc.update(_pad(data)) + enc.finalize()
    if mode == "cfb":
        iv = os.urandom(BLOCK)
        enc = Cipher(algorithms.AES(key), m.CFB(iv)).encryptor()
        return iv, enc.update(data) + enc.finalize()
    if mode == "ofb":
        iv = os.urandom(BLOCK)
        enc = Cipher(algorithms.AES(key), m.OFB(iv)).encryptor()
        return iv, enc.update(data) + enc.finalize()
    if mode == "gcm":
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, data, None)
        return nonce, ct[:-16], ct[-16:]
    raise ValueError(f"невідомий режим: {mode}")


def decrypt(mode: str, key: bytes, iv: bytes, ciphertext: bytes, tag: bytes = b""):
    mode = mode.lower()
    if mode == "ecb":
        dec = Cipher(algorithms.AES(key), m.ECB()).decryptor()           # noqa: S305
        return _unpad(dec.update(ciphertext) + dec.finalize())
    if mode == "cbc":
        dec = Cipher(algorithms.AES(key), m.CBC(iv)).decryptor()
        return _unpad(dec.update(ciphertext) + dec.finalize())
    if mode == "cfb":
        dec = Cipher(algorithms.AES(key), m.CFB(iv)).decryptor()
        return dec.update(ciphertext) + dec.finalize()
    if mode == "ofb":
        dec = Cipher(algorithms.AES(key), m.OFB(iv)).decryptor()
        return dec.update(ciphertext) + dec.finalize()
    if mode == "gcm":
        return AESGCM(key).decrypt(iv, ciphertext + tag, None)
    raise ValueError(f"невідомий режим: {mode}")


def block_stats(ciphertext: bytes) -> dict:
    """Скільки унікальних 16-байтових блоків у шифротексті - показник витоку структури."""
    blocks = [ciphertext[i:i + BLOCK] for i in range(0, len(ciphertext) - len(ciphertext) % BLOCK, BLOCK)]
    total = len(blocks)
    unique = len(set(blocks))
    return {"total": total, "unique": unique, "repeated": total - unique,
            "repeat_pct": round((total - unique) / total * 100, 1) if total else 0}
