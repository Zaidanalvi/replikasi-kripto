import time
import os
from Crypto.Cipher import AES, DES, DES3
from Crypto.Util.Padding import pad, unpad
import base64


def _aes_encrypt(plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC)
    ct = cipher.encrypt(pad(plaintext, AES.block_size))
    return cipher.iv + ct


def _aes_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    iv, ct = ciphertext[:16], ciphertext[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size)


def _des_encrypt(plaintext: bytes, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_CBC)
    ct = cipher.encrypt(pad(plaintext, DES.block_size))
    return cipher.iv + ct


def _des_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    iv, ct = ciphertext[:8], ciphertext[8:]
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), DES.block_size)


def _3des_encrypt(plaintext: bytes, key: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_CBC)
    ct = cipher.encrypt(pad(plaintext, DES3.block_size))
    return cipher.iv + ct


def _3des_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    iv, ct = ciphertext[:8], ciphertext[8:]
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), DES3.block_size)


ALGORITHMS = {
    "AES-128": {"key_size": 16, "enc": _aes_encrypt, "dec": _aes_decrypt},
    "AES-256": {"key_size": 32, "enc": _aes_encrypt, "dec": _aes_decrypt},
    "DES":     {"key_size": 8,  "enc": _des_encrypt,  "dec": _des_decrypt},
    "3DES":    {"key_size": 24, "enc": _3des_encrypt,  "dec": _3des_decrypt},
}


def encrypt(algorithm: str, plaintext: str) -> dict:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Algoritma tidak dikenal: {algorithm}")

    algo = ALGORITHMS[algorithm]
    key = os.urandom(algo["key_size"])
    data = plaintext.encode("utf-8")

    start = time.perf_counter()
    ciphertext = algo["enc"](data, key)
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "algorithm": algorithm,
        "key_hex": key.hex(),
        "key_size_bits": algo["key_size"] * 8,
        "plaintext": plaintext,
        "ciphertext_hex": ciphertext.hex(),
        "ciphertext_b64": base64.b64encode(ciphertext).decode(),
        "ciphertext_size_bytes": len(ciphertext),
        "time_ms": round(elapsed_ms, 4),
    }


def decrypt(algorithm: str, ciphertext_hex: str, key_hex: str) -> dict:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Algoritma tidak dikenal: {algorithm}")

    algo = ALGORITHMS[algorithm]
    key = bytes.fromhex(key_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)

    start = time.perf_counter()
    plaintext = algo["dec"](ciphertext, key)
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "algorithm": algorithm,
        "plaintext": plaintext.decode("utf-8"),
        "time_ms": round(elapsed_ms, 4),
    }


def compare_all(plaintext: str) -> list:
    results = []
    for algo_name in ALGORITHMS:
        result = encrypt(algo_name, plaintext)
        results.append(result)
    return results
