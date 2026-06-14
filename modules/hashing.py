import time
import hashlib


ALGORITHMS = {
    "MD5":     hashlib.md5,
    "SHA-1":   hashlib.sha1,
    "SHA-256": hashlib.sha256,
    "SHA-512": hashlib.sha512,
    "SHA3-256": lambda: hashlib.new("sha3_256"),
    "SHA3-512": lambda: hashlib.new("sha3_512"),
}


def hash_text(algorithm: str, text: str) -> dict:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Algoritma tidak dikenal: {algorithm}")

    data = text.encode("utf-8")
    h = ALGORITHMS[algorithm]()

    start = time.perf_counter()
    h.update(data)
    digest = h.hexdigest()
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "algorithm": algorithm,
        "input": text,
        "input_size_bytes": len(data),
        "hash": digest,
        "hash_size_bits": len(digest) * 4,
        "time_ms": round(elapsed_ms, 4),
    }


def compare_all(text: str) -> list:
    results = []
    for algo_name in ALGORITHMS:
        result = hash_text(algo_name, text)
        results.append(result)
    return results


def verify_hash(algorithm: str, text: str, expected_hash: str) -> dict:
    result = hash_text(algorithm, text)
    match = result["hash"].lower() == expected_hash.lower()
    return {
        "algorithm": algorithm,
        "match": match,
        "computed_hash": result["hash"],
        "expected_hash": expected_hash,
    }
