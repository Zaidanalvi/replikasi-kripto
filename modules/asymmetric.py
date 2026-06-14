import time
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend


def generate_rsa_keypair(key_size: int = 2048):
    start = time.perf_counter()
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    elapsed_ms = (time.perf_counter() - start) * 1000

    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()
    ).decode()

    return {
        "algorithm": f"RSA-{key_size}",
        "public_key_pem": pub_pem,
        "private_key_pem": priv_pem,
        "keygen_time_ms": round(elapsed_ms, 4),
    }


def rsa_encrypt(plaintext: str, public_key_pem: str) -> dict:
    pub_key = serialization.load_pem_public_key(
        public_key_pem.encode(), backend=default_backend()
    )
    data = plaintext.encode("utf-8")

    start = time.perf_counter()
    ciphertext = pub_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "ciphertext_b64": base64.b64encode(ciphertext).decode(),
        "ciphertext_hex": ciphertext.hex(),
        "ciphertext_size_bytes": len(ciphertext),
        "time_ms": round(elapsed_ms, 4),
    }


def rsa_decrypt(ciphertext_b64: str, private_key_pem: str) -> dict:
    priv_key = serialization.load_pem_private_key(
        private_key_pem.encode(), password=None, backend=default_backend()
    )
    ciphertext = base64.b64decode(ciphertext_b64)

    start = time.perf_counter()
    plaintext = priv_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "plaintext": plaintext.decode("utf-8"),
        "time_ms": round(elapsed_ms, 4),
    }


def rsa_sign(message: str, private_key_pem: str) -> dict:
    priv_key = serialization.load_pem_private_key(
        private_key_pem.encode(), password=None, backend=default_backend()
    )
    data = message.encode("utf-8")

    start = time.perf_counter()
    signature = priv_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "algorithm": "RSA-PSS + SHA-256",
        "signature_b64": base64.b64encode(signature).decode(),
        "signature_hex": signature.hex(),
        "signature_size_bytes": len(signature),
        "time_ms": round(elapsed_ms, 4),
    }


def rsa_verify(message: str, signature_b64: str, public_key_pem: str) -> dict:
    pub_key = serialization.load_pem_public_key(
        public_key_pem.encode(), backend=default_backend()
    )
    data = message.encode("utf-8")
    signature = base64.b64decode(signature_b64)

    start = time.perf_counter()
    try:
        pub_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        valid = True
    except Exception:
        valid = False
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "valid": valid,
        "time_ms": round(elapsed_ms, 4),
    }


def generate_ecc_keypair(curve_name: str = "P-256"):
    curves = {
        "P-256": ec.SECP256R1(),
        "P-384": ec.SECP384R1(),
        "P-521": ec.SECP521R1(),
    }
    curve = curves.get(curve_name, ec.SECP256R1())

    start = time.perf_counter()
    private_key = ec.generate_private_key(curve, default_backend())
    elapsed_ms = (time.perf_counter() - start) * 1000

    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()
    ).decode()

    return {
        "algorithm": f"ECC-{curve_name}",
        "public_key_pem": pub_pem,
        "private_key_pem": priv_pem,
        "keygen_time_ms": round(elapsed_ms, 4),
    }


def ecc_sign(message: str, private_key_pem: str) -> dict:
    priv_key = serialization.load_pem_private_key(
        private_key_pem.encode(), password=None, backend=default_backend()
    )
    data = message.encode("utf-8")

    start = time.perf_counter()
    signature = priv_key.sign(data, ec.ECDSA(hashes.SHA256()))
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "algorithm": "ECDSA + SHA-256",
        "signature_b64": base64.b64encode(signature).decode(),
        "signature_hex": signature.hex(),
        "signature_size_bytes": len(signature),
        "time_ms": round(elapsed_ms, 4),
    }


def ecc_verify(message: str, signature_b64: str, public_key_pem: str) -> dict:
    pub_key = serialization.load_pem_public_key(
        public_key_pem.encode(), backend=default_backend()
    )
    data = message.encode("utf-8")
    signature = base64.b64decode(signature_b64)

    start = time.perf_counter()
    try:
        pub_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        valid = True
    except Exception:
        valid = False
    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "valid": valid,
        "time_ms": round(elapsed_ms, 4),
    }
