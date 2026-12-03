"""AES-256-GCM encryption and RSA-PSS signatures (adapted from VaultGuard
crypto_tools.py). Logic unchanged; key storage redirected to the suite data dir."""

import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from ..paths import KEYS_DIR


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password.encode())


def encrypt_file(path: str, password: str) -> str:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(password, salt)

    with open(path, "rb") as f:
        data = f.read()

    ciphertext = AESGCM(key).encrypt(nonce, data, None)

    out = path + ".enc"
    with open(out, "wb") as f:
        f.write(salt + nonce + ciphertext)
    return out


def decrypt_file(path: str, password: str) -> str:
    with open(path, "rb") as f:
        blob = f.read()

    salt = blob[:16]
    nonce = blob[16:28]
    ciphertext = blob[28:]

    key = derive_key(password, salt)
    data = AESGCM(key).decrypt(nonce, ciphertext, None)

    out = path.removesuffix(".enc") + ".dec"
    with open(out, "wb") as f:
        f.write(data)
    return out


def generate_keys(name: str, passphrase: str, keys_dir=None):
    keys_dir = keys_dir or str(KEYS_DIR)
    os.makedirs(keys_dir, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    priv_path = os.path.join(keys_dir, f"{name}_private.pem")
    pub_path = os.path.join(keys_dir, f"{name}_public.pem")

    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode()),
        ))

    with open(pub_path, "wb") as f:
        f.write(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    return priv_path, pub_path


def list_keys(keys_dir=None):
    """Pairs of key base names available in the keys directory."""
    keys_dir = keys_dir or str(KEYS_DIR)
    if not os.path.isdir(keys_dir):
        return []
    names = set()
    for fn in os.listdir(keys_dir):
        if fn.endswith("_private.pem"):
            names.add(fn[: -len("_private.pem")])
        elif fn.endswith("_public.pem"):
            names.add(fn[: -len("_public.pem")])
    return sorted(names)


PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


def sign_file(path: str, private_key_path: str, passphrase: str) -> str:
    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), passphrase.encode())
    with open(path, "rb") as f:
        data = f.read()

    signature = private_key.sign(data, PSS, hashes.SHA256())

    out = path + ".sig"
    with open(out, "wb") as f:
        f.write(signature)
    return out


def verify_file(path: str, sig_path: str, public_key_path: str) -> bool:
    with open(public_key_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    with open(path, "rb") as f:
        data = f.read()
    with open(sig_path, "rb") as f:
        signature = f.read()

    try:
        public_key.verify(signature, data, PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False
