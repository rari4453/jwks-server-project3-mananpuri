# helper functions for the rsa keys and the aes encryption

import base64
import hashlib
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# gcm wants a 12 byte nonce
NONCE_SIZE = 12


def generate_private_key():
    # make a new 2048 bit rsa key
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def serialize_private_key(private_key):
    # turn the key into pem bytes so sqlite can store it
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def deserialize_private_key(pem_bytes):
    # turn the pem from the db back into a key
    return serialization.load_pem_private_key(bytes(pem_bytes), password=None)


def get_aes_key():
    # the secret only comes from the NOT_MY_KEY env var, it is never in the code
    secret = os.environ.get("NOT_MY_KEY")
    if not secret:
        raise RuntimeError("NOT_MY_KEY environment variable is not set")
    # sha256 so any length secret turns into a valid 32 byte aes key
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_pem(pem_bytes):
    # new random nonce every time, saved in front of the ciphertext
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(get_aes_key()).encrypt(nonce, pem_bytes, None)


def decrypt_pem(blob):
    # split the nonce back off and decrypt
    blob = bytes(blob)
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(get_aes_key()).decrypt(nonce, ciphertext, None)


def int_to_base64(value):
    # int -> base64url string for the jwk
    value_hex = format(value, "x")
    # hex needs an even length
    if len(value_hex) % 2 == 1:
        value_hex = "0" + value_hex
    encoded = base64.urlsafe_b64encode(bytes.fromhex(value_hex)).rstrip(b"=")
    return encoded.decode("utf-8")


def private_key_to_jwk(kid, private_key):
    # public part only, never the private numbers
    nums = private_key.public_key().public_numbers()
    return {
        "alg": "RS256",
        "kty": "RSA",
        "use": "sig",
        "kid": str(kid),
        "n": int_to_base64(nums.n),
        "e": int_to_base64(nums.e),
    }
