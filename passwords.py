# argon2 password hashing, the settings are up here so they are easy to change

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

TIME_COST = 2
MEMORY_COST = 19456  # in kib
PARALLELISM = 1
HASH_LEN = 32
SALT_LEN = 16


def _hasher():
    return PasswordHasher(
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=HASH_LEN,
        salt_len=SALT_LEN,
    )


def hash_password(password):
    # argon2 makes a random salt for us and puts it in the hash string
    return _hasher().hash(password)


def check_password(password_hash, password):
    # True if the password matches, False for anything else
    try:
        return _hasher().verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False
