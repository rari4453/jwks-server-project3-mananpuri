import pytest

import keys


def test_encrypt_and_decrypt_round_trip():
    assert keys.decrypt_pem(keys.encrypt_pem(b"hello")) == b"hello"


def test_same_input_gives_different_ciphertext():
    # random nonce every time
    assert keys.encrypt_pem(b"hello") != keys.encrypt_pem(b"hello")


def test_ciphertext_hides_the_pem():
    pem = keys.serialize_private_key(keys.generate_private_key())
    assert b"PRIVATE KEY" not in keys.encrypt_pem(pem)


def test_missing_secret_raises(monkeypatch):
    monkeypatch.delenv("NOT_MY_KEY")
    with pytest.raises(RuntimeError):
        keys.get_aes_key()


def test_wrong_secret_cant_decrypt(monkeypatch):
    blob = keys.encrypt_pem(b"hello")
    monkeypatch.setenv("NOT_MY_KEY", "some-other-secret")
    with pytest.raises(Exception):
        keys.decrypt_pem(blob)


def test_pem_round_trip():
    key = keys.generate_private_key()
    again = keys.deserialize_private_key(keys.serialize_private_key(key))
    assert again.private_numbers() == key.private_numbers()


def test_int_to_base64_pads_odd_hex():
    # 0x123 has an odd number of hex digits
    assert keys.int_to_base64(0x123) == "ASM"


def test_jwk_has_no_private_parts():
    jwk = keys.private_key_to_jwk(7, keys.generate_private_key())
    assert jwk["kid"] == "7"
    assert jwk["kty"] == "RSA"
    assert "d" not in jwk and "p" not in jwk and "q" not in jwk
