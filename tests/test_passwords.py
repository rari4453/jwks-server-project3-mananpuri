import passwords


def test_hash_is_argon2_and_not_the_password():
    hashed = passwords.hash_password("hunter2")
    assert hashed.startswith("$argon2")
    assert "hunter2" not in hashed


def test_right_password_passes():
    assert passwords.check_password(passwords.hash_password("hunter2"), "hunter2")


def test_wrong_password_fails():
    assert not passwords.check_password(passwords.hash_password("hunter2"), "nope")


def test_garbage_hash_fails():
    assert not passwords.check_password("not a hash", "hunter2")
