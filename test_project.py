from project import PasswordManager,generate_key_from_password,handle_error

def test_authenticate():
    pm = PasswordManager()
    assert pm.authenticate("this_file_should_not_exist","password") == -1


def test_encrypt():
    pm = PasswordManager()
    assert pm.encrypt() == -1

def test_generate_key():
    assert type(generate_key_from_password("test")) == bytes


def test_commands():
    assert handle_error("-a","test") == 1
    assert handle_error("-n","test") == 2
    assert handle_error("-p","test.pm") == -1
