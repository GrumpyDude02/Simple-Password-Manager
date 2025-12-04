from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet, InvalidToken
import base64, os, json, sys, getpass, datetime


class PasswordManager:
    def __init__(self) -> None:
        self.master_password = None
        self.file_path = None
        self.password_dict = {}

    def authenticate(self, file_path, master_password):
        if not file_path.endswith(".pm"):
            return -1
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            enc_data, salt = parse(data)
            key = generate_key_from_password(master_password, salt)
            self.password_dict = json.loads(Fernet(key).decrypt(enc_data).decode("utf-8"))
            self.set_attr(master_password, file_path)
            return 0
        except InvalidToken:
            return -1
        except FileExistsError:
            return -2

    def purge(self, filepath):
        os.remove(filepath)

    def update_master_password(self):
        new_master_password = getpass.getpass("Enter new master password: ")
        while True:
            if new_master_password != "":
                break
            elif new_master_password == self.master_password:
                print("Warning the new password is the same as the old one")
                break
            else:
                print("Password should not be an empty string")
                new_master_password = getpass.getpass("Enter new master password: ")
        self.master_password = new_master_password

    def set_attr(self, master_password, file_path):
        self.master_password = master_password
        self.file_path = file_path

    def encrypt(self):
        if self.master_password == None:
            return -1
        salt = generate_salt()
        key = generate_key_from_password(self.master_password, salt)
        raw_data = json.dumps(self.password_dict).encode()
        encrypted_data = Fernet(key).encrypt(raw_data)
        with open(self.file_path, "wb") as f:
            f.write(encrypted_data + b"added_salt:" + salt)
        return 0

    def add(self):
        platform = input("Enter platform name: ")
        username = input("Enter username/email: ")
        password = getpass.getpass("Enter password: ")
        if platform in self.password_dict:
            if username in self.password_dict[platform]:
                print("Entry already exists, consider using the update option.")
                return
            self.password_dict[platform][username] = password
        else:
            self.password_dict[platform] = {username: password}

    def print_all_entries(self):
        print()
        for platform in self.password_dict.keys():
            self.print_platform_entries(platform)
            print()

    def print_entry(self, username, password, platform):
        print(f"Platform: {platform}")
        print(f"\tUsername / Email: {username}")
        print(f"\tPassword: {password}")
        print("\t-----------------------")

    def print_platform_entries(self, platform):
        print(f"Platform: {platform}\t|")
        for username, password in self.password_dict[platform].items():
            print()
            print(f"\tUsername / Email: {username}")
            print(f"\tPassword: {password}")
            print("\t-----------------------")

    def find_entry(self, platform_user_tuple: tuple[str] = None, verbose=False):
        if platform_user_tuple is None:
            platform = input("Enter platform name: ")
            username = input("Enter username: ")
        else:
            platform = platform_user_tuple[0]
            username = platform_user_tuple[1]
        if platform in self.password_dict:
            if username in self.password_dict[platform]:
                password = self.password_dict[platform][username]
                if verbose:
                    self.print_entry(username, password, platform)
                return self.password_dict[platform][username]

            if verbose:
                print("Could not find the specific entry")
                self.print_platform_entries(platform)
            return self.password_dict[platform]
        if verbose:
            print("Could find the platform")
        return None

    def update(self):
        platform = input("Enter platform name: ")
        username = input("Enter username: ")
        entry = self.find_entry((platform,username), True)
        if type(entry) == str:
            new_username = input("Enter new username: ")
            new_password = getpass.getpass("Enter new password: ")
            self.password_dict[platform][username] = new_password
            self.password_dict[platform][new_username] = self.password_dict[platform].pop(username)

    def delete(self):
        platform = input("Enter platform name: ")
        username = input("Enter username: ")
        entry = self.find_entry((platform,username), True)
        if type(entry) == str:
            self.password_dict[platform].pop(username)
            if self.password_dict[platform] == {}:
                self.password_dict.pop(platform)


# -------------------------HELPER FUNCTIONS----------------------------------
def generate_salt():
    return os.urandom(16)


def generate_key_from_password(password, salt=b"azertyuiopqsdfgh"):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        iterations=100000,
        salt=salt,
        length=32,
        backend=default_backend(),
    )
    key = kdf.derive(password.encode())
    return base64.urlsafe_b64encode(key)


def parse(data):
    data.rfind(b"salt")
    delimiter_pos = data.rfind(b"added_salt:")
    encrypted_data = data[:delimiter_pos]
    return encrypted_data, data[delimiter_pos + len(b"added_salt:") :]


def help():
    print("Usage: python password_manager.py [OPTIONS] [FILE_PATH]\n")
    print("Options:")
    print("  -n, --new          Create a new password file with a new master password.")
    print("  -p, --prompt       Prompt for the master password to access an existing file.\n")
    print("Arguments:")
    print("  FILE_PATH          Path to the password file (ending in '.pm').\n")
    return 0


def handle_error(option, file_path):
    if option not in ("-n", "--new", "-p", "--prompt"):
        print("Options:")
        print("  -n, --new          Create a new password file with a new master password.")
        print("  -p, --prompt       Prompt for the master password to access an existing file.\n")
        return 1

    if not file_path.endswith(".pm"):
        print("FILE_PATH should end with '.pm'")
        return 2

    if option in ("-p","--prompt") and not os.path.exists(file_path):
        print("The file path does not exist or incorrectly written")
        return -1
    return 0


def handle_choice(pm: PasswordManager):
    while True:
        print()
        print("(0) Clear Terminal")
        print("(1) Add Entry")
        print("(2) Update Entry")
        print("(3) Delete Entry")
        print("(4) Search for Entry")
        print("(5) List Entries")
        print("(6) Update Master Password")
        print("(7) Exit")
        print()
        try:
            choice = int(input("Choice: "))
            if choice == 7:
                pm.encrypt()
                sys.exit(0)
            try:
                if choice == 1:
                    pm.add()
                elif choice == 2:
                    pm.update()
                elif choice == 3:
                    pm.delete()
                elif choice == 4:
                    pm.find_entry(platform_user_tuple=None, verbose=True)
                elif choice == 5:
                    pm.print_all_entries()
                elif choice == 0:
                    os.system("cls") if os.name == 'nt' else os.system("clear")
                elif choice == 6:
                    pm.update_master_password()
            except (EOFError, KeyboardInterrupt):
                print("Aborting")

        except ValueError:
            pass
        except (EOFError, KeyboardInterrupt):
            pm.encrypt()
            sys.exit(0)


def make_backup(source):
    if not os.path.exists("backup"):
        os.makedirs("backup")
    time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S").replace(":", "-").replace(" ", "_")
    if os.name == "nt":
        src = source.replace("/", "\\")
        filename = src.split("\\")[-1].replace(".pm", "")
        code = os.system(f"copy {src} .\\backup\\{filename}_backup_{time}.pm")
    else:
        filename = source.split("/")[-1].replace(".pm", "")
        print(f"copy {source} ./backup/{filename}_backup_{time}.pm")
        code = os.system(f"cp {source} ./backup/{filename}_backup_{time}.pm")
    if code == 0:
        print(f"Backup created at: {os.path.realpath(f'./backup/{filename}_backup_{time}.pm')}")
    return code


def handle_new(pm: PasswordManager, file_path):
    try:
        master_password = getpass.getpass("Enter a password: ")

        while True:
            if master_password != "":
                break
            print("Password should not be an empty string")
            master_password = getpass.getpass("Enter a password: ")

        confirmation = getpass.getpass("Confirm password: ")
    except (EOFError,KeyboardInterrupt):
        print("\nAborting")
        sys.exit(1)
    while confirmation != master_password:
        confirmation = getpass.getpass("Passwords do not match: ")
    pm.set_attr(master_password, file_path)


def connect(pm: PasswordManager, file_path):
    try:
        attempts = 0
        while attempts < 3:
            master_password = getpass.getpass("Enter master password: ")
            if pm.authenticate(file_path, master_password) == -1:
                print("Invalid Password, try again")
                attempts += 1
            else:
                break
        if attempts >= 3:
            print("Too many attempts, shuting down.")
            sys.exit(1)
    except EOFError:
        sys.exit(1)


def main():
    pm = PasswordManager()

    # parsing command arguments and handling invalid output
    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        sys.exit(help())
    elif len(sys.argv) != 3:
        print("Usage: python password_manager.py [OPTIONS] [FILE_PATH]")
        sys.exit(1)
    option = sys.argv[1]
    file_path = sys.argv[2]
    if handle_error(option, file_path) != 0:
        sys.exit(-1)

    # main logic
    if option in ("-n", "--new"):
        if os.path.exists(file_path):
            print("File Already Exists.")
            while True:
                c = input("Do want to overwrite the file? (y/n): ").lower()
                if c in ("yes", "y"):
                    print("Making a backup...")
                    if make_backup(file_path) == 1:
                        print("Failed to make backup, shutting down.")
                        sys.exit(1)
                    pm.purge(file_path)
                    handle_new(pm, file_path)
                    break
                elif c in ("no", "n"):
                    connect(pm, file_path)
                    break
        else:
            handle_new(pm, file_path)
    else:
        connect(pm, file_path)

    handle_choice(pm)


if __name__ == "__main__":
    main()
