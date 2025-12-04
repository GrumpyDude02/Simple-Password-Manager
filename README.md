# Simple Password Manager
#### Video Demo: https://youtu.be/PwEOFZjbSvc
#### Description:
The Password Manager is a simple command-line tool designed to securely store and manage your passwords. It uses strong encryption techniques to protect your sensitive information.

**Features**

- Create a new password file with a master password.
- Prompt for the master password to access an existing file.
- Add, update, and delete password entries.
- Search for specific entries by platform and username.
- List all stored entries.

**Backup Functionality**(Only works if there is conflict when creating a new file with the same name)

The Password Manager includes a backup feature to prevent data loss in case of accidental overwriting when creating a new password file or accessing an existing one.

Before overwriting an existing file, the Password Manager will create a backup of the original file in a designated backup directory. The backup file will be timestamped with the current date and time to provide a historical record of previous versions.

**Creating a Backup**

When prompted to confirm the overwrite of an existing file, the user can choose to proceed with the backup creation. This ensures that a copy of the original data is preserved for future reference.

**Pre-requisites**
- python 3.X
- Required Python packages can be installed using pip install -r requirements.txt

**Usage**
 ```
 python password_manager.py [OPTIONS] [FILE_PATH]
 ```

- Options

    `-n, --new` : Create a new password file with a new master password.

    `-p, --prompt `: Prompt for the master password to access an existing file.


- Arguments

    `FILE_PATH` : Path to the password file (ending in '.pm').

**Examples**

- Creating a New Password File
```
python password_manager.py -n new_passwords.pm
```

- Access an Existing File

```
python password_manager.py -p existing_passwords.pm
```

**Planned Future Improvements**(Ideas that I consider adding in the future.)
- Measuring a the strength of passwords
- Generating passwords
- Add the option to backup the file after sometime
- Exporting and importing
