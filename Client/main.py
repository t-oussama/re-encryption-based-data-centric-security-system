#!/usr/bin/env python3
"""Interactive client.

Usage:  python Client/main.py <username> [config.yaml]
The user's private key is read from <keysDir>/<username>/priv.key (see Client/config.yaml).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Client import Client, ClientError  # noqa: E402


def main():
    if len(sys.argv) < 2:
        sys.exit('usage: python main.py <username> [config.yaml]')
    try:
        client = Client(sys.argv[1], configPath=sys.argv[2] if len(sys.argv) > 2 else None)
    except FileNotFoundError as e:
        sys.exit(f'no key for "{sys.argv[1]}" ({e.filename}): create the user with utils/generate_keys.py')
    except ClientError as e:
        sys.exit(f'cannot reach the Trusted Authority: {e}')
    commands = {
        '1': ('Add user', lambda: client.addUser(input('Username: '), input('Permission [R,W,A]: '))),
        '2': ('Delete user', lambda: client.deleteUser(input('Username: '))),
        '3': ('List worker nodes', lambda: print('\n'.join(str(n) for n in client.getWorkerNodes()))),
        '4': ('Upload file', lambda: print('fileId:', client.uploadFile(
            input('Local path: '), input('Remote directory: '), input('Remote file name: '),
            input('Read-only users (comma separated): '), input('Read-write users (comma separated): ')))),
        '5': ('List files', lambda: [print(f"* {f['path']}{f['name']}  ({f['id']}, {f['size']} bytes)") for f in client.listFiles()]),
        '6': ('Download file', lambda: print('saved to', client.downloadFile(input('File id: ')))),
        '7': ('Grant file access', lambda: client.grantUserAccess(input('Username: '), input('File id: '), input('Permission [r,w]: '))),
        '8': ('Revoke file access', lambda: client.revokeUserAccess(input('Username: '), input('File id: '))),
    }
    while True:
        print('\n** Commands **')
        for key, (label, _) in commands.items():
            print(f'{key}. {label}')
        print('0. Exit')
        choice = input('-> ').strip()
        if choice == '0':
            return
        if choice in commands:
            try:
                commands[choice][1]()
            except ClientError as e:
                print(f'[!] {e}')


if __name__ == '__main__':
    main()
