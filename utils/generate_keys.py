#!/usr/bin/env python3
"""Create the TA signing key pair and the initial users. Never commit any of these files.

Usage:  python utils/generate_keys.py [--users user1:A user2:W user3:R] [--force]
                                      [--out DIR] [--no-ta]

Writes (under --out, default: the repository root)
    TA/keys/{priv,pub}.key                 TA signing keys (only when missing, or with --force)
    user_keys/<user>/{priv,pub}.key        user keys (private key mode 0600, keep it local)
    TA/authorized_users/users_permissions  initial users, imported by the TA on its first start
    TA/authorized_users/keys/<user>.key    the users' public keys

Roles: R = read, W = read + create files, A = administrator.
"""
import argparse
import os
import sys

from Crypto.PublicKey import RSA

ROLES = ('R', 'W', 'A')


def write(path, data, private=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    print('wrote', path)


def newKeyPair(directory, force):
    """Create priv.key/pub.key in `directory` unless they already exist. Returns the key."""
    private, public = os.path.join(directory, 'priv.key'), os.path.join(directory, 'pub.key')
    if not force and os.path.exists(private) and os.path.exists(public):
        with open(private, 'rb') as f:
            return RSA.import_key(f.read())
    key = RSA.generate(2048)
    write(private, key.export_key('PEM'), private=True)
    write(public, key.publickey().export_key('PEM'))
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--users', nargs='*', default=['user1:A', 'user2:W', 'user3:R'], metavar='USER:ROLE')
    parser.add_argument('--force', action='store_true', help='overwrite existing keys')
    parser.add_argument('--out', default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        help='directory with the repository layout (default: the repository root)')
    parser.add_argument('--no-ta', action='store_true', help='do not create the TA signing keys')
    args = parser.parse_args()

    if not args.no_ta:
        newKeyPair(os.path.join(args.out, 'TA', 'keys'), args.force)

    users = {}
    for entry in args.users:
        username, _, role = entry.partition(':')
        if not username or role not in ROLES:
            sys.exit(f'invalid user specification {entry!r}: expected USER:ROLE with ROLE in {ROLES}')
        key = newKeyPair(os.path.join(args.out, 'user_keys', username), args.force)
        write(os.path.join(args.out, 'TA', 'authorized_users', 'keys', f'{username}.key'), key.publickey().export_key('PEM'))
        users[username] = role

    usersFile = os.path.join(args.out, 'TA', 'authorized_users', 'users_permissions')
    if os.path.exists(usersFile):
        with open(usersFile) as f:
            for line in f:
                if line.strip():
                    username, _, role = line.strip().partition(',')
                    users.setdefault(username, role)
    write(usersFile, ''.join(f'{u},{r}\n' for u, r in sorted(users.items())).encode())
    print('\nThe TA imports these users on its first start (delete the TA state directory to start over).')


if __name__ == '__main__':
    main()
