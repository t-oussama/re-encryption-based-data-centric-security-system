"""Minimal scenario: user1 uploads a file shared with user2 (read-write) and user3 (read-only),
user3 downloads it and the two files are compared.

Usage:  python Client/Scenario1.py [localFilePath] [config.yaml]
The default input is data/random_text in the repository (utils/generateRandomInput.py); the
download lands in the client's downloadDir.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Client import Client  # noqa: E402


def main():
    repoRoot = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    localFilePath = sys.argv[1] if len(sys.argv) > 1 else os.path.join(repoRoot, 'data', 'random_text')
    configPath = sys.argv[2] if len(sys.argv) > 2 else None
    writer = Client('user1', 'scenario_1', configPath)
    fileId = writer.uploadFile(localFilePath, '/', 'test', 'user3', 'user1,user2')
    print('[+] File created:', fileId)

    reader = Client('user3', configPath=configPath)
    downloaded = reader.downloadFile(fileId)

    with open(localFilePath, 'rb') as a, open(downloaded, 'rb') as b:
        match = a.read() == b.read()
    print('[+] Decrypted files match' if match else '[!] Decrypted files do NOT match: scenario failed')
    os.remove(downloaded)
    sys.exit(0 if match else 1)


if __name__ == '__main__':
    main()
