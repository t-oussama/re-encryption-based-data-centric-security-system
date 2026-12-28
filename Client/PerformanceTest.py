"""Benchmark: create a user, upload, download, revoke the new user's access, verify.

Usage:  python Client/PerformanceTest.py [logDir] [fileSize ...]      (default sizes: 5MB 500MB 1GB)
Input files are ../data/random_text_<size> (see utils/generateRandomInput.py). Logs go to
<logDir>/performance_test_<size>.log (or the default Client/logs directory).

Run every configuration several times and report the median and spread, not a single run.
"""
import os
import sys
import traceback
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Client import Client  # noqa: E402


def sequence(fileSize, logDir):
    client = Client('user1', f'{logDir}/performance_test_{fileSize}' if logDir else f'performance_test_{fileSize}')
    newUserName = f'bench_{uuid.uuid4().hex[:8]}'
    client.addUser(newUserName, 'A')
    try:
        localFilePath = os.path.join('..', 'data', f'random_text_{fileSize}')
        fileId = client.uploadFile(localFilePath, '/', f'test_{fileSize}', 'user3', f'user1,user2,{newUserName}')
        downloaded = client.downloadFile(fileId)
        with open(localFilePath, 'rb') as a, open(downloaded, 'rb') as b:
            match = a.read() == b.read()
        os.remove(downloaded)
        client.revokeUserAccess(newUserName, fileId)
        return match
    finally:
        client.deleteUser(newUserName)


if __name__ == '__main__':
    logDir = sys.argv[1] if len(sys.argv) > 1 else ''
    fileSizes = sys.argv[2:] or ['5MB', '500MB', '1GB']
    failed = False
    for fileSize in fileSizes:
        print(f'[i] File size: {fileSize}')
        try:
            match = sequence(fileSize, logDir)
            print('[+] Scenario successful' if match else '[!] Decrypted files do not match')
            failed = failed or not match
        except Exception:
            failed = True
            traceback.print_exc()
    sys.exit(1 if failed else 0)
