import base64
import json
import logging
import os
import threading

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

log = logging.getLogger('ta.persistence')

SNAPSHOT_VERSION = 1


class Persistence:
    """Encrypted-at-rest TA state.

    * `state.enc`  : AES-256-GCM encrypted JSON snapshot of users, worker nodes and files.
    * `wal.enc`    : append-only log of rotation start/done events, so a crash between
                     "handed a re-encryption key to a worker node" and "recorded the new
                     secret" can be reconciled at start-up (see TrustedAuthority.recover).

    Both files are keyed by a random 256-bit key stored next to them with mode 0600.
    """

    def __init__(self, state_dir):
        self.stateDir = state_dir
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        self.snapshotPath = os.path.join(state_dir, 'state.enc')
        self.walPath = os.path.join(state_dir, 'wal.enc')
        self.keyPath = os.path.join(state_dir, 'state.key')
        self._lock = threading.Lock()
        self._key = self._loadKey()

    def _loadKey(self):
        if os.path.exists(self.keyPath):
            with open(self.keyPath, 'rb') as f:
                key = f.read()
            if len(key) != 32:
                raise ValueError(f'{self.keyPath} must contain exactly 32 bytes')
            return key
        key = get_random_bytes(32)
        fd = os.open(self.keyPath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(key)
        return key

    def _seal(self, plaintext):
        nonce = get_random_bytes(12)
        cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return base64.b64encode(nonce + tag + ciphertext)

    def _open(self, record):
        raw = base64.b64decode(record)
        nonce, tag, ciphertext = raw[:12], raw[12:28], raw[28:]
        cipher = AES.new(self._key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    def _atomicWrite(self, path, data):
        tmp = f'{path}.tmp'
        with open(tmp, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    def save(self, state: dict):
        """Atomically replace the snapshot, then truncate the write-ahead log."""
        state = dict(state, version=SNAPSHOT_VERSION)
        with self._lock:
            self._atomicWrite(self.snapshotPath, self._seal(json.dumps(state).encode('utf-8')) + b'\n')
            self._atomicWrite(self.walPath, b'')

    def load(self):
        """Return the snapshot as a dict, or None when there is none."""
        with self._lock:
            if not os.path.exists(self.snapshotPath) or os.path.getsize(self.snapshotPath) == 0:
                return None
            with open(self.snapshotPath, 'rb') as f:
                record = f.read().strip()
        try:
            state = json.loads(self._open(record).decode('utf-8'))
        except Exception as e:
            raise ValueError(f'{self.snapshotPath} is corrupted or was written with another key: {e}') from None
        if state.get('version') != SNAPSHOT_VERSION:
            raise ValueError(f'unsupported state version {state.get("version")}')
        return state

    def appendWal(self, record: dict):
        """Append one event to the write-ahead log and make it durable."""
        line = self._seal(json.dumps(record).encode('utf-8'))
        with self._lock:
            with open(self.walPath, 'ab') as f:
                f.write(line + b'\n')
                f.flush()
                os.fsync(f.fileno())

    def readWal(self):
        with self._lock:
            if not os.path.exists(self.walPath):
                return []
            with open(self.walPath, 'rb') as f:
                lines = [line.strip() for line in f if line.strip()]
        return [json.loads(self._open(line).decode('utf-8')) for line in lines]
