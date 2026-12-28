"""Trusted Authority: users, worker nodes, file metadata and chunk-key rotation.

Security-relevant invariants (see README "Security notes"):

* Every route is authenticated with a request signature bound to method, path and body,
  and authorized against both the system role and the per-file permission lists
  (the most restrictive of the two wins).
* Handing chunk keys to a client opens an access window of at most `maxAccessWindow`
  seconds, anchored at the *first* release of the current key. When the window closes the
  chunk is re-encrypted whatever the clients did; client reports can only make the
  rotation happen earlier (policy `strict`/`lazy`), never later.
* A rotation is derived from the key that is current when it is scheduled and a chunk is
  never readable (keys or ciphertext) while it is being re-encrypted, so overlapping reads
  cannot apply a stale re-encryption key.
* A chunk write becomes visible only after the worker node confirms it; an upload that is
  refused or lost leaves the previous state intact.
* Revoking a user rotates every chunk of the file (any read releases every chunk key).
* All state is persisted encrypted, with a write-ahead log for rotations and writes that
  were in flight when the TA stopped.
"""
import logging
import os
import re
import threading
import time
import uuid

from Crypto.PublicKey import RSA

from common import auth, net
from common.ChunkMeta import ChunkMeta, FileMeta, PendingRotation, PendingWrite
from common.config import config_dir, env_or
from common.constants import CHUNK_SIZE
from common.encryption_engine.EncryptionEngine import EncryptionEngine, EncryptionMeta
from .Persistence import Persistence
from .Scheduler import DEADLINE, LAZY, RETRY, WRITE, Scheduler
from .User import User
from .WorkerNode import WorkerNode, WorkerNodeError

log = logging.getLogger('ta')

NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
CHUNK_STATES = ('created', 'read')


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def validName(name):
    return isinstance(name, str) and NAME_RE.match(name) is not None


class TrustedAuthority:
    def __init__(self, cfg):
        self.cfg = cfg
        base = config_dir(cfg)
        self.lock = threading.RLock()
        self.users = {}
        self.workerNodes = {}   # nodeId -> {id, host, port, chunkUploadPort, chunkFetchPort, url}
        self.files = {}         # fileId -> FileMeta
        self.readSessions = {}  # readId -> {user, fileId, expires}
        self._stateDirty = False
        self._roundRobin = -1

        taCfg = cfg['trusted_authority']
        authCfg = cfg.get('auth') or {}
        reCfg = taCfg['re_encryption']
        self.chunkSize = int(taCfg.get('chunkSize', CHUNK_SIZE))
        self.maxSkew = float(authCfg.get('maxClockSkew', 5))
        self.tokenTtl = float(authCfg.get('tokenTtl', 120))
        self.nonces = auth.NonceCache(2 * self.maxSkew + 60)
        self.rotateOnRead = bool((reCfg.get('triggers') or {}).get('read', True))
        self.rotateOnWrite = bool((reCfg.get('triggers') or {}).get('write', True))
        self.enrolmentToken = env_or('WN_ENROLMENT_TOKEN', (cfg.get('workerNodes') or {}).get('enrolmentToken'))
        self.persistInterval = float(taCfg.get('persistInterval', 1.0))
        self.usersDir = self._path(taCfg.get('usersDir', './authorized_users'))
        if not self.enrolmentToken:
            log.warning('no worker node enrolment token configured (workerNodes.enrolmentToken or WN_ENROLMENT_TOKEN): '
                        'worker nodes will not be able to register')

        engineCfg = taCfg['encryption_engine']
        self.engine = EncryptionEngine(engineCfg['blockSize'], engineCfg.get('logPerformance', False))
        self.privKey, self.pubKey = self._loadOrCreateKeys(self._path(taCfg.get('keyDir', './keys')))
        self.persistence = Persistence(self._path(taCfg.get('stateDir', './state')))
        self.session = net.http_session(cfg, base)
        self.scheduler = Scheduler(reCfg, self)
        self._loadState()
        self.scheduler.start()
        self._flusher = threading.Thread(target=self._flushLoop, name='state-flusher', daemon=True)
        self._flusher.start()
        self.recover()

    # ---------------------------------------------------------------- helpers
    def _path(self, p):
        return os.path.normpath(os.path.join(config_dir(self.cfg), os.path.expanduser(p)))

    @staticmethod
    def _loadOrCreateKeys(keyDir):
        os.makedirs(keyDir, mode=0o700, exist_ok=True)
        privPath, pubPath = os.path.join(keyDir, 'priv.key'), os.path.join(keyDir, 'pub.key')
        if not (os.path.exists(privPath) and os.path.exists(pubPath)):
            log.warning('TA keys not found in %s: generating a new key pair (existing tokens become invalid)', keyDir)
            key = RSA.generate(2048)
            fd = os.open(privPath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(key.export_key('PEM'))
            with open(pubPath, 'wb') as f:
                f.write(key.publickey().export_key('PEM'))
        with open(privPath) as f:
            privKey = RSA.import_key(f.read())
        return privKey, privKey.publickey()

    def _file(self, fileId):
        if not validName(fileId):
            raise ApiError(400, 'invalid file id')
        file = self.files.get(fileId)
        if file is None:
            raise ApiError(404, 'file not found')
        return file

    @staticmethod
    def _chunk(file, chunkId):
        if not validName(chunkId):
            raise ApiError(400, 'invalid chunk id')
        chunk = file.chunks.get(chunkId)
        if chunk is None:
            raise ApiError(404, 'chunk not found')
        return chunk

    def _node(self, chunk):
        node = self.workerNodes.get(chunk.workerNodeIds[0]) if chunk.workerNodeIds else None
        if node is None:
            raise WorkerNodeError(f'chunk {chunk.id} has no registered worker node')
        return node

    @staticmethod
    def _busy(chunk):
        """True while a chunk must not be read: not yet written, being written or being re-encrypted."""
        return chunk.dirty or chunk.pendingWrite is not None or chunk.encryptionMeta is None

    def _retryDelay(self):
        return max(1.0, self.scheduler.retryDelay * 10)

    # ---------------------------------------------------------------- authentication / authorization
    def authenticate(self, headers, method, path, body):
        actor = headers.get('X-Actor')
        user = self.users.get(actor)
        if user is None:
            raise ApiError(401, f'unknown user {actor!r}')
        try:
            actor, nonce = auth.verify_request_signature(user.pubKey, headers, method, path, body, self.maxSkew)
        except auth.AuthError as e:
            raise ApiError(401, str(e)) from None
        if not self.nonces.check_and_add(nonce):
            raise ApiError(403, 'request replayed')
        return user

    def authorize(self, user, fileId, operation):
        """True when `user` may read/write `fileId`: the most restrictive of the system
        role and the per-file permission lists wins."""
        file = self._file(fileId)
        if operation == 'read':
            return user.username in file.readers()
        if operation == 'write':
            return user.username in file.permissions['w'] and user.can('W')
        raise ValueError(operation)

    # ---------------------------------------------------------------- users and worker nodes
    def addUser(self, username, publicKey, permission):
        if not validName(username):
            raise ApiError(400, 'invalid user name')
        try:
            key = RSA.import_key(publicKey)
        except Exception:
            raise ApiError(400, 'public key is not a valid PEM/DER RSA key') from None
        if key.size_in_bits() < 2048:
            raise ApiError(400, 'RSA keys of at least 2048 bits are required')
        with self.lock:
            if username in self.users:
                raise ApiError(409, f'user "{username}" already exists')
            try:
                user = User(username, key, permission)
            except ValueError as e:
                raise ApiError(400, str(e)) from None
            self.users[username] = user
            self._stateDirty = True
        return user

    def delUser(self, username):
        with self.lock:
            if username not in self.users:
                raise ApiError(404, f'user "{username}" does not exist')
            del self.users[username]
            for file in self.files.values():
                file.permissions['r'] = [u for u in file.permissions['r'] if u != username]
                file.permissions['w'] = [u for u in file.permissions['w'] if u != username]
            self.readSessions = {k: v for k, v in self.readSessions.items() if v['user'] != username}
            self._stateDirty = True

    def addWorkerNode(self, info):
        for field in ('host', 'port', 'chunkUploadPort', 'chunkFetchPort'):
            if field not in info:
                raise ApiError(400, f'missing field {field}')
        try:
            record = {f: str(info[f]) for f in ('host', 'port', 'chunkUploadPort', 'chunkFetchPort')}
            int(record['port'])
            int(record['chunkUploadPort'])
            int(record['chunkFetchPort'])
        except (TypeError, ValueError):
            raise ApiError(400, 'ports must be integers') from None
        nodeId = str(info.get('nodeId') or uuid.uuid4())
        if not validName(nodeId):
            raise ApiError(400, 'invalid node id')
        with self.lock:
            self.workerNodes[nodeId] = dict(record, id=nodeId,
                                            url=f"{net.scheme(self.cfg)}://{record['host']}:{record['port']}")
            self._stateDirty = True
        return self.workerNodes[nodeId]

    def listWorkerNodes(self):
        with self.lock:
            return list(self.workerNodes.values())

    def engineConfig(self):
        return {'blockSize': self.engine.getBlockSize(), 'chunkSize': self.chunkSize}

    # ---------------------------------------------------------------- files
    def createFile(self, name, path, size, readOnlyUsers, readWriteUsers, owner):
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise ApiError(400, 'file size must be a positive integer')
        readOnlyUsers, readWriteUsers = list(readOnlyUsers or []), list(readWriteUsers or [])
        with self.lock:
            if not self.workerNodes:
                raise ApiError(503, 'no worker node is registered')
            for username in readOnlyUsers + readWriteUsers:
                if username not in self.users:
                    raise ApiError(400, f'unknown user "{username}"')
                if username in readOnlyUsers and username in readWriteUsers:
                    raise ApiError(400, f'user "{username}" cannot be both read-only and read-write')
                if username in readWriteUsers and not self.users[username].can('W'):
                    raise ApiError(400, f'user "{username}" has no system-level write permission')
            if owner.username not in readWriteUsers:
                readWriteUsers.append(owner.username)
            fileId = str(uuid.uuid4())
            nodeIds = list(self.workerNodes.keys())
            chunks = {}
            for _ in range(-(-size // self.chunkSize)):
                chunkId = str(uuid.uuid4())
                self._roundRobin = (self._roundRobin + 1) % len(nodeIds)
                chunks[chunkId] = ChunkMeta(chunkId, workerNodeIds=[nodeIds[self._roundRobin]])
            self.files[fileId] = FileMeta(name, path, size, chunks, {'r': readOnlyUsers, 'w': readWriteUsers}, owner.username)
            self._stateDirty = True
            return fileId, self.files[fileId]

    def listFiles(self, user):
        with self.lock:
            return [{'id': fileId, 'name': f.name, 'path': f.path, 'size': f.size}
                    for fileId, f in self.files.items() if user.username in f.readers()]

    def _windowClosed(self, chunk, now):
        return (self.rotateOnRead and chunk.keyReleasedAt is not None
                and now >= chunk.keyReleasedAt + self.scheduler.maxAccessWindow - 0.05)

    def isFileClean(self, fileId, user):
        """False while any chunk is being written/re-encrypted or its access window has closed."""
        with self.lock:
            file = self._file(fileId)
            if not self.authorize(user, fileId, 'read'):
                raise ApiError(403, 'you do not have permission to read this file')
            now = time.time()
            for chunk in file.chunks.values():
                if self._busy(chunk):
                    return False
                if self._windowClosed(chunk, now):
                    self._startRotation(fileId, chunk)
                    return False
            return True

    def releaseFile(self, fileId, user):
        """Hand every chunk key of a file to `user` and open (or join) the access windows."""
        with self.lock:
            file = self._file(fileId)
            if not self.authorize(user, fileId, 'read'):
                raise ApiError(403, 'you do not have permission to read this file')
            if not file.chunks:
                raise ApiError(409, 'file has no chunks')
            now = time.time()
            window = self.scheduler.maxAccessWindow
            for chunk in file.chunks.values():
                if self._busy(chunk):
                    raise ApiError(409, 'file is being updated, retry shortly')
                if self._windowClosed(chunk, now):
                    self._startRotation(fileId, chunk)
                    raise ApiError(409, 'access window closed, retry shortly')
            readId = uuid.uuid4().hex
            if self.rotateOnRead:
                for chunk in file.chunks.values():
                    if chunk.keyReleasedAt is None:
                        chunk.keyReleasedAt = now
                    chunk.releasedTo.add(readId)
                    end = chunk.keyReleasedAt + window
                    self.scheduler.schedule(fileId, chunk.id, end, DEADLINE)
                    if self.scheduler.policy == 'lazy':
                        self.scheduler.schedule(fileId, chunk.id, end, LAZY)
                expires = min(c.keyReleasedAt for c in file.chunks.values()) + window
            else:
                expires = now + window
            cutoff = now - self.maxSkew
            self.readSessions = {k: v for k, v in self.readSessions.items() if v['expires'] > cutoff}
            self.readSessions[readId] = {'user': user.username, 'fileId': fileId, 'expires': expires}
            data = file.toDict(includeSecrets=True)
            data.update(fileId=fileId, chunkSize=self.chunkSize)
            self._stateDirty = True
            return data, readId, expires

    def issueReadToken(self, fileId, user, readId, expires):
        """Token a worker node checks before serving any chunk of `fileId` to `user`."""
        return auth.issue_token(self.privKey, None, 'read', expires,
                                user=user.username, fileId=fileId, readId=readId)

    def reportRead(self, fileId, chunkId, readId, user):
        """A reader finished downloading a chunk. Advisory: it may only bring the rotation forward."""
        with self.lock:
            file = self._file(fileId)
            chunk = self._chunk(file, chunkId)
            session = self.readSessions.get(readId)
            if session is None or session['user'] != user.username or session['fileId'] != fileId:
                raise ApiError(403, 'unknown read session')
            if not self.rotateOnRead:
                return
            chunk.releasedTo.discard(readId)
            chunk.lastAccessTime, chunk.state = time.time(), 'read'
            self._stateDirty = True
            if chunk.releasedTo or self._busy(chunk) or chunk.keyReleasedAt is None:
                return
            if self.scheduler.policy == 'strict':
                self._startRotation(fileId, chunk)
            elif self.scheduler.policy == 'lazy':
                now = time.time()
                self.scheduler.schedule(fileId, chunkId, min(now + self.scheduler.lazyDelay,
                                                             chunk.keyReleasedAt + self.scheduler.maxAccessWindow), LAZY)

    def registerChunkWrite(self, fileId, chunkId, user, size, workerNodeIds, ciphertextHash, encryptionMeta):
        """Authorize one chunk write and sign the token the worker node will verify.

        The new key material is only *pending*: it is committed by confirmWrite() once the
        node holds the new content, and restored otherwise.
        """
        with self.lock:
            file = self._file(fileId)
            if not self.authorize(user, fileId, 'write'):
                raise ApiError(403, 'you do not have permission to write this file')
            chunk = self._chunk(file, chunkId)
            if chunk.dirty or chunk.pendingWrite is not None:
                raise ApiError(409, 'chunk is being updated or re-encrypted, retry shortly')
            index = list(file.chunks).index(chunkId)
            expected = min(self.chunkSize, file.size - index * self.chunkSize)
            if size != expected:
                raise ApiError(400, f'chunk {index} must hold exactly {expected} bytes')
            if not workerNodeIds or any(n not in self.workerNodes for n in workerNodeIds):
                raise ApiError(400, 'workerNodeIds must reference registered worker nodes')
            try:
                meta = EncryptionMeta.fromDict(encryptionMeta)
            except Exception:
                raise ApiError(400, 'encryptionMeta must contain base64 secret, ctr and iv') from None
            if len(meta.ctr) != self.engine.getBlockSize() or len(meta.iv) != len(meta.ctr) or not meta.secret:
                raise ApiError(400, f'ctr and iv must be {self.engine.getBlockSize()} bytes long')
            expires = time.time() + self.tokenTtl
            previous = (chunk.encryptionMeta, chunk.size, list(chunk.workerNodeIds), chunk.epoch)
            chunk.pendingWrite = PendingWrite(meta, int(size), list(workerNodeIds), chunk.epoch + 1, previous, expires)
            chunk.lastWriter, chunk.state = user.username, 'created'
            self._stateDirty = True
            # the client confirms with a 'created' report; if it never does, the write is
            # reconciled with the node when the token expires
            self.scheduler.schedule(fileId, chunkId, expires + 1.0, WRITE)
            token = auth.issue_token(self.privKey, None, 'write', expires,
                                     user=user.username, fileId=fileId, chunkId=chunkId, size=int(size),
                                     ciphertextHash=ciphertextHash, epoch=chunk.epoch + 1)
            return dict(token, epoch=chunk.epoch + 1)

    def reportWriteResult(self, fileId, chunkId, user, created):
        """The writer reports that the node accepted (`created`) or refused (`aborted`) the upload.

        Advisory only: the worker node's epoch counter decides whether the pending write is
        committed or rolled back, so a lying client can neither commit a write the node
        refused nor discard one the node holds.
        """
        with self.lock:
            file = self._file(fileId)
            chunk = self._chunk(file, chunkId)
            if chunk.lastWriter != user.username or not self.authorize(user, fileId, 'write'):
                raise ApiError(403, 'only the user that wrote this chunk can report it')
            if chunk.pendingWrite is None:
                return                      # already confirmed (or rolled back)
            self._confirmWriteAsync(fileId, chunk)
            self._stateDirty = True

    def _confirmWriteAsync(self, fileId, chunk):
        """Queue the confirmation of a pending write. The lock must be held."""
        if chunk.confirmingWrite or chunk.pendingWrite is None:
            return
        chunk.confirmingWrite, chunk.dirty, chunk.state = True, True, 're-encrypting'
        self.scheduler.cancel(fileId, chunk.id, WRITE)
        self.scheduler.submit(self._confirmWrite, fileId, chunk.id)

    def _confirmWrite(self, fileId, chunkId):
        """Ask the node which epoch it holds: commit the pending write or restore the previous state."""
        with self.lock:
            file = self.files.get(fileId)
            chunk = file.chunks.get(chunkId) if file else None
            if chunk is None or chunk.pendingWrite is None:
                return
            pending = chunk.pendingWrite
            node = self.workerNodes.get(pending.workerNodeIds[0]) if pending.workerNodeIds else None
            nodeId = pending.workerNodeIds[0] if pending.workerNodeIds else None
        try:
            if node is None:
                raise WorkerNodeError(f'worker node {nodeId!r} is not registered')
            epoch = int(WorkerNode.chunkEpoch(node, self.session, self.privKey, self.tokenTtl, fileId, chunkId)['epoch'])
        except (WorkerNodeError, KeyError, TypeError, ValueError) as e:
            log.warning('cannot confirm the write of chunk %s/%s yet: %s', fileId, chunkId, e)
            with self.lock:
                chunk.confirmingWrite, chunk.dirty = False, False
                self.scheduler.schedule(fileId, chunkId, time.time() + self._retryDelay(), WRITE)
            return
        with self.lock:
            if chunk.pendingWrite is not pending:
                return
            previousMeta, previousSize, previousNodes, previousEpoch = pending.previous
            committed = epoch == pending.epoch
            if committed:
                chunk.encryptionMeta, chunk.size = pending.meta, pending.size
                chunk.workerNodeIds, chunk.epoch = list(pending.workerNodeIds), pending.epoch
                chunk.keyReleasedAt, chunk.releasedTo = None, set()
                self.scheduler.cancel(fileId, chunkId, DEADLINE)
                self.scheduler.cancel(fileId, chunkId, LAZY)
                log.info('chunk %s/%s written (epoch %d)', fileId, chunkId, epoch)
            else:
                if epoch != previousEpoch:
                    log.error('chunk %s/%s is at epoch %d after a refused write (expected %d): keeping the previous state',
                              fileId, chunkId, epoch, previousEpoch)
                chunk.state = 'ready'
            chunk.pendingWrite, chunk.confirmingWrite, chunk.dirty = None, False, False
            self._stateDirty = True
            if committed and self.rotateOnWrite:
                self._startRotation(fileId, chunk)

    def revokeUserAccess(self, fileId, userId, user):
        with self.lock:
            file = self._file(fileId)
            if not self.authorize(user, fileId, 'write'):
                raise ApiError(403, 'you do not have permission to update this file')
            hadAccess = userId in file.readers()
            file.permissions['r'] = [u for u in file.permissions['r'] if u != userId]
            file.permissions['w'] = [u for u in file.permissions['w'] if u != userId]
            rotated = 0
            if hadAccess:
                # any read released every chunk key: rotate the whole file, now
                for chunk in file.chunks.values():
                    rotated += 1 if self._startRotation(fileId, chunk) else 0
            self._stateDirty = True
            return hadAccess, rotated

    def grantUserAccess(self, fileId, userId, permission, user):
        if permission not in ('r', 'w'):
            raise ApiError(400, "permission must be 'r' or 'w'")
        with self.lock:
            file = self._file(fileId)
            if not self.authorize(user, fileId, 'write'):
                raise ApiError(403, 'you do not have permission to update this file')
            target = self.users.get(userId)
            if target is None:
                raise ApiError(404, f'user "{userId}" does not exist')
            if permission == 'w' and not target.can('W'):
                raise ApiError(400, f'user "{userId}" has no system-level write permission')
            file.permissions['r'] = [u for u in file.permissions['r'] if u != userId]
            file.permissions['w'] = [u for u in file.permissions['w'] if u != userId]
            file.permissions[permission].append(userId)
            self._stateDirty = True

    # ---------------------------------------------------------------- rotation
    def _startRotation(self, fileId, chunk):
        """Mark a chunk as rotating and queue its re-encryption. The lock must be held.

        Returns False when there is nothing to do (busy with a write, already rotating, or not yet written).
        """
        if self._busy(chunk) or chunk.size is None:
            return False
        chunk.dirty, chunk.state = True, 're-encrypting'
        chunk.releasedTo.clear()
        chunk.keyReleasedAt = None
        self.scheduler.cancel(fileId, chunk.id, DEADLINE)
        self.scheduler.cancel(fileId, chunk.id, LAZY)
        self._stateDirty = True
        self.scheduler.submit(self._runRotation, fileId, chunk.id)
        return True

    def onTimer(self, fileId, chunkId, kind):
        with self.lock:
            file = self.files.get(fileId)
            chunk = file.chunks.get(chunkId) if file else None
            if chunk is None:
                return
            if kind == RETRY:
                if chunk.dirty and chunk.pending is not None and not chunk.confirmingWrite:
                    self.scheduler.submit(self._runRotation, fileId, chunkId)
                return
            if kind == WRITE:
                if chunk.pendingWrite is not None and not chunk.confirmingWrite:
                    self._confirmWriteAsync(fileId, chunk)
                return
            if self._busy(chunk) or chunk.keyReleasedAt is None:
                return
            end = chunk.keyReleasedAt + self.scheduler.maxAccessWindow
            if kind == DEADLINE and time.time() < end - 0.05:
                self.scheduler.schedule(fileId, chunkId, end, DEADLINE)   # fired early: re-arm
                return
            if kind == LAZY and chunk.releasedTo:
                return                                                  # a new reader extended the wait
            self._startRotation(fileId, chunk)

    def _runRotation(self, fileId, chunkId):
        """Worker-thread side of a rotation: derive the key, log ahead, call the node, commit."""
        with self.lock:
            file = self.files.get(fileId)
            chunk = file.chunks.get(chunkId) if file else None
            if chunk is None or not chunk.dirty:
                return
            pending = chunk.pending
            if pending is None:
                old = chunk.encryptionMeta
                if old is None or chunk.size is None:
                    chunk.dirty = False
                    return
                epochFrom, cipherLen, oldSecret, iv = chunk.epoch, self.engine.cipher_len(chunk.size), old.secret, old.iv
        if pending is None:
            # Derived from the key that was current when the rotation was scheduled: the
            # expensive part runs outside the lock, the result is logged before use.
            newSecret = os.urandom(32)
            rk = self.engine.getReEncryptionKey(oldSecret, newSecret, cipherLen)
            pending = PendingRotation(oldSecret, newSecret, rk, iv, epochFrom, epochFrom + 1)
            with self.lock:
                pending = chunk.pending or pending
                chunk.pending = pending
            self.persistence.appendWal({'type': 'start', 'fileId': fileId, 'chunkId': chunkId,
                                        'pending': pending.toDict()})
        try:
            node = self._node(chunk)
        except WorkerNodeError as e:
            log.error('cannot rotate chunk %s/%s: %s', fileId, chunkId, e)
            return
        for attempt in range(1, self.scheduler.retryAttempts + 1):
            try:
                WorkerNode.reEncrypt(node, self.session, self.privKey, self.tokenTtl, fileId, chunkId,
                                     pending.rk, pending.iv, pending.epochFrom, pending.epochTo)
                break
            except WorkerNodeError as e:
                log.warning('re-encryption of chunk %s/%s failed (attempt %d/%d): %s',
                            fileId, chunkId, attempt, self.scheduler.retryAttempts, e)
                if attempt == self.scheduler.retryAttempts:
                    retryIn = self._retryDelay()
                    log.error('chunk %s/%s stays locked until the rotation succeeds; retrying in %ss', fileId, chunkId, retryIn)
                    self.scheduler.schedule(fileId, chunkId, time.time() + retryIn, RETRY)
                    return
                time.sleep(self.scheduler.retryDelay * attempt)
        with self.lock:
            if chunk.pending is pending:
                self._finishRotation(chunk)
        self.persistence.appendWal({'type': 'done', 'fileId': fileId, 'chunkId': chunkId, 'epoch': pending.epochTo})

    def _finishRotation(self, chunk):
        """Commit a rotation the worker node confirmed. The lock must be held."""
        pending = chunk.pending
        # a re-encryption keeps the cipher counter (iv); only the secret changes
        chunk.encryptionMeta = EncryptionMeta(pending.newSecret, pending.iv, pending.iv)
        chunk.epoch = pending.epochTo
        chunk.pending, chunk.dirty, chunk.state = None, False, 'ready'
        self._stateDirty = True

    def recover(self):
        """After a start: re-arm access windows and reconcile writes/rotations that were in flight."""
        with self.lock:
            rotations, writes = [], []
            for fileId, file in self.files.items():
                for chunk in file.chunks.values():
                    if chunk.pending is not None:
                        chunk.dirty = True
                        rotations.append((fileId, chunk.id))
                    elif chunk.dirty:
                        chunk.dirty = False        # stale flag without a record: nothing was sent
                    if chunk.pendingWrite is not None:
                        writes.append((fileId, chunk.id))
                    if self.rotateOnRead and chunk.keyReleasedAt is not None and chunk.pending is None:
                        end = chunk.keyReleasedAt + self.scheduler.maxAccessWindow
                        self.scheduler.schedule(fileId, chunk.id, end, DEADLINE)
                        if self.scheduler.policy == 'lazy':
                            self.scheduler.schedule(fileId, chunk.id, end, LAZY)
        for fileId, chunkId in rotations:
            self.scheduler.submit(self._reconcileRotation, fileId, chunkId)
        for fileId, chunkId in writes:
            with self.lock:
                chunk = self.files[fileId].chunks[chunkId]
                self._confirmWriteAsync(fileId, chunk)

    def _reconcileRotation(self, fileId, chunkId):
        """Ask the worker node which epoch it holds and finish or re-issue the rotation."""
        for attempt in range(1, self.scheduler.retryAttempts + 1):
            with self.lock:
                file = self.files.get(fileId)
                chunk = file.chunks.get(chunkId) if file else None
                if chunk is None or chunk.pending is None:
                    return
                pending = chunk.pending
            try:
                epoch = int(WorkerNode.chunkEpoch(self._node(chunk), self.session, self.privKey, self.tokenTtl,
                                                  fileId, chunkId)['epoch'])
            except (WorkerNodeError, KeyError, TypeError, ValueError) as e:
                log.warning('cannot reconcile chunk %s/%s yet (attempt %d/%d): %s',
                            fileId, chunkId, attempt, self.scheduler.retryAttempts, e)
                time.sleep(self.scheduler.retryDelay * attempt)
                continue
            if epoch == pending.epochTo:
                with self.lock:
                    if chunk.pending is pending:
                        self._finishRotation(chunk)
                self.persistence.appendWal({'type': 'done', 'fileId': fileId, 'chunkId': chunkId, 'epoch': pending.epochTo})
            elif epoch == pending.epochFrom:
                self.scheduler.submit(self._runRotation, fileId, chunkId)   # never applied: same key, try again
            else:
                log.error('chunk %s/%s is at epoch %d (expected %d or %d): manual intervention needed',
                          fileId, chunkId, epoch, pending.epochFrom, pending.epochTo)
            return
        retryIn = self._retryDelay()
        log.error('cannot reconcile chunk %s/%s yet; it stays locked, retrying in %ss', fileId, chunkId, retryIn)
        self.scheduler.schedule(fileId, chunkId, time.time() + retryIn, RETRY)

    # ---------------------------------------------------------------- persistent state
    def _serializeState(self):
        return {
            'users': [u.toState() for u in self.users.values()],
            'workerNodes': list(self.workerNodes.values()),
            'files': [dict(file.toState(), fileId=fileId) for fileId, file in self.files.items()],
        }

    def _loadState(self):
        state = self.persistence.load()
        if state is None:
            self._seedUsers()
            return
        for u in state.get('users', []):
            user = User.fromState(u)
            self.users[user.username] = user
        for node in state.get('workerNodes', []):
            self.workerNodes[node['id']] = dict(node)
        for f in state.get('files', []):
            self.files[f['fileId']] = FileMeta.fromState(f)
        for event in self.persistence.readWal():
            file = self.files.get(event.get('fileId'))
            chunk = file.chunks.get(event.get('chunkId')) if file else None
            if chunk is None:
                continue
            if event.get('type') == 'start':
                chunk.pending = PendingRotation.fromDict(event['pending'])
                chunk.dirty = True
            elif event.get('type') == 'done' and chunk.pending is not None and chunk.pending.epochTo == event.get('epoch'):
                self._finishRotation(chunk)

    def _seedUsers(self):
        """First start without a state file: import the users created by utils/generate_keys.py."""
        usersFile = os.path.join(self.usersDir, 'users_permissions')
        if not os.path.exists(usersFile):
            return
        with open(usersFile) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                username, permission = line.split(',')
                with open(os.path.join(self.usersDir, 'keys', f'{username}.key')) as kf:
                    user = User(username, RSA.import_key(kf.read()), permission)
                self.users[username] = user
        log.info('seeded %d user(s) from %s', len(self.users), usersFile)

    def _flushLoop(self):
        while True:
            time.sleep(self.persistInterval)
            try:
                self.flush()
            except Exception:
                log.exception('could not persist the TA state')

    def flush(self):
        """Write the encrypted snapshot (and reset the write-ahead log)."""
        with self.lock:
            if not self._stateDirty:
                return
            self.persistence.save(self._serializeState())
            self._stateDirty = False

    def shutdown(self):
        try:
            self.scheduler.shutdown(wait=False)
        finally:
            try:
                self.flush()
            except Exception:
                log.exception('could not persist the TA state on shutdown')
