"""Client library: uploads, downloads and user/permission management on behalf of one user.

Every TA request is signed by the user's private key over (actor, timestamp, nonce,
method, path, body), so a captured request cannot be replayed or reused for another call.
"""
import base64
import hashlib
import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(BASE_DIR))
sys.path.insert(0, BASE_DIR)

import requests  # noqa: E402
from Crypto.PublicKey import RSA  # noqa: E402

from common import auth, net  # noqa: E402
from common.config import config_dir, load_config  # noqa: E402
from common.encryption_engine.EncryptionEngine import EncryptionEngine, EncryptionMeta  # noqa: E402
from Logger import Logger  # noqa: E402

log = logging.getLogger('client')


class ClientError(Exception):
    def __init__(self, status, message):
        super().__init__(f'{status}: {message}')
        self.status = status
        self.message = message


class ChunkRotatedError(ClientError):
    """The chunk was re-encrypted while it was being read: read the file again."""


class TokenExpiredError(ClientError):
    """The read token expired mid-file (the access window closed): read the file again."""


class Client:
    def __init__(self, username, logId=None, configPath=None):
        self.username = username
        self.cfg = load_config(configPath or os.path.join(BASE_DIR, 'config.yaml'))
        base = config_dir(self.cfg)
        self.keysDir = os.path.normpath(os.path.join(base, os.path.expanduser(self.cfg.get('keysDir', '../user_keys'))))
        self.privKey = auth.load_key(os.path.join(self.keysDir, username, 'priv.key'))
        self.session = net.http_session(self.cfg, base)
        self.tls = net.client_tls_context(self.cfg, base)
        self.taUrl = f"{net.scheme(self.cfg)}://{self.cfg['TA']['host']}:{self.cfg['TA']['port']}"
        self.maxWorkers = max(1, int(self.cfg.get('maxWorkers', 8)))
        self.downloadDir = os.path.normpath(os.path.join(base, os.path.expanduser(self.cfg.get('downloadDir', './data'))))
        logDir = os.environ.get('CLIENT_LOG_DIR') or os.path.join(base, os.path.expanduser(self.cfg.get('logDir', './logs')))
        self.logger = Logger(logId, logDir) if logId else None
        engineCfg = self.request('GET', '/encryption-engine/config')['data']
        self.engine = EncryptionEngine(engineCfg['blockSize'])
        self.chunkSize = int(engineCfg['chunkSize'])

    # ---------------------------------------------------------------- TA requests
    def request(self, method, path, payload=None):
        body = json.dumps(payload).encode('utf-8') if payload is not None else b''
        headers = auth.signed_headers(self.privKey, self.username, method, path, body)
        headers['Content-Type'] = 'application/json'
        response = self.session.request(method, self.taUrl + path, data=body if payload is not None else None,
                                        headers=headers, timeout=120)
        if response.status_code >= 400:
            try:
                message = response.json().get('error')
            except ValueError:
                message = response.text[:200]
            raise ClientError(response.status_code, message or response.reason)
        return response.json() if response.content else {}

    def _log(self, name, start, chunkId=None):
        if self.logger:
            self.logger.logPerformance(f'{name}::{chunkId}' if chunkId else name, start, time.time())

    # ---------------------------------------------------------------- user and permission management
    def addUser(self, username, permission, saveKeys=True):
        """Admin only. Creates the user on the TA and keeps the generated private key locally."""
        key = RSA.generate(2048)
        publicKey = base64.b64encode(key.publickey().export_key('PEM')).decode('ascii')
        self.request('POST', '/users', {'username': username, 'permission': permission, 'key': publicKey})
        if saveKeys:
            directory = os.path.join(self.keysDir, username)
            os.makedirs(directory, mode=0o700, exist_ok=True)
            fd = os.open(os.path.join(directory, 'priv.key'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(key.export_key('PEM'))
            with open(os.path.join(directory, 'pub.key'), 'wb') as f:
                f.write(key.publickey().export_key('PEM'))
        return key

    def deleteUser(self, username):
        return self.request('DELETE', f'/users/{username}')

    def listFiles(self):
        return self.request('GET', '/files')['data']

    def getWorkerNodes(self):
        return self.request('GET', '/worker-nodes')['data']

    def grantUserAccess(self, userId, fileId, permission):
        return self.request('POST', f'/files/{fileId}/access/{userId}', {'permission': permission})

    def revokeUserAccess(self, userId, fileId):
        start = time.time()
        result = self.request('DELETE', f'/files/{fileId}/access/{userId}')
        self._log('revoke_access::total', start)
        return result

    # ---------------------------------------------------------------- upload
    def uploadFile(self, localFilePath, remoteDirectory, remoteFilename, readOnlyUsers, readWriteUsers):
        """Encrypt `localFilePath` chunk by chunk (fresh key material for every chunk) and upload it."""
        readOnlyUsers = self._userList(readOnlyUsers)
        readWriteUsers = self._userList(readWriteUsers)
        fileSize = os.path.getsize(localFilePath)
        if fileSize <= 0:
            raise ValueError('cannot upload an empty file')
        uploadStart = time.time()
        start = time.time()
        created = self.request('POST', '/files', {
            'file': {'name': remoteFilename, 'path': remoteDirectory, 'size': fileSize},
            'permissions': {'r': readOnlyUsers, 'w': readWriteUsers},
        })['data']
        self._log('upload::metaCreation', start)
        fileId = created['fileId']
        nodes = {node['id']: node for node in self.getWorkerNodes()}
        chunks = sorted(created['chunks'].values(), key=lambda c: c['index'])
        with open(localFilePath, 'rb') as file, ThreadPoolExecutor(max_workers=self.maxWorkers) as pool:
            futures = []
            for chunk in chunks:
                start = time.time()
                plaintext = file.read(self.chunkSize)     # read sequentially, process in parallel
                self._log('upload::fileRead', start, chunk['id'])
                futures.append(pool.submit(self._uploadChunk, fileId, chunk, plaintext, nodes))
            for future in futures:
                future.result()                           # re-raise the first failure
        self._log('upload::total', uploadStart)
        return fileId

    def _uploadChunk(self, fileId, chunk, plaintext, nodes):
        chunkId = chunk['id']
        meta = self.engine.genEncryptionMeta()
        start = time.time()
        ciphertext = self.engine.encrypt(plaintext, meta)
        self._log('upload::encryption', start, chunkId)
        start = time.time()
        ciphertextHash = base64.b64encode(hashlib.sha256(ciphertext).digest()).decode('ascii')
        self._log('upload::hash', start, chunkId)
        start = time.time()
        token = self.request('POST', '/permission-signature', {
            'fileId': fileId, 'chunkId': chunkId, 'size': len(plaintext), 'workerNodeIds': chunk['workerNodeIds'],
            'ciphertextHash': ciphertextHash, 'operation': 'write', 'encryptionMeta': meta.toDict(),
        })
        self._log('upload::opSignatureGen', start, chunkId)
        node = nodes[chunk['workerNodeIds'][0]]
        request = dict(token, fileId=fileId, chunkId=chunkId, dataLen=len(ciphertext))
        try:
            sock = net.connect(node['host'], int(node['chunkUploadPort']), self.tls)
            try:
                net.send_json(sock, request)
                self._checkReply(net.recv_json(sock))
                self._log('upload::uploadOpSigVerification', start, chunkId)
                start = time.time()
                net.send_blob(sock, ciphertext)
                self._checkReply(net.recv_json(sock))
                self._log('upload::upload', start, chunkId)
            finally:
                sock.close()
        except Exception:
            # tell the TA now instead of waiting for the write token to expire; the worker
            # node's epoch counter decides whether the write is kept
            self._reportWrite(fileId, chunkId, 'aborted')
            raise
        start = time.time()
        self._reportWrite(fileId, chunkId, 'created')
        self._log('upload::taStateUpdate', start, chunkId)

    def _reportWrite(self, fileId, chunkId, state):
        try:
            self.request('POST', '/chunks/state', {'fileId': fileId, 'chunkId': chunkId, 'state': state})
        except (ClientError, requests.RequestException) as e:
            log.warning('could not report chunk %s as %s: %s', chunkId, state, e)

    def updateFile(self, fileId, localFilePath):
        """Overwrite every chunk of an existing file with new content and fresh keys."""
        self._waitUntilClean(fileId)
        data = self._fetchFileMeta(fileId)
        nodes = {node['id']: node for node in self.getWorkerNodes()}
        chunks = sorted(data['chunks'].values(), key=lambda c: c['index'])
        with open(localFilePath, 'rb') as file, ThreadPoolExecutor(max_workers=self.maxWorkers) as pool:
            futures = [pool.submit(self._uploadChunk, fileId, chunk, file.read(self.chunkSize), nodes) for chunk in chunks]
            for future in futures:
                future.result()
        return fileId

    @staticmethod
    def _checkReply(reply):
        if not reply.get('ok'):
            if reply.get('code') == 'chunk_rotated':
                raise ChunkRotatedError(409, reply.get('error'))
            if 'expired' in str(reply.get('error')):
                raise TokenExpiredError(403, reply.get('error'))
            raise ClientError(403, reply.get('error') or 'worker node rejected the request')

    @staticmethod
    def _userList(users):
        if isinstance(users, str):
            return [u.strip() for u in users.split(',') if u.strip()]
        return list(users or [])

    # ---------------------------------------------------------------- download
    def downloadFile(self, fileId, outputPath=None, attempts=5):
        """Fetch, decrypt and reassemble a file. Returns the output path.

        A read can be cut short legitimately (an access window the reader joined late
        closes, or another reader's report triggered a rotation): the whole file is then
        read again with fresh metadata.
        """
        downloadStart = time.time()
        start = time.time()
        self._waitUntilClean(fileId)
        self._log('download::waitFileClean', start)
        for attempt in range(1, attempts + 1):
            data = self._fetchFileMeta(fileId)
            nodes = {node['id']: node for node in self.getWorkerNodes()}
            chunks = sorted(data['chunks'].values(), key=lambda c: c['index'])
            results = [None] * len(chunks)
            try:
                with ThreadPoolExecutor(max_workers=self.maxWorkers) as pool:
                    futures = [pool.submit(self._downloadChunk, nodes, fileId, chunk, data['token'],
                                           data['signature'], data['readId']) for chunk in chunks]
                    for index, future in enumerate(futures):
                        results[index] = future.result()
                break
            except (ChunkRotatedError, TokenExpiredError) as e:
                if attempt == attempts:
                    raise
                log.warning('read of %s interrupted (%s): starting over', fileId, e)
                self._waitUntilClean(fileId)
        outputPath = outputPath or os.path.join(self.downloadDir, fileId)
        os.makedirs(os.path.dirname(outputPath) or '.', exist_ok=True)
        with open(outputPath, 'wb') as file:
            for index, chunk in enumerate(chunks):
                start = time.time()
                file.write(results[index])
                self._log('download::fileWrite', start, chunk['id'])
        self._log('download::total', downloadStart)
        return outputPath

    def _waitUntilClean(self, fileId, timeout=600):
        deadline = time.time() + timeout
        while not self.request('GET', f'/files/{fileId}/clean')['data']['clean']:
            if time.time() > deadline:
                raise TimeoutError(f'file {fileId} is still being re-encrypted')
            time.sleep(0.2)

    def _fetchFileMeta(self, fileId, timeout=600):
        deadline = time.time() + timeout
        while True:
            start = time.time()
            try:
                data = self.request('GET', f'/files/{fileId}')['data']
                self._log('download::fileMetaFetch', start)
                return data
            except ClientError as e:
                if e.status != 409 or time.time() > deadline:
                    raise
                time.sleep(0.2)    # a rotation started meanwhile: retry

    def _downloadChunk(self, nodes, fileId, chunk, token, signature, readId):
        chunkId = chunk['id']
        node = nodes[chunk['workerNodeIds'][0]]
        start = time.time()
        sock = net.connect(node['host'], int(node['chunkFetchPort']), self.tls)
        try:
            net.send_json(sock, {'fileId': fileId, 'chunkId': chunkId, 'epoch': chunk['epoch'],
                                 'token': token, 'signature': signature})
            self._checkReply(net.recv_json(sock))
            ciphertext = net.recv_blob(sock)
        finally:
            sock.close()
        self._log('download::chunkDownload', start, chunkId)
        start = time.time()
        try:
            # advisory: lets the TA rotate the chunk right away (strict policy)
            self.request('POST', '/chunks/state', {'fileId': fileId, 'chunkId': chunkId, 'state': 'read', 'readId': readId})
        except ClientError as e:
            log.warning('read report for chunk %s rejected: %s', chunkId, e)
        self._log('download::taStateUpdate', start, chunkId)
        start = time.time()
        plaintext = self.engine.decrypt(ciphertext, EncryptionMeta.fromDict(chunk['encryptionMeta']), chunk['size'])
        self._log('download::chunkDecryption', start, chunkId)
        return plaintext
