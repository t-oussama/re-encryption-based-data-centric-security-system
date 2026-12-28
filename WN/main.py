#!/usr/bin/env python3
"""Worker node: stores encrypted chunks and re-encrypts them on the TA's request.

Usage:  python WN/main.py [config.yaml]

Untrusted by design: the node never holds chunk keys. Every operation is authorized by a
short-lived TA-signed token (see common/auth.py); uploads also carry the ciphertext hash
the TA signed, which is verified before anything is stored. Reads and writes of a chunk
are serialized through a per-chunk lock and writes are atomic (temp file + rename), so a
reader never sees a half-written or half-re-encrypted chunk.
"""
import base64
import hashlib
import json
import logging
import os
import re
import socket
import ssl
import sys
import threading
import time
import uuid
import zlib
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests  # noqa: E402
from Crypto.PublicKey import RSA  # noqa: E402
from flask import Flask, jsonify, request  # noqa: E402

from common import auth, net  # noqa: E402
from common.config import config_dir, env_or, load_config  # noqa: E402
from common.encryption_engine.EncryptionEngine import EncryptionEngine, IntegrityError  # noqa: E402

log = logging.getLogger('wn')
ID_RE = re.compile(r'^[A-Za-z0-9-]{1,64}$')
META_SUFFIX = '.meta'


class Rejected(Exception):
    """A request is refused; `code` lets the client tell the reason apart."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class WorkerNodeService:
    def __init__(self, cfg):
        self.cfg = cfg
        base = config_dir(cfg)
        self.nodeId = str(cfg.get('nodeId') or uuid.uuid4())
        http = cfg.get('http') or {}
        sockets = cfg.get('socket') or {}
        self.host = http.get('host', '0.0.0.0')
        self.port = int(http.get('port', 8080))
        self.advertisedHost = cfg.get('advertisedHost', 'localhost')   # address clients use to reach this node
        self.uploadPort = int(sockets.get('uploadPort', 3000))
        self.fetchPort = int(sockets.get('downloadPort', 3001))
        self.dataDir = self._resolve(cfg, base, cfg.get('dataDir', './data'))
        ta = cfg.get('TA') or {}
        self.taUrl = f"{net.scheme(cfg)}://{ta.get('host', 'localhost')}:{ta.get('port', 5000)}"
        self.enrolmentToken = env_or('WN_ENROLMENT_TOKEN', ta.get('enrolmentToken'))
        self.pinnedTaKeyFile = self._resolve(cfg, base, ta['publicKeyFile']) if ta.get('publicKeyFile') else None
        self.tls = net.client_tls_context(cfg, base)
        self.session = net.http_session(cfg, base)
        self.taKey = None
        self.engine = None
        self._locks = [threading.Lock() for _ in range(256)]
        self.pool = ThreadPoolExecutor(max_workers=int(cfg.get('workers', 16)), thread_name_prefix='handler')
        os.makedirs(self.dataDir, mode=0o700, exist_ok=True)

    @staticmethod
    def _resolve(cfg, base, path):
        return os.path.normpath(os.path.join(base, os.path.expanduser(path)))

    # ---------------------------------------------------------------- start-up
    def enrol(self, attempts=30, delay=2.0):
        """Register with the TA (retrying while it is down) and fetch its public key."""
        if not self.enrolmentToken:
            raise SystemExit('worker node enrolment token missing: set WN_ENROLMENT_TOKEN or TA.enrolmentToken')
        headers = {'X-WN-Token': self.enrolmentToken}
        info = {'nodeId': self.nodeId, 'host': self.advertisedHost, 'port': self.port,
                'chunkUploadPort': self.uploadPort, 'chunkFetchPort': self.fetchPort}
        for attempt in range(1, attempts + 1):
            try:
                self.session.post(self.taUrl + '/worker-nodes', json=info, headers=headers, timeout=10).raise_for_status()
                key = RSA.import_key(base64.b64decode(self.session.get(self.taUrl + '/meta', timeout=10).json()['publicKey']))
                if self.pinnedTaKeyFile:
                    with open(self.pinnedTaKeyFile) as f:
                        if RSA.import_key(f.read()).n != key.n:
                            raise SystemExit('the TA public key does not match TA.publicKeyFile')
                engineCfg = self.session.get(self.taUrl + '/encryption-engine/config', headers=headers, timeout=10).json()['data']
                self.taKey, self.engine = key, EncryptionEngine(engineCfg['blockSize'])
                log.info('worker node %s registered with the TA', self.nodeId)
                return
            except (requests.RequestException, KeyError, ValueError, TypeError) as e:
                log.warning('cannot enrol with the TA (attempt %d/%d): %s', attempt, attempts, e)
                time.sleep(delay)
        raise SystemExit('giving up: the TA is not reachable')

    # ---------------------------------------------------------------- storage helpers
    def _paths(self, fileId, chunkId):
        if not ID_RE.match(fileId) or not ID_RE.match(chunkId):
            raise Rejected('bad_request', 'invalid file or chunk id')
        directory = os.path.join(self.dataDir, fileId)
        return directory, os.path.join(directory, chunkId), os.path.join(directory, chunkId + META_SUFFIX)

    def _lock(self, fileId, chunkId):
        return self._locks[zlib.crc32(f'{fileId}/{chunkId}'.encode()) % len(self._locks)]

    @staticmethod
    def _atomicWrite(path, data):
        tmp = f'{path}.tmp'
        with open(tmp, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    @staticmethod
    def _readMeta(metaPath):
        if not os.path.exists(metaPath):
            return None
        try:
            with open(metaPath, 'rb') as f:
                return json.loads(f.read())
        except (OSError, ValueError):
            return None

    # ---------------------------------------------------------------- authorization
    def _verify(self, req, operation):
        """Verify the TA-signed token of a request and check it matches the addressed chunk."""
        if self.taKey is None:
            raise Rejected('not_enrolled', 'worker node is not enrolled yet')
        if not req.get('token') or not req.get('signature'):
            raise Rejected('unauthorized', 'missing operation token')
        try:
            payload = auth.verify_token(self.taKey, req['token'], req['signature'])
            auth.check_token(payload, operation)
        except auth.AuthError as e:
            raise Rejected('unauthorized', str(e)) from None
        for field in ('fileId', 'chunkId', 'epochTo', 'user', 'readId'):
            if field in payload and field in req and payload[field] != req[field]:
                raise Rejected('unauthorized', f'token is not valid for this {field}')
        if operation != 'read' and 'chunkId' not in payload:
            raise Rejected('unauthorized', 'token is not bound to a chunk')
        return payload

    @staticmethod
    def _reject(conn, e):
        code = e.code if isinstance(e, Rejected) else 'error'
        log.warning('request rejected [%s]: %s', code, e)
        try:
            net.send_json(conn, {'ok': False, 'code': code, 'error': str(e)})
        except OSError:
            pass

    # ---------------------------------------------------------------- chunk sockets
    def handleUpload(self, conn):
        try:
            conn.settimeout(120)
            req = net.recv_json(conn)
            payload = self._verify(req, 'write')
            fileId, chunkId = payload['fileId'], payload['chunkId']
            size, epoch = int(payload['size']), int(payload.get('epoch', 0))
            expectedLen = self.engine.cipher_len(size)
            if int(req.get('dataLen', -1)) != expectedLen:
                raise Rejected('bad_request', 'dataLen does not match the size authorized by the TA')
            directory, path, metaPath = self._paths(fileId, chunkId)
            net.send_json(conn, {'ok': True})
            data = net.recv_blob(conn)
            if len(data) != expectedLen:
                raise Rejected('bad_request', 'received length does not match the size authorized by the TA')
            if hashlib.sha256(data).digest() != base64.b64decode(payload['ciphertextHash']):
                raise Rejected('bad_request', 'ciphertext does not match the hash authorized by the TA')
            with self._lock(fileId, chunkId):
                os.makedirs(directory, mode=0o700, exist_ok=True)
                self._atomicWrite(path, data)
                self._atomicWrite(metaPath, json.dumps({'epoch': epoch, 'size': size}).encode())
            net.send_json(conn, {'ok': True})
        except Exception as e:
            self._reject(conn, e)
        finally:
            conn.close()

    def handleFetch(self, conn):
        try:
            conn.settimeout(120)
            req = net.recv_json(conn)
            payload = self._verify(req, 'read')
            fileId, chunkId = payload['fileId'], str(req.get('chunkId', ''))
            _, path, metaPath = self._paths(fileId, chunkId)
            with self._lock(fileId, chunkId):
                meta = self._readMeta(metaPath)
                if meta is None or not os.path.exists(path):
                    raise Rejected('chunk_not_found', 'chunk not found')
                if 'epoch' in req and int(req['epoch']) != meta['epoch']:
                    raise Rejected('chunk_rotated', 'chunk was re-encrypted since the metadata was issued: read the file again')
                with open(path, 'rb') as f:
                    data = f.read()
            net.send_json(conn, {'ok': True, 'size': meta['size']})
            net.send_blob(conn, data)
        except Exception as e:
            self._reject(conn, e)
        finally:
            conn.close()

    def _acceptLoop(self, server, serverContext, handler):
        server.settimeout(1.0)
        while True:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError as e:
                log.error('accept failed: %s', e)
                continue
            try:
                if serverContext is not None:
                    conn = serverContext.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log.warning('TLS handshake failed: %s', e)
                conn.close()
                continue
            self.pool.submit(handler, conn)

    def serve(self):
        serverContext = net.server_tls_context(self.cfg, config_dir(self.cfg))
        for port, handler in ((self.uploadPort, self.handleUpload), (self.fetchPort, self.handleFetch)):
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, port))
            server.listen(64)
            threading.Thread(target=self._acceptLoop, args=(server, serverContext, handler), daemon=True,
                             name=f'listener-{port}').start()
            log.info('listening on %s:%s (%s)', self.host, port, handler.__name__)

    # ---------------------------------------------------------------- HTTP API (TA only)
    def httpApp(self):
        app = Flask('wn')
        app.config['DEBUG'] = False

        @app.errorhandler(Rejected)
        def rejected(e):
            return jsonify({'error': str(e), 'code': e.code}), 401

        @app.errorhandler(IntegrityError)
        def integrity(e):
            return jsonify({'error': str(e), 'code': 'integrity'}), 400

        @app.errorhandler(Exception)
        def unexpected(e):
            if isinstance(e, (Rejected, IntegrityError)):
                return (rejected if isinstance(e, Rejected) else integrity)(e)
            log.exception('unhandled error')
            return jsonify({'error': 'internal error'}), 500

        def verified(operation):
            req = request.get_json(silent=True)
            if not isinstance(req, dict):
                raise Rejected('bad_request', 'JSON body expected')
            return req, self._verify(req, operation)

        @app.post('/re-encrypt')
        def reEncrypt():
            req, payload = verified('re-encrypt')
            fileId, chunkId = payload['fileId'], payload['chunkId']
            epochTo = int(payload['epochTo'])
            epochFrom = int(payload.get('epochFrom', epochTo - 1))
            _, path, metaPath = self._paths(fileId, chunkId)
            with self._lock(fileId, chunkId):
                meta = self._readMeta(metaPath)
                if meta is None or not os.path.exists(path):
                    raise Rejected('chunk_not_found', 'chunk not found')
                if meta['epoch'] == epochTo:
                    return jsonify({'success': True, 'epoch': epochTo, 'alreadyApplied': True})
                if meta['epoch'] != epochFrom:
                    raise Rejected('wrong_epoch', f'chunk is at epoch {meta["epoch"]}, expected {epochFrom}')
                with open(path, 'rb') as f:
                    ciphertext = f.read()
                newCipher = self.engine.reEncrypt(ciphertext, req['rk'], base64.b64decode(req['iv']))
                self._atomicWrite(path, newCipher)
                self._atomicWrite(metaPath, json.dumps({'epoch': epochTo, 'size': meta['size']}).encode())
            return jsonify({'success': True, 'epoch': epochTo})

        @app.post('/chunk-epoch')
        def chunkEpoch():
            _, payload = verified('epoch')
            _, _, metaPath = self._paths(payload['fileId'], payload['chunkId'])
            meta = self._readMeta(metaPath)
            return jsonify({'epoch': int(meta['epoch']) if meta else 0})

        @app.get('/health')
        def health():
            return jsonify({'status': 'ok', 'nodeId': self.nodeId})

        return app


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(levelname)s %(message)s')
    logging.getLogger('werkzeug').setLevel(logging.ERROR)
    configFile = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.yaml')
    cfg = load_config(configFile)
    service = WorkerNodeService(cfg)
    service.enrol()
    service.serve()
    log.info('data directory: %s', service.dataDir)
    app = service.httpApp()
    app.run(host=service.host, port=service.port, debug=False, threaded=True, use_reloader=False,
            ssl_context=net.server_tls_context(cfg, config_dir(cfg)))


if __name__ == '__main__':
    main()
