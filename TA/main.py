#!/usr/bin/env python3
"""Trusted Authority HTTP API.

Usage (from the TA directory or anywhere):  python TA/main.py [config.yaml]

Every route except /meta requires either a signed client request (X-Actor, X-Timestamp,
X-Nonce, X-Signature; see common/auth.py) or, for worker nodes, the enrolment token
(X-WN-Token).
"""
import atexit
import base64
import hmac
import json
import logging
import os
import signal
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, request  # noqa: E402

from common import net  # noqa: E402
from common.config import config_dir, load_config  # noqa: E402
from lib.TrustedAuthority import ApiError, TrustedAuthority  # noqa: E402

log = logging.getLogger('ta')


def create_app(cfg):
    app = Flask('ta')
    app.config['DEBUG'] = False        # never expose the Werkzeug debugger
    ta = TrustedAuthority(cfg)

    @app.errorhandler(ApiError)
    def api_error(e):
        return jsonify({'error': e.message}), e.status

    @app.errorhandler(Exception)
    def unexpected(e):
        if isinstance(e, ApiError):
            return api_error(e)
        log.exception('unhandled error')
        return jsonify({'error': 'internal error'}), 500

    def body():
        raw = request.get_data()
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            raise ApiError(400, 'request body must be JSON') from None
        if not isinstance(data, dict):
            raise ApiError(400, 'request body must be a JSON object')
        return data

    def authenticate(level):
        """Verify the request signature, reject replays, check the system role."""
        user = ta.authenticate(request.headers, request.method, request.path, request.get_data())
        if not user.can(level):
            raise ApiError(403, f'this operation requires the {level} role')
        return user

    def require_enrolment():
        token = request.headers.get('X-WN-Token')
        if not ta.enrolmentToken:
            raise ApiError(503, 'worker node enrolment is not configured on the TA')
        if not token or not hmac.compare_digest(token, ta.enrolmentToken):
            raise ApiError(401, 'invalid worker node enrolment token')

    @app.get('/meta')
    def meta():
        return jsonify({'publicKey': base64.b64encode(ta.pubKey.export_key()).decode('ascii'),
                        'tokenVersion': 1})

    @app.get('/encryption-engine/config')
    def encryption_engine_config():
        if request.headers.get('X-WN-Token'):
            require_enrolment()
        else:
            authenticate('R')
        return jsonify({'data': ta.engineConfig()})

    @app.post('/worker-nodes')
    def add_worker_node():
        require_enrolment()
        node = ta.addWorkerNode(body())
        log.info('worker node %s registered (%s:%s)', node['id'], node['host'], node['port'])
        return jsonify(node), 201

    @app.get('/worker-nodes')
    def get_worker_nodes():
        authenticate('R')   # clients need the node addresses to fetch the chunks they are allowed to read
        return jsonify({'data': ta.listWorkerNodes()})

    @app.post('/users')
    def add_user():
        authenticate('A')
        data = body()
        for field in ('username', 'key', 'permission'):
            if field not in data:
                raise ApiError(400, f'missing field {field}')
        try:
            publicKey = base64.b64decode(data['key'], validate=True)
        except Exception:
            raise ApiError(400, 'key must be the base64 encoded PEM public key') from None
        created = ta.addUser(data['username'], publicKey, data['permission'])
        return jsonify({'username': created.username, 'permission': created.permission}), 201

    @app.delete('/users/<userId>')
    def delete_user(userId):
        authenticate('A')
        ta.delUser(userId)
        return jsonify({'success': True})

    @app.post('/files')
    def create_file():
        user = authenticate('W')
        data = body()
        file = data.get('file') or {}
        permissions = data.get('permissions') or {}
        for field in ('name', 'path', 'size'):
            if field not in file:
                raise ApiError(400, f'missing field file.{field}')
        fileId, meta = ta.createFile(file['name'], file['path'], file['size'],
                                     permissions.get('r', []), permissions.get('w', []), user)
        return jsonify({'data': {'fileId': fileId, 'fileSize': meta.size, 'chunkSize': ta.chunkSize,
                                 'chunks': {chunkId: dict(chunk.toDict(), index=index)
                                            for index, (chunkId, chunk) in enumerate(meta.chunks.items())}}}), 201

    @app.get('/files')
    def list_files():
        user = authenticate('R')
        return jsonify({'data': ta.listFiles(user)})

    @app.get('/files/<fileId>/clean')
    def is_file_clean(fileId):
        return jsonify({'data': {'clean': ta.isFileClean(fileId, authenticate('R'))}})

    @app.get('/files/<fileId>')
    def get_file(fileId):
        user = authenticate('R')
        data, readId, expires = ta.releaseFile(fileId, user)
        token = ta.issueReadToken(fileId, user, readId, expires)
        data.update(token, readId=readId, expires=expires)
        return jsonify({'data': data})

    @app.post('/chunks/state')
    def set_chunk_state():
        user = authenticate('R')
        data = body()
        for field in ('fileId', 'chunkId', 'state'):
            if field not in data:
                raise ApiError(400, f'missing field {field}')
        if data['state'] == 'read':
            ta.reportRead(data['fileId'], data['chunkId'], data.get('readId'), user)
        elif data['state'] in ('created', 'aborted'):
            ta.reportWriteResult(data['fileId'], data['chunkId'], user, data['state'] == 'created')
        else:
            raise ApiError(400, f"state must be one of {('read', 'created', 'aborted')}")
        return jsonify({'success': True})

    @app.post('/permission-signature')
    def permission_signature():
        """Authorize one chunk write and sign the token the worker node will verify."""
        user = authenticate('W')
        data = body()
        for field in ('fileId', 'chunkId', 'size', 'workerNodeIds', 'ciphertextHash', 'operation', 'encryptionMeta'):
            if field not in data:
                raise ApiError(400, f'missing field {field}')
        if data['operation'] != 'write':
            raise ApiError(400, "operation must be 'write'")
        token = ta.registerChunkWrite(data['fileId'], data['chunkId'], user, data['size'], data['workerNodeIds'],
                                      data['ciphertextHash'], data['encryptionMeta'])
        return jsonify(token)

    @app.delete('/files/<fileId>/access/<userId>')
    def revoke_access(fileId, userId):
        user = authenticate('W')
        hadAccess, rotated = ta.revokeUserAccess(fileId, userId, user)
        return jsonify({'success': True, 'hadAccess': hadAccess, 'chunksScheduledForReEncryption': rotated})

    @app.post('/files/<fileId>/access/<userId>')
    def grant_access(fileId, userId):
        user = authenticate('W')
        data = body()
        ta.grantUserAccess(fileId, userId, data.get('permission'), user)
        return jsonify({'success': True})

    @app.get('/health')
    def health():
        return jsonify({'status': 'ok'})

    return app, ta


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(levelname)s %(message)s')
    logging.getLogger('werkzeug').setLevel(logging.ERROR)
    configFile = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.yaml')
    cfg = load_config(configFile)
    app, ta = create_app(cfg)

    def shutdown(*_):
        ta.shutdown()
        os._exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    atexit.register(ta.shutdown)
    http = cfg.get('http') or {}
    sslContext = net.server_tls_context(cfg, config_dir(cfg))
    log.info('TA listening on %s:%s (%s)', http.get('host', '0.0.0.0'), http.get('port', 5000),
             net.scheme(cfg))
    app.run(host=http.get('host', '0.0.0.0'), port=int(http.get('port', 5000)), debug=False,
            threaded=True, use_reloader=False, ssl_context=sslContext)


if __name__ == '__main__':
    main()
