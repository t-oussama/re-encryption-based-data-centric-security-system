#!/usr/bin/env python3
"""End-to-end test.

Starts a Trusted Authority and two worker nodes in a temporary directory (own certificates,
keys, ports, state) and drives them through the multi-user scenarios: upload/download/update
with several chunk sizes, authorization, authentication and replay, tampered uploads,
revocation (with token replay), the hard rotation deadline for silent readers, concurrent
readers, a TA restart and the recovery of a rotation that was in flight when the TA stopped.

Usage:  python tests/e2e.py [--policy strict|lazy|ttl-afu] [--no-tls] [--keep]
"""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import requests
import yaml
from Crypto.PublicKey import RSA

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, 'Client'))

from common import auth, net  # noqa: E402
from Client import Client, ClientError  # noqa: E402

PYTHON = sys.executable
CHUNK = 256 * 1024
WINDOW = 6.0
SKEW = 5.0          # auth.maxClockSkew: tokens stay acceptable for this long after they expire


def freePort():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def expectError(status, fn):
    try:
        fn()
    except ClientError as e:
        check(e.status == status, f'expected HTTP {status}, got {e.status}: {e.message}')
        return e
    raise AssertionError(f'expected HTTP {status}, request succeeded')


class Cluster:
    def __init__(self, root, policy, tls):
        self.root, self.policy, self.tls = root, policy, tls
        self.token = secrets.token_hex(16)
        self.ca = os.path.join(root, 'certs', 'ca.crt')
        self.taPort = freePort()
        self.nodePorts = [{'http': freePort(), 'upload': freePort(), 'fetch': freePort()} for _ in range(2)]
        self.processes = {}
        self.session = requests.Session()
        self.session.verify = self.ca if tls else True
        self.scheme = 'https' if tls else 'http'
        self._prepare()

    def _prepare(self):
        root = self.root
        for d in ('certs', 'TA', 'wn0', 'wn1', 'logs', 'data'):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        subprocess.run([PYTHON, os.path.join(REPO, 'utils', 'generate_dev_certs.py'), os.path.join(root, 'certs')],
                       check=True, capture_output=True)
        subprocess.run([PYTHON, os.path.join(REPO, 'utils', 'generate_keys.py'), '--out', root, '--no-ta'],
                       check=True, capture_output=True)
        tls = {'enabled': self.tls, 'cert': '../certs/ta.crt', 'key': '../certs/ta.key', 'ca': '../certs/ca.crt'}
        ta = {
            'http': {'host': '127.0.0.1', 'port': self.taPort},
            'tls': tls,
            'workerNodes': {'enrolmentToken': self.token},
            'auth': {'maxClockSkew': 5, 'tokenTtl': 60},
            'trusted_authority': {
                'chunkSize': CHUNK, 'keyDir': './keys', 'stateDir': './state', 'persistInterval': 0.2,
                'encryption_engine': {'blockSize': 256, 'logPerformance': False},
                're_encryption': {
                    'triggers': {'read': True, 'write': True},
                    'scheduling': {'policy': self.policy, 'maxAccessWindow': WINDOW, 'lazyDelay': 2.0},
                    'workers': 4, 'retry': {'maxAttempts': 2, 'delay': 0.3},
                },
            },
        }
        with open(os.path.join(root, 'TA', 'config.yaml'), 'w') as f:
            yaml.safe_dump(ta, f)
        for i, ports in enumerate(self.nodePorts):
            node = {
                'nodeId': f'node{i}', 'advertisedHost': '127.0.0.1',
                'http': {'host': '127.0.0.1', 'port': ports['http']},
                'socket': {'uploadPort': ports['upload'], 'downloadPort': ports['fetch']},
                'dataDir': './data', 'workers': 8,
                'TA': {'host': '127.0.0.1', 'port': self.taPort, 'enrolmentToken': self.token},
                'tls': {'enabled': self.tls, 'cert': '../certs/wn.crt', 'key': '../certs/wn.key', 'ca': '../certs/ca.crt'},
            }
            with open(os.path.join(root, f'wn{i}', 'config.yaml'), 'w') as f:
                yaml.safe_dump(node, f)
        with open(os.path.join(root, 'client.yaml'), 'w') as f:
            yaml.safe_dump({'TA': {'host': '127.0.0.1', 'port': self.taPort},
                            'tls': {'enabled': self.tls, 'ca': './certs/ca.crt'},
                            'keysDir': './user_keys', 'maxWorkers': 4, 'logDir': './logs', 'downloadDir': './data'}, f)

    # ---------------------------------------------------------------- process management
    def start(self, name):
        if name == 'ta':
            args = [PYTHON, os.path.join(REPO, 'TA', 'main.py'), os.path.join(self.root, 'TA', 'config.yaml')]
            cwd, port = os.path.join(self.root, 'TA'), self.taPort
        else:
            i = int(name[-1])
            args = [PYTHON, os.path.join(REPO, 'WN', 'main.py'), os.path.join(self.root, f'wn{i}', 'config.yaml')]
            cwd, port = os.path.join(self.root, f'wn{i}'), self.nodePorts[i]['http']
        log = open(os.path.join(self.root, f'{name}.log'), 'ab')
        env = dict(os.environ, WN_ENROLMENT_TOKEN=self.token)
        self.processes[name] = subprocess.Popen(args, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, env=env)
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.processes[name].poll() is not None:
                raise RuntimeError(f'{name} exited early; see {self.root}/{name}.log')
            try:
                if self.session.get(f'{self.scheme}://127.0.0.1:{port}/health', timeout=2).status_code == 200:
                    return
            except requests.RequestException:
                pass
            time.sleep(0.2)
        raise RuntimeError(f'{name} did not become healthy; see {self.root}/{name}.log')

    def stop(self, name):
        proc = self.processes.pop(name, None)
        if proc and proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()

    def stopAll(self):
        for name in ('ta', 'wn0', 'wn1'):
            self.stop(name)

    # ---------------------------------------------------------------- raw requests
    def key(self, username):
        with open(os.path.join(self.root, 'user_keys', username, 'priv.key')) as f:
            return RSA.import_key(f.read())

    def call(self, username, method, path, payload=None, headersOverride=None):
        key = self.key(username)
        body = json.dumps(payload).encode('utf-8') if payload is not None else b''
        headers = auth.signed_headers(key, username, method, path, body)
        headers['Content-Type'] = 'application/json'
        headers.update(headersOverride or {})
        return self.session.request(method, f'{self.scheme}://127.0.0.1:{self.taPort}{path}',
                                    data=body if payload is not None else None, headers=headers, timeout=30)

    def waitFor(self, predicate, timeout=60, message='condition'):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return
            time.sleep(0.2)
        raise TimeoutError(f'timed out waiting for {message}')

    def clean(self, fileId):
        response = self.call('user1', 'GET', f'/files/{fileId}/clean')
        return response.status_code == 200 and response.json()['data']['clean']

    def fetchChunk(self, nodeIndex, fileId, chunkId, epoch, token, signature):
        """Fetch a chunk directly from a worker node, bypassing the client library."""
        context = net.client_tls_context({'tls': {'enabled': self.tls, 'ca': self.ca}}, '/')
        sock = net.connect('127.0.0.1', self.nodePorts[nodeIndex]['fetch'], context)
        try:
            net.send_json(sock, {'fileId': fileId, 'chunkId': chunkId, 'epoch': epoch,
                                 'token': token, 'signature': signature})
            reply = net.recv_json(sock)
            data = net.recv_blob(sock) if reply.get('ok') else None
            return reply, data
        finally:
            sock.close()

    def nodeFor(self, chunk, nodes):
        return next(i for i, n in enumerate(nodes) if n['id'] == chunk['workerNodeIds'][0])


# ---------------------------------------------------------------- scenarios
def scenario(c, tag):
    print(f'\n== {tag}')
    client = lambda user, logId=None: Client(user, logId, configPath=os.path.join(c.root, 'client.yaml'))  # noqa: E731
    os.environ['CLIENT_LOG_DIR'] = os.path.join(c.root, 'logs')
    user1, user2, user3 = client('user1'), client('user2'), client('user3')

    def metaOf(username, fid):
        """Read file metadata once no rotation is in flight (the TA answers 409 meanwhile)."""
        for _ in range(50):
            c.waitFor(lambda: c.clean(fid), 60, f'{fid} clean')
            response = c.call(username, 'GET', f'/files/{fid}')
            if response.status_code == 200:
                return response.json()['data']
            check(response.status_code == 409, f'metadata read failed: {response.status_code} {response.text[:100]}')
            time.sleep(0.2)
        raise TimeoutError(f'{fid} never became readable')
    tmp = os.path.join(c.root, 'scratch')
    os.makedirs(tmp, exist_ok=True)

    # --- odd sized files: the last chunk is partial and not a multiple of the block size
    oddIds = []
    for size in (1, 31, 32, 33, 1000, 65539, 3 * CHUNK + 12345):
        path = os.path.join(tmp, f'f{size}')
        with open(path, 'wb') as f:
            f.write(os.urandom(size))
        fileId = user1.uploadFile(path, '/tmp', f'f{size}', 'user3', 'user1,user2')
        oddIds.append(fileId)
        out = user3.downloadFile(fileId, os.path.join(tmp, f'out{size}'))
        with open(path, 'rb') as a, open(out, 'rb') as b:
            check(a.read() == b.read(), f'size {size}: downloaded content differs')
    print('ok  upload/download for 7 odd-sized files (reader = user3)')

    # --- multi-chunk file shared between three users
    data = os.urandom(15 * CHUNK + 700_013)
    path = os.path.join(tmp, 'shared')
    with open(path, 'wb') as f:
        f.write(data)
    fileId = user1.uploadFile(path, '/shared', 'shared', 'user3', 'user1,user2')
    meta = metaOf('user1', fileId)
    nChunks = len(meta['chunks'])
    check(nChunks == -(-len(data) // CHUNK), f'expected {-(-len(data) // CHUNK)} chunks, got {nChunks}')
    secrets1 = {cid: ch['encryptionMeta']['secret'] for cid, ch in meta['chunks'].items()}
    for other in (user2, user3):
        out = other.downloadFile(fileId, os.path.join(tmp, f'out-{other.username}'))
        with open(out, 'rb') as f:
            check(f.read() == data, f'{other.username}: downloaded content differs')
    print('ok  multi-chunk file read by all three users')

    # every chunk key must be distinct (one key material per chunk, never reused)
    check(len(set(secrets1.values())) == len(secrets1), 'chunk keys are not unique per chunk')
    check(len({ch['encryptionMeta']['ctr'] for ch in meta['chunks'].values()}) == len(meta['chunks']), 'counters reused across chunks')
    print('ok  fresh key material for every chunk')

    # --- update by a writer, read back by the owner
    updated = bytearray(data)
    updated[CHUNK + 5:CHUNK + 999] = os.urandom(994)
    with open(path, 'wb') as f:
        f.write(updated)
    user2.updateFile(fileId, path)
    out = user1.downloadFile(fileId, os.path.join(tmp, 'after-update'))
    with open(out, 'rb') as f:
        check(f.read() == bytes(updated), 'content after update differs')
    print('ok  update by a writer, read back by the owner')

    # --- authorization
    expectError(403, lambda: user3.uploadFile(path, '/x', 'nope', 'user1', 'user1'))
    chunkId = next(iter(meta['chunks']))
    expectError(403, lambda: user3.request('POST', '/permission-signature', {'fileId': fileId, 'chunkId': chunkId}))
    expectError(403, lambda: user3.request('POST', '/chunks/state', {'fileId': fileId, 'chunkId': chunkId, 'state': 'created'}))
    expectError(403, lambda: user3.request('POST', f'/files/{fileId}/access/user3', {'permission': 'w'}))
    expectError(403, lambda: user3.request('DELETE', f'/files/{fileId}/access/user2'))
    check({f['id'] for f in user2.listFiles()} == set(oddIds) | {fileId}, 'the file listing must contain exactly the files the user may read')
    expectError(404, lambda: user2.request('GET', '/files/not-a-file'))
    print('ok  authorization (reader cannot write, cannot change permissions, listing is filtered)')

    # --- authentication, replay, enrolment
    url = f'{c.scheme}://127.0.0.1:{c.taPort}'
    for method, route, payload in (('GET', '/files', None), ('POST', '/permission-signature', {}), ('POST', '/chunks/state', {}),
                                   ('POST', '/users', {}), ('GET', f'/files/{fileId}', None), ('DELETE', f'/files/{fileId}/access/user2', None)):
        response = c.session.request(method, url + route, json=payload or None, timeout=10)
        check(response.status_code == 401, f'{method} {route} without signature must give 401, got {response.status_code}')
    check(c.session.post(url + '/worker-nodes', json={'host': 'x', 'port': 1, 'chunkUploadPort': 1, 'chunkFetchPort': 1},
                         headers={'X-WN-Token': 'wrong'}, timeout=10).status_code == 401, 'wrong enrolment token must give 401')
    first = c.call('user1', 'GET', f'/files/{fileId}/clean')
    replay = c.session.get(url + f'/files/{fileId}/clean', headers=dict(first.request.headers), timeout=10)
    check(replay.status_code == 403 and 'replay' in replay.text, f'replayed request must be refused, got {replay.status_code} {replay.text[:80]}')
    stale = c.call('user1', 'GET', f'/files/{fileId}/clean', headersOverride={'X-Timestamp': repr(time.time() - 3600)})
    check(stale.status_code == 401, 'old timestamp must be refused')
    nodeUrl = f'{c.scheme}://127.0.0.1:{c.nodePorts[0]["http"]}'
    check(c.session.post(nodeUrl + '/re-encrypt', json={}, timeout=10).status_code == 401, 'unauthenticated /re-encrypt must give 401')
    check(c.session.post(nodeUrl + '/re-encrypt', json={'token': 'x', 'signature': 'y'}, timeout=10).status_code == 401, 'bad token must give 401')
    check(c.session.post(nodeUrl + '/chunk-epoch', json={'token': 'x', 'signature': 'y'}, timeout=10).status_code == 401, 'bad token must give 401')
    print('ok  authentication (no signature, replay, stale timestamp, enrolment, worker node tokens)')

    # --- tampered upload is refused by the worker node
    nodes = user1.getWorkerNodes()
    chunk = sorted(meta['chunks'].values(), key=lambda ch: ch['index'])[0]
    size = min(CHUNK, len(data))
    encMeta = user1.engine.genEncryptionMeta()
    ciphertext = user1.engine.encrypt(bytes(updated[:size]), encMeta)
    digest = base64.b64encode(hashlib.sha256(ciphertext).digest()).decode()
    token = user1.request('POST', '/permission-signature', {
        'fileId': fileId, 'chunkId': chunk['id'], 'size': size, 'workerNodeIds': chunk['workerNodeIds'],
        'ciphertextHash': digest, 'operation': 'write', 'encryptionMeta': encMeta.toDict()})
    tampered = bytearray(ciphertext)
    tampered[len(tampered) // 2] ^= 0x01
    context = net.client_tls_context({'tls': {'enabled': c.tls, 'ca': c.ca}}, '/')
    nodeIndex = c.nodeFor(chunk, nodes)
    sock = net.connect('127.0.0.1', c.nodePorts[nodeIndex]['upload'], context)
    net.send_json(sock, dict(token, fileId=fileId, chunkId=chunk['id'], dataLen=len(tampered)))
    check(net.recv_json(sock).get('ok'), 'upload metadata should be accepted')
    net.send_blob(sock, bytes(tampered))
    reply = net.recv_json(sock)
    sock.close()
    check(not reply.get('ok') and 'hash' in reply.get('error', ''), f'tampered ciphertext must be refused, got {reply}')
    # the write is pending until the worker node is asked: no key is handed out meanwhile
    busy = c.call('user3', 'GET', f'/files/{fileId}')
    check(busy.status_code == 409, f'a chunk with a pending write must not be readable, got {busy.status_code}')
    user1.request('POST', '/chunks/state', {'fileId': fileId, 'chunkId': chunk['id'], 'state': 'aborted'})
    c.waitFor(lambda: c.clean(fileId), 30, 'file clean after a refused write')
    out = user3.downloadFile(fileId, os.path.join(tmp, 'after-tamper'))
    with open(out, 'rb') as f:
        check(f.read() == bytes(updated), 'stored content changed after a refused upload')
    print('ok  worker node refuses a ciphertext that does not match the TA-signed hash')

    # --- revocation: denied by the TA, old token useless at the worker node
    nodes = user1.getWorkerNodes()
    silentMeta = metaOf('user3', fileId)
    firstChunk = sorted(silentMeta['chunks'].values(), key=lambda ch: ch['index'])[0]
    nodeIndex = c.nodeFor(firstChunk, nodes)
    revoked = user1.revokeUserAccess('user3', fileId)
    check(revoked['chunksScheduledForReEncryption'] == nChunks, f'revocation must rotate every chunk, got {revoked}')
    expectError(403, lambda: user3.downloadFile(fileId, os.path.join(tmp, 'revoked')))
    time.sleep(WINDOW + 2 + SKEW)   # let the rotations run and the access window close
    c.waitFor(lambda: c.clean(fileId), 60, 'file clean after revocation')
    for epoch in (firstChunk['epoch'], firstChunk['epoch'] + 1):
        reply, blob = c.fetchChunk(nodeIndex, fileId, firstChunk['id'], epoch, silentMeta['token'], silentMeta['signature'])
        check(not reply.get('ok') and blob is None, f'revoked user must not get chunk data with the old token (epoch {epoch}): {reply}')
        check(reply.get('code') in ('unauthorized', 'chunk_rotated'), f'unexpected reply {reply}')
    check(b'expired' in json.dumps(reply).encode() or reply.get('code') == 'chunk_rotated', f'old token should be expired, got {reply}')
    out = user1.downloadFile(fileId, os.path.join(tmp, 'after-revoke'))
    with open(out, 'rb') as f:
        check(f.read() == bytes(updated), 'owner must still read the file after a revocation')
    user1.grantUserAccess('user3', fileId, 'r')
    out = user3.downloadFile(fileId, os.path.join(tmp, 're-granted'))
    with open(out, 'rb') as f:
        check(f.read() == bytes(updated), 're-granted reader must read the file')
    print('ok  revocation (403 at the TA, old token refused by the worker node) and re-grant')

    # --- silent reader: keys handed out but never reported -> rotation at the deadline anyway
    before = metaOf('user2', fileId)
    time.sleep(WINDOW + 1 + SKEW)
    c.waitFor(lambda: c.clean(fileId), 60, 'file clean after the deadline')
    after = metaOf('user2', fileId)
    check(all(before['chunks'][cid]['encryptionMeta']['secret'] != after['chunks'][cid]['encryptionMeta']['secret']
              for cid in before['chunks']), 'keys must have been rotated at the deadline although nobody reported')
    check(all(before['chunks'][cid]['epoch'] + 1 == after['chunks'][cid]['epoch'] for cid in before['chunks']), 'epochs must advance by one')
    firstChunk = sorted(before['chunks'].values(), key=lambda ch: ch['index'])[0]
    reply, blob = c.fetchChunk(c.nodeFor(firstChunk, nodes), fileId, firstChunk['id'], firstChunk['epoch'] + 1,
                               before['token'], before['signature'])
    check(not reply.get('ok') and blob is None and 'expired' in json.dumps(reply), f'token must expire with the window: {reply}')
    print('ok  hard deadline: silent reader loses access and keys rotate anyway')

    # --- concurrent readers
    for _ in range(3):
        c.waitFor(lambda: c.clean(fileId), 60, 'file clean before concurrent reads')
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            outs = list(pool.map(lambda u: u.downloadFile(fileId, os.path.join(tmp, f'conc-{u.username}')),
                                 (user1, user2, user3)))
        for out in outs:
            with open(out, 'rb') as f:
                check(f.read() == bytes(updated), f'concurrent read produced wrong content ({out})')
    print('ok  three concurrent readers (x3), all got the right content')

    # --- TA restart: state survives
    c.stop('ta')
    c.start('ta')
    out = user2.downloadFile(fileId, os.path.join(tmp, 'after-restart'))
    with open(out, 'rb') as f:
        check(f.read() == bytes(updated), 'content differs after a TA restart')
    print('ok  TA restart: files, keys and users survive')

    # --- rotation in flight while the TA stops: reconciled at start-up
    small = os.path.join(tmp, 'small')
    with open(small, 'wb') as f:
        f.write(os.urandom(2 * CHUNK + 77))
    smallId = user1.uploadFile(small, '/tmp', 'small', 'user2', 'user1')
    c.waitFor(lambda: c.clean(smallId), 60, 'small file clean')
    c.stop('wn0')
    c.stop('wn1')
    c.call('user2', 'GET', f'/files/{smallId}')           # open the windows; nobody reports, nodes are down
    time.sleep(WINDOW + 2)                                   # deadline passes, rotations fail, chunks stay locked
    check(not c.clean(smallId), 'chunks must stay locked while the nodes are unreachable')
    c.stop('ta')                                             # TA stops with rotations in flight
    threading.Thread(target=c.start, args=('wn0',)).start()
    threading.Thread(target=c.start, args=('wn1',)).start()
    c.start('ta')
    c.waitFor(lambda: c.clean(smallId), 90, 'small file clean after recovery')
    out = user2.downloadFile(smallId, os.path.join(tmp, 'recovered'))
    with open(small, 'rb') as a, open(out, 'rb') as b:
        check(a.read() == b.read(), 'content differs after recovering an in-flight rotation')
    print('ok  rotation in flight at TA shutdown is reconciled after the restart')

    # --- encrypted state at rest
    stateDir = os.path.join(c.root, 'TA', 'state')
    blob = open(os.path.join(stateDir, 'state.enc'), 'rb').read()
    wal = open(os.path.join(stateDir, 'wal.enc'), 'rb').read()
    secret = secrets1[next(iter(secrets1))].encode()
    check(secret not in blob and secret not in wal and secret not in open(os.path.join(stateDir, 'state.key'), 'rb').read(),
          'chunk keys must not appear in clear text in the state files')
    keyMode = os.stat(os.path.join(stateDir, 'state.key')).st_mode & 0o777
    check(keyMode == 0o600, f'state key must be mode 0600, got {keyMode:o}')
    print('ok  TA state is encrypted at rest')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--policy', default='strict', choices=('strict', 'lazy', 'ttl-afu'))
    parser.add_argument('--no-tls', action='store_true')
    parser.add_argument('--keep', action='store_true', help='keep the temporary directory on failure')
    args = parser.parse_args()
    root = tempfile.mkdtemp(prefix='reenc-e2e-')
    cluster = Cluster(root, args.policy, not args.no_tls)
    print(f'policy={args.policy} tls={not args.no_tls} dir={root}')
    failed = False
    try:
        cluster.start('ta')
        cluster.start('wn0')
        cluster.start('wn1')
        scenario(cluster, f'policy: {args.policy}')
    except Exception as e:
        failed = True
        print(f'\nFAILED: {type(e).__name__}: {e}')
    finally:
        cluster.stopAll()
        if failed or args.keep:
            print(f'logs and state kept in {root}')
        else:
            shutil.rmtree(root, ignore_errors=True)
    print('\nE2E FAILED' if failed else '\nE2E PASSED')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
