"""Authentication helpers shared by the TA, worker nodes and clients.

Two mechanisms live here:

* Request signatures: every client request to the TA carries an RSA signature over
  (actor, timestamp, nonce, method, path, body hash), so a captured header set cannot be
  replayed against another route and cannot be reused at all (nonce cache + time window).
* Operation tokens: short-lived RSA-signed tokens issued by the TA and verified by the
  worker nodes. A token is bound to one operation, one user, one file/chunk and an expiry.
"""
import base64
import hashlib
import json
import threading
import time
import uuid

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

REQUEST_FORMAT = 'v1'
TOKEN_VERSION = 1


class AuthError(Exception):
    """A request or token failed authentication, is malformed, or has expired."""


# ---------------------------------------------------------------- request signatures

def canonical_request(actor, timestamp, nonce, method, path, body=b''):
    return '\n'.join([
        REQUEST_FORMAT,
        str(actor),
        str(timestamp),
        str(nonce),
        method.upper(),
        path,
        hashlib.sha256(body).hexdigest(),
    ])


def sign_bytes(key, data):
    return base64.b64encode(pkcs1_15.new(key).sign(SHA256.new(data))).decode('ascii')


def signed_headers(key, actor, method, path, body=b''):
    """Headers authenticating `actor` for exactly this method, path and body."""
    timestamp = repr(time.time())  # full precision: the TA re-hashes the very same string
    nonce = uuid.uuid4().hex
    signature = sign_bytes(key, canonical_request(actor, timestamp, nonce, method, path, body).encode('utf-8'))
    return {'X-Actor': actor, 'X-Timestamp': timestamp, 'X-Nonce': nonce, 'X-Signature': signature}


def verify_request_signature(key, headers, method, path, body=b'', max_skew=5.0, now=None):
    """Verify signature and time window. Returns (actor, nonce); raises AuthError.

    Replay protection is completed by the caller with NonceCache.check_and_add(nonce).
    """
    now = time.time() if now is None else now
    try:
        actor = headers['X-Actor']
        timestamp = headers['X-Timestamp']
        nonce = headers['X-Nonce']
        signature = headers['X-Signature']
    except KeyError as e:
        raise AuthError(f'missing authentication header {e.args[0]}') from None
    if not actor or not nonce:
        raise AuthError('empty authentication headers')
    try:
        ts = float(timestamp)
    except ValueError:
        raise AuthError('invalid timestamp') from None
    if abs(now - ts) > max_skew:
        raise AuthError('timestamp outside the accepted window')
    expected = canonical_request(actor, timestamp, nonce, method, path, body).encode('utf-8')
    try:
        signature = base64.b64decode(signature, validate=True)
        pkcs1_15.new(key).verify(SHA256.new(expected), signature)
    except (ValueError, TypeError) as e:
        raise AuthError(f'invalid signature ({type(e).__name__})') from None
    return actor, nonce


class NonceCache:
    """Remembers nonces for a TTL so the same signed request cannot be replayed."""

    def __init__(self, ttl):
        self.ttl = float(ttl)
        self._seen = {}
        self._lock = threading.Lock()

    def check_and_add(self, nonce, now=None):
        now = time.time() if now is None else now
        with self._lock:
            cutoff = now - self.ttl
            if len(self._seen) > 1024:
                for key in [k for k, t in self._seen.items() if t < cutoff]:
                    del self._seen[key]
            if nonce in self._seen:
                return False
            self._seen[nonce] = now
            return True


# ---------------------------------------------------------------- operation tokens

def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).decode('ascii')


def _b64url_decode(text):
    try:
        return base64.urlsafe_b64decode(text.encode('ascii') + b'=' * (-len(text) % 4))
    except Exception as e:
        raise AuthError('malformed token') from e


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')


def issue_token(key, payload, operation, expires, **fields):
    """Create a signed token. `expires` is a unix timestamp (float)."""
    body = {'v': TOKEN_VERSION, 'op': operation, 'expires': float(expires), 'nonce': uuid.uuid4().hex}
    body.update(fields)
    data = canonical_json(body)
    return {'token': _b64url_encode(data), 'signature': sign_bytes(key, data)}


def verify_token(key, token, signature):
    """Verify a token's signature and return its payload."""
    try:
        data = _b64url_decode(token)
        sig = base64.b64decode(signature, validate=True)
        pkcs1_15.new(key).verify(SHA256.new(data), sig)
        payload = json.loads(data.decode('utf-8'))
    except AuthError:
        raise
    except Exception as e:
        raise AuthError(f'invalid token ({type(e).__name__})') from None
    if not isinstance(payload, dict) or payload.get('v') != TOKEN_VERSION:
        raise AuthError('unsupported token')
    return payload


def check_token(payload, operation, now=None, skew=5.0, **expected):
    """Check operation, expiry and the expected field values of a verified payload."""
    now = time.time() if now is None else now
    if payload.get('op') != operation:
        raise AuthError(f"token is not valid for operation '{operation}'")
    try:
        expires = float(payload['expires'])
    except (KeyError, TypeError, ValueError):
        raise AuthError('token without expiry') from None
    if expires + skew <= now:
        raise AuthError('token expired')
    for name, value in expected.items():
        if payload.get(name) != value:
            raise AuthError(f'token is not valid for this {name}')


def load_key(path):
    with open(path, 'r') as f:
        return RSA.import_key(f.read())


def generate_key(bits=2048):
    return RSA.generate(bits)
