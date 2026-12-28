"""Framed TCP helpers (optionally TLS) and URL helpers shared by all nodes.

Wire format on the chunk sockets:
    frames   : [4-byte big-endian length][payload]            (JSON control messages)
    data     : [8-byte big-endian length][raw bytes]          (ciphertext transfer)
"""
import json
import socket
import ssl
import struct

import requests

MAX_FRAME = 16 * 1024 * 1024


class ProtocolError(Exception):
    """The peer violated the wire protocol."""


def send_frame(sock, data):
    sock.sendall(struct.pack('>I', len(data)) + data)


def recv_exact(sock, count):
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError('connection closed by peer')
        buf += chunk
    return bytes(buf)


def recv_frame(sock, max_len=MAX_FRAME):
    (length,) = struct.unpack('>I', recv_exact(sock, 4))
    if length > max_len:
        raise ProtocolError(f'frame of {length} bytes exceeds the {max_len} byte limit')
    return recv_exact(sock, length)


def send_json(sock, obj):
    send_frame(sock, json.dumps(obj).encode('utf-8'))


def recv_json(sock):
    return json.loads(recv_frame(sock).decode('utf-8'))


def send_blob(sock, data):
    sock.sendall(struct.pack('>Q', len(data)) + data)


def recv_blob(sock):
    (length,) = struct.unpack('>Q', recv_exact(sock, 8))
    if length > MAX_FRAME:
        raise ProtocolError(f'blob of {length} bytes exceeds the {MAX_FRAME} byte limit')
    return recv_exact(sock, length)


# ---------------------------------------------------------------- TLS / HTTP

def _resolve(cfg, base_dir, path_key):
    import os
    path = cfg.get(path_key)
    if path is None:
        return None
    return os.path.normpath(os.path.join(base_dir, os.path.expanduser(path)))


def server_tls_context(cfg, base_dir):
    """SSLContext for a server, or None when TLS is disabled."""
    tls = cfg.get('tls') or {}
    if not tls.get('enabled'):
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(_resolve(tls, base_dir, 'cert'), _resolve(tls, base_dir, 'key'))
    return context


def client_tls_context(cfg, base_dir):
    """SSLContext for a client verifying servers against the configured CA."""
    tls = cfg.get('tls') or {}
    if not tls.get('enabled'):
        return None
    context = ssl.create_default_context(cafile=_resolve(tls, base_dir, 'ca'))
    # nodes are addressed by IP/host names that need not match the certificate
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def scheme(cfg):
    return 'https' if (cfg.get('tls') or {}).get('enabled') else 'http'


def connect(host, port, tls_context=None, timeout=60):
    """Open a client TCP connection, wrapped in TLS when a context is given."""
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    if tls_context is not None:
        try:
            sock = tls_context.wrap_socket(sock, server_hostname=host)
        except (ssl.SSLError, OSError):
            sock.close()
            raise
    return sock


def http_session(cfg, base_dir):
    """requests.Session that verifies the TA/worker node certificates when TLS is on."""
    session = requests.Session()
    tls = cfg.get('tls') or {}
    session.verify = _resolve(tls, base_dir, 'ca') if tls.get('enabled') else True
    return session
