"""HTTP calls from the TA to worker nodes. Every call carries a short-lived TA-signed token."""
import base64
import logging
import time

from common import auth

log = logging.getLogger('ta.workerNode')


class WorkerNodeError(Exception):
    """A worker node rejected or failed a request."""


class WorkerNode:
    @staticmethod
    def _call(node, session, method, path, payload):
        try:
            response = session.request(method, f"{node['url']}{path}", json=payload, timeout=120)
        except Exception as e:
            raise WorkerNodeError(f'{node["id"]}: cannot reach worker node ({type(e).__name__})') from None
        if response.status_code != 200:
            raise WorkerNodeError(f'{node["id"]}: {response.status_code} {response.text[:200]}')
        return response.json()

    @staticmethod
    def reEncrypt(node, session, taKey, tokenTtl, fileId, chunkId, rk, iv, epochFrom, epochTo):
        token = auth.issue_token(taKey, None, 're-encrypt', time.time() + tokenTtl,
                                 fileId=fileId, chunkId=chunkId, epochFrom=epochFrom, epochTo=epochTo)
        payload = dict(token, rk=rk, iv=base64.b64encode(iv).decode('ascii'))
        return WorkerNode._call(node, session, 'POST', '/re-encrypt', payload)

    @staticmethod
    def chunkEpoch(node, session, taKey, tokenTtl, fileId, chunkId):
        token = auth.issue_token(taKey, None, 'epoch', time.time() + tokenTtl, fileId=fileId, chunkId=chunkId)
        return WorkerNode._call(node, session, 'POST', '/chunk-epoch', token)
