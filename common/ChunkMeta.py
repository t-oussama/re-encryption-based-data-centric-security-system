"""Per-chunk and per-file metadata kept by the TA."""
import base64


def _b64(data):
    return base64.b64encode(data).decode('ascii') if data is not None else None


def _unb64(text):
    return base64.b64decode(text) if text is not None else None


class PendingRotation:
    """A re-encryption handed to a worker node but not confirmed yet.

    It is written to the write-ahead log before the worker node is called, so a TA
    crash between the two steps can be reconciled at start-up.
    """

    def __init__(self, oldSecret, newSecret, rk, iv, epochFrom, epochTo):
        self.oldSecret = bytes(oldSecret)
        self.newSecret = bytes(newSecret)
        self.rk = rk
        self.iv = bytes(iv)
        self.epochFrom = int(epochFrom)
        self.epochTo = int(epochTo)

    def toDict(self):
        return {'oldSecret': _b64(self.oldSecret), 'newSecret': _b64(self.newSecret), 'rk': self.rk,
                'iv': _b64(self.iv), 'epochFrom': self.epochFrom, 'epochTo': self.epochTo}

    @staticmethod
    def fromDict(d):
        return PendingRotation(_unb64(d['oldSecret']), _unb64(d['newSecret']), d['rk'], _unb64(d['iv']),
                               d['epochFrom'], d['epochTo'])


class PendingWrite:
    """A chunk write the TA signed but that the worker node has not confirmed yet.

    The new key material is committed only once the node reports the new content (or the
    client does); otherwise the previous state is restored. `previous` keeps that state.
    """

    def __init__(self, meta, size, workerNodeIds, epoch, previous, expires):
        self.meta = meta                  # EncryptionMeta
        self.size = int(size)
        self.workerNodeIds = list(workerNodeIds)
        self.epoch = int(epoch)           # epoch the node will record for the new content
        self.previous = previous          # (EncryptionMeta, size, workerNodeIds, epoch)
        self.expires = float(expires)

    def toDict(self):
        previousMeta, previousSize, previousNodes, previousEpoch = self.previous
        return {
            'meta': self.meta.toDict(), 'size': self.size, 'workerNodeIds': self.workerNodeIds,
            'epoch': self.epoch, 'expires': self.expires,
            'previous': [previousMeta.toDict() if previousMeta else None, previousSize, list(previousNodes), previousEpoch],
        }

    @staticmethod
    def fromDict(d):
        from common.encryption_engine.EncryptionEngine import EncryptionMeta
        previousMeta, previousSize, previousNodes, previousEpoch = d['previous']
        meta = EncryptionMeta.fromDict(d['meta'])
        previous = (EncryptionMeta.fromDict(previousMeta) if previousMeta else None, previousSize, previousNodes, previousEpoch)
        return PendingWrite(meta, d['size'], d['workerNodeIds'], d['epoch'], previous, d['expires'])


class ChunkMeta:
    def __init__(self, chunkId, workerNodeIds=None, state=None, encryptionMeta=None, size=None):
        self.id = chunkId
        self.workerNodeIds = list(workerNodeIds or [])
        self.state = state
        self.encryptionMeta = encryptionMeta
        self.size = size                 # plaintext length in bytes
        self.epoch = 0                   # bumped by every rotation and overwrite; mirrored by the worker node
        self.lastAccessTime = None
        self.dirty = False               # a rotation is in progress (or failed and awaits retry)
        self.keyReleasedAt = None        # first time the current secret was handed to a client
        self.releasedTo = set()          # readIds that still hold the current secret
        self.pending = None              # PendingRotation while a rotation is in flight
        self.pendingWrite = None         # PendingWrite between signing a write token and its confirmation
        self.confirmingWrite = False     # a worker thread is checking a pending write with the node
        self.lastWriter = None           # user that wrote the current content

    def toDict(self, includeSecrets=False):
        meta = self.encryptionMeta.toDict() if (includeSecrets and self.encryptionMeta is not None) else None
        return {
            'id': self.id,
            'workerNodeIds': list(self.workerNodeIds),
            'state': self.state,
            'size': self.size,
            'epoch': self.epoch,
            'dirty': self.dirty,
            'encryptionMeta': meta,
        }

    def toState(self):
        """Complete serialisation for the encrypted TA state file."""
        return {
            'id': self.id,
            'workerNodeIds': list(self.workerNodeIds),
            'state': self.state,
            'size': self.size,
            'epoch': self.epoch,
            'lastAccessTime': self.lastAccessTime,
            'keyReleasedAt': self.keyReleasedAt,
            'releasedTo': sorted(self.releasedTo),
            'lastWriter': self.lastWriter,
            'encryptionMeta': self.encryptionMeta.toDict() if self.encryptionMeta is not None else None,
            'pending': self.pending.toDict() if self.pending is not None else None,
            'pendingWrite': self.pendingWrite.toDict() if self.pendingWrite is not None else None,
        }

    @staticmethod
    def fromState(d):
        from common.encryption_engine.EncryptionEngine import EncryptionMeta
        meta = EncryptionMeta.fromDict(d['encryptionMeta']) if d.get('encryptionMeta') else None
        chunk = ChunkMeta(d['id'], d['workerNodeIds'], d['state'], meta, d['size'])
        chunk.epoch = int(d.get('epoch', 0))
        chunk.lastAccessTime = d.get('lastAccessTime')
        chunk.keyReleasedAt = d.get('keyReleasedAt')
        chunk.releasedTo = set(d.get('releasedTo', []))
        chunk.lastWriter = d.get('lastWriter')
        if d.get('pending'):
            chunk.pending = PendingRotation.fromDict(d['pending'])
            chunk.dirty = True
        if d.get('pendingWrite'):
            chunk.pendingWrite = PendingWrite.fromDict(d['pendingWrite'])
        return chunk


class FileMeta:
    def __init__(self, name, path, size, chunks, permissions, owner=None):
        self.name = name
        self.path = path
        self.size = int(size)         # total plaintext size in bytes
        self.chunks = chunks          # chunkId -> ChunkMeta, in file order
        self.permissions = permissions  # {'r': [users], 'w': [users]}; write access implies read access
        self.owner = owner

    def readers(self):
        return list(dict.fromkeys(self.permissions['r'] + self.permissions['w']))

    def toDict(self, includeSecrets=False):
        return {
            'name': self.name,
            'path': self.path,
            'size': self.size,
            'owner': self.owner,
            'permissions': {'r': list(self.permissions['r']), 'w': list(self.permissions['w'])},
            # `index` is the position of the chunk in the file: clients must not rely on JSON key order
            'chunks': {chunkId: dict(chunk.toDict(includeSecrets), index=index)
                       for index, (chunkId, chunk) in enumerate(self.chunks.items())},
        }

    def toState(self):
        return {
            'name': self.name,
            'path': self.path,
            'size': self.size,
            'owner': self.owner,
            'permissions': {'r': list(self.permissions['r']), 'w': list(self.permissions['w'])},
            'chunks': [chunk.toState() for chunk in self.chunks.values()],
        }

    @staticmethod
    def fromState(d):
        chunks = {}
        for chunkState in d['chunks']:
            chunk = ChunkMeta.fromState(chunkState)
            chunks[chunk.id] = chunk
        return FileMeta(d['name'], d['path'], d['size'], chunks,
                        {'r': list(d['permissions']['r']), 'w': list(d['permissions']['w'])}, d.get('owner'))
