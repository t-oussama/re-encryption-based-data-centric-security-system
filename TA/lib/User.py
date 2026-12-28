from Crypto.PublicKey import RSA


class User:
    def __init__(self, username: str, pubKey: RSA.RsaKey, permission: str):
        if permission not in ('R', 'W', 'A'):
            raise ValueError(f"unknown permission '{permission}' (expected R, W or A)")
        self.username = username
        self.pubKey = pubKey
        self.permission = permission

    def can(self, operation):
        """System-level role check: 'R' (read), 'W' (create files), 'A' (administrate)."""
        if operation == 'A':
            return self.permission == 'A'
        if operation == 'W':
            return self.permission in ('A', 'W')
        return True

    def toState(self):
        return {'username': self.username, 'permission': self.permission,
                'publicKey': self.pubKey.export_key('PEM').decode('ascii')}

    @staticmethod
    def fromState(d):
        return User(d['username'], RSA.import_key(d['publicKey']), d['permission'])
