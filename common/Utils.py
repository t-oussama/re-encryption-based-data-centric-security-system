def xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError('Expected both xor parameters to have the same length')
    return bytes(x ^ y for x, y in zip(a, b))


def toDict(dictionary, func):
    return {key: func(dictionary[key]) for key in dictionary}
