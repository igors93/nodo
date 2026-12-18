"""Canonical binary primitives used by the independent replay engine."""

from functools import lru_cache
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ZERO = bytes(32)
U64_MAX = (1 << 64) - 1
I64_MAX = (1 << 63) - 1


class Reject(Exception):
    """The first protocol rule the candidate violates."""


def require(condition, code):
    if not condition:
        raise Reject(code)


def checked(value, code="SUPPLY"):
    require(0 <= value <= U64_MAX, code)
    return value


def digest(domain, data=b""):
    return sha256(b"NODO/V1/" + domain.encode("ascii") + b"\0" + data).digest()


@lru_cache(maxsize=1024)
def valid_key(encoded):
    """Check canonical Ed25519 point encoding and nonidentity subgroup membership."""
    if len(encoded) != 32:
        return False
    p = (1 << 255) - 19
    d = (-121665 * pow(121666, -1, p)) % p
    sign, y = divmod(int.from_bytes(encoded, "little"), 1 << 255)
    if y >= p or y == 1:
        return False
    square = (y * y - 1) * pow(1 + d * y * y, -1, p) % p
    x = pow(square, (p + 3) // 8, p)
    if x * x % p != square:
        x = x * pow(2, (p - 1) // 4, p) % p
    if x * x % p != square or (not x and sign):
        return False
    if x % 2 != sign:
        x = p - x

    def add(left, right):
        # Projective coordinates (X:Y:Z) avoid inversion in the scalar loop.
        x1, y1, z1 = left
        x2, y2, z2 = right
        z = z1 * z2 % p
        xx, yy = x1 * x2 % p, y1 * y2 % p
        term = d * xx * yy % p
        a, b = (z * z - term) % p, (z * z + term) % p
        return (z * a * (x1 * y2 + y1 * x2) % p, z * b * (yy + xx) % p, a * b % p)

    point = x, y, 1
    acc = 0, 1, 1
    order = (1 << 252) + 27742317777372353535851937790883648493
    for bit in bin(order)[2:]:
        acc = add(acc, acc)
        if bit == "1":
            acc = add(acc, point)
    return acc[0] == 0 and acc[1] == acc[2] != 0


def verify(key, domain, data, code):
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            data[-64:], digest(domain, data[:-64])
        )
    except (InvalidSignature, ValueError) as error:
        raise Reject(code) from error


def u8(value):
    return value.to_bytes(1, "big")


def u16(value):
    return value.to_bytes(2, "big")


def u32(value):
    return value.to_bytes(4, "big")


def u64(value):
    return checked(value).to_bytes(8, "big")


def i64(value):
    require(-1 - I64_MAX <= value <= I64_MAX, "HEIGHT")
    return value.to_bytes(8, "big", signed=True)


def blob(data):
    return u32(len(data)) + data


def array(items):
    require(len(items) <= 1048576, "SIZE")
    return u32(len(items)) + b"".join(items)


def obj(kind, data=b""):
    return b"NODO\x00\x01" + u16(kind) + data


def root(kind, items):
    """Fold adjacent pairs, carrying an unmatched right subtree unchanged."""
    if not items:
        return digest("MERKLE-EMPTY/" + kind)
    hashes = [digest("MERKLE-LEAF/" + kind, u32(i) + v) for i, v in enumerate(items)]
    while len(hashes) > 1:
        hashes = [
            digest("MERKLE-NODE/" + kind, a + b)
            for a, b in zip(hashes[::2], hashes[1::2])
        ] + (hashes[-1:] if len(hashes) % 2 else [])
    return digest("MERKLE-ROOT/" + kind, u32(len(items)) + hashes[0])


class Reader:
    """Length-checked, single-pass decoder. A child has a separate end offset."""

    def __init__(self, data, code="ENCODING"):
        self.data = data
        self.code = code
        self.pos = 0

    def take(self, n=32):
        end = self.pos + n
        require(end <= len(self.data), self.code)
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk

    def number(self, n=8, signed=False):
        return int.from_bytes(self.take(n), "big", signed=signed)

    def blob(self):
        return self.take(self.number(4))

    def count(self, minimum_width):
        count = self.number(4)
        require(count <= 1048576, "SIZE")
        require(self.pos + minimum_width * count <= len(self.data), self.code)
        return count

    def prefix(self, kind):
        require(self.take(8) == obj(kind), self.code)

    def done(self):
        require(self.pos == len(self.data), self.code)
