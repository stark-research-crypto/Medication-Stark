"""Transcript Fiat-Shamir : il commence par les paramètres, y et le contexte ctx."""
from . import parametres as PM
from .parametres import P
from .merkle import H


class Transcript:
    def __init__(self, ctx, o, n, bind_context=True):
        seed = b"STARK16|XOR-LFSR-v1|" + P.to_bytes(8, "little") + PM.EXT_K.to_bytes(1, "little") \
               + PM.EXT_C.to_bytes(8, "little") + n.to_bytes(4, "little") + bytes([o.q, o.beta])
        seed += ctx.encode() if bind_context else ctx.y.to_bytes(8, "little")
        self.st, self.ctr = H(seed), 0

    def absorb(self, b):
        self.st, self.ctr = H(self.st + b), 0

    def _draw(self):
        self.ctr += 1
        return H(self.st + self.ctr.to_bytes(4, "little"))

    def field(self):
        if P < 1 << 32:
            return int.from_bytes(self._draw(), "little") % P
        while True:
            v = int.from_bytes(self._draw()[:8], "little")
            if v < P:
                return v

    def index(self, m):
        return int.from_bytes(self._draw()[:8], "little") % m
