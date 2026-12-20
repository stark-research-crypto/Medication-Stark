"""Arbres de Merkle SHA-256 avec séparation feuille (0x00) / nœud (0x01)."""
import hashlib


def H(b):
    return hashlib.sha256(b).digest()


def leaf(v):
    return H(b"\x00" + v.to_bytes(8, "little"))


class Merkle:
    def __init__(self, vals, feuille=leaf):
        lvl = [feuille(v) for v in vals]
        self.levels = [lvl]
        while len(lvl) > 1:
            lvl = [H(b"\x01" + lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]
            self.levels.append(lvl)
        self.root = lvl[0]

    def path(self, i):
        out = []
        for lvl in self.levels[:-1]:
            out.append(lvl[i ^ 1])
            i >>= 1
        return out


def check_path(racine, i, v, path, feuille=leaf):
    h = feuille(v)
    for s in path:
        h = H(b"\x01" + (h + s if i % 2 == 0 else s + h))
        i >>= 1
    return h == racine
