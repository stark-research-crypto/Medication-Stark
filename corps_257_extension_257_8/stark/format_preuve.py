"""Format binaire canonique de la preuve à défis dans l'extension (k coordonnées par élément)."""
import math
import numpy as np
from .parametres import P, EXT_K as K
from .options import Options, sizes
from .extension import EB

ENTETE = 5


class Rejet(Exception):
    pass


def layout(n, o):
    """Zones de la preuve, positions des coordonnées d'éléments de corps (pour le fuzzing) et longueur totale."""
    m, d, L = sizes(n, o)
    dep = int(math.log2(m))
    zones, fe, off = [], [], 0

    def zone(nom, taille):
        nonlocal off
        zones.append((nom, off, off + taille))
        off += taille

    zone("en-tête", ENTETE)
    zone("racines T,H", 64)
    fe += [off + 8 * t for t in range(4 * K)]
    zone("valeurs OOD", 4 * EB)
    zone("racines FRI", 32 * (L - 1))
    fe += [off + 8 * t for t in range((m >> L) * K)]
    zone("couche finale", (m >> L) * EB)
    debut = off
    for _ in range(o.q):
        for _ in range(2):
            fe.append(off)
            off += 8 + 32 * dep
        for _ in range(2):
            fe += [off + 8 * t for t in range(K)]
            off += EB + 32 * dep
        for k in range(1, L):
            for _ in range(2):
                fe += [off + 8 * t for t in range(K)]
                off += EB + 32 * (dep - k)
    zones.append(("ouvertures", debut, off))
    return zones, fe, off


def proof_len(n, o):
    return layout(n, o)[2]


def parse(b, n_expected=16):
    if len(b) < ENTETE:
        raise Rejet("deserialisation")
    n, q, beta, k = int.from_bytes(b[0:2], "little"), b[2], b[3], b[4]
    if n != n_expected or k != K or beta not in (2, 4, 8, 16, 32) or not 1 <= q <= 128 \
            or n * beta < 4 * n or n * beta >= P - 1:
        raise Rejet("deserialisation")
    o = Options(q, beta)
    if len(b) != proof_len(n, o):
        raise Rejet("deserialisation")
    m, d, L = sizes(n, o)
    dep = int(math.log2(m))
    pos = [ENTETE]

    def rd(c):
        s = b[pos[0]:pos[0] + c]
        pos[0] += c
        return s

    def fe():
        v = int.from_bytes(rd(8), "little")
        if v >= P:
            raise Rejet("deserialisation")
        return v

    def ee():
        return np.array([fe() for _ in range(K)], dtype=np.int64)

    pr = {"n": n, "o": o, "rT": rd(32), "rH": rd(32), "ood": [ee() for _ in range(4)],
          "roots": [rd(32) for _ in range(L - 1)], "final": np.array([ee() for _ in range(m >> L)]), "q": []}
    for _ in range(q):
        pr["q"].append({"T": [(fe(), [rd(32) for _ in range(dep)]) for _ in range(2)],
                        "H": [(ee(), [rd(32) for _ in range(dep)]) for _ in range(2)],
                        "F": [[(ee(), [rd(32) for _ in range(dep - k)]) for _ in range(2)] for k in range(1, L)]})
    return pr
