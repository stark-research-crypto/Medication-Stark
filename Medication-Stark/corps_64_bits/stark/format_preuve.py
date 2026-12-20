"""Format binaire canonique de la preuve : disposition, longueur exacte, lecture."""
import math
from .parametres import P
from .options import Options, sizes

ENTETE = 4


class Rejet(Exception):
    pass


def layout(n, o):
    """Zones de la preuve, positions des éléments de corps (pour le fuzzing) et longueur totale."""
    m, d, L = sizes(n, o)
    dep = int(math.log2(m))
    zones, fe, off = [], [], 0

    def zone(nom, taille):
        nonlocal off
        zones.append((nom, off, off + taille))
        off += taille

    zone("en-tête", ENTETE)
    zone("racines T,H", 64)
    fe += [off + 8 * t for t in range(4)]
    zone("valeurs OOD", 32)
    zone("racines FRI", 32 * (L - 1))
    fe += [off + 8 * t for t in range(m >> L)]
    zone("couche finale", 8 * (m >> L))
    debut = off
    for _ in range(o.q):
        for _ in range(4):
            fe.append(off)
            off += 8 + 32 * dep
        for k in range(1, L):
            for _ in range(2):
                fe.append(off)
                off += 8 + 32 * (dep - k)
    zones.append(("ouvertures", debut, off))
    return zones, fe, off


def proof_len(n, o):
    return layout(n, o)[2]


def parse(b, n_expected=16):
    if len(b) < ENTETE:
        raise Rejet("deserialisation")
    n, q, beta = int.from_bytes(b[0:2], "little"), b[2], b[3]
    if n != n_expected or beta not in (2, 4, 8, 16, 32) or not 1 <= q <= 128 or n * beta < 4 * n:
        raise Rejet("deserialisation")
    o = Options(q, beta)
    if len(b) != proof_len(n, o):
        raise Rejet("deserialisation")
    m, d, L = sizes(n, o)
    dep = int(math.log2(m))
    pos = [ENTETE]

    def rd(k):
        s = b[pos[0]:pos[0] + k]
        pos[0] += k
        return s

    def fe():
        v = int.from_bytes(rd(8), "little")
        if v >= P:
            raise Rejet("deserialisation")
        return v

    pr = {"n": n, "o": o, "rT": rd(32), "rH": rd(32), "ood": [fe() for _ in range(4)],
          "roots": [rd(32) for _ in range(L - 1)], "final": [fe() for _ in range(m >> L)], "q": []}
    for _ in range(q):
        e = {"T": [], "H": [], "F": []}
        for key in ("T", "H"):
            for _ in range(2):
                e[key].append((fe(), [rd(32) for _ in range(dep)]))
        for k in range(1, L):
            e["F"].append([(fe(), [rd(32) for _ in range(dep - k)]) for _ in range(2)])
        pr["q"].append(e)
    return pr
