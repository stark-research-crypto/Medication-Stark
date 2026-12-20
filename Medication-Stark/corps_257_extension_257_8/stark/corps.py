"""Arithmétique dans le corps premier F_p et domaines multiplicatifs."""
from .parametres import P, GEN

SHIFT = GEN
INV2 = pow(2, P - 2, P)


def inv(a):
    return pow(a % P, P - 2, P)


def batch_inv(vals):
    """Inverse une liste de valeurs avec une seule exponentiation (astuce de Montgomery)."""
    pre, acc = [], 1
    for v in vals:
        pre.append(acc)
        acc = acc * v % P
    ia = inv(acc)
    out = [0] * len(vals)
    for i in range(len(vals) - 1, -1, -1):
        out[i] = ia * pre[i] % P
        ia = ia * vals[i] % P
    return out


def root(n):
    """Racine primitive n-ième de l'unité."""
    return pow(GEN, (P - 1) // n, P)


_PUISSANCES, _DOMAINES = {}, {}


def powers(m):
    """Liste 1, w, w^2, ..., w^(m-1) avec w racine m-ième."""
    if m not in _PUISSANCES:
        w, x, out = root(m), 1, []
        for _ in range(m):
            out.append(x)
            x = x * w % P
        _PUISSANCES[m] = out
    return _PUISSANCES[m]


def domain(m):
    """Domaine d'évaluation L = SHIFT·<w_m>, disjoint du sous-groupe de la trace."""
    if m not in _DOMAINES:
        w, x, xs = root(m), SHIFT, []
        for _ in range(m):
            xs.append(x)
            x = x * w % P
        _DOMAINES[m] = xs
    return _DOMAINES[m]
