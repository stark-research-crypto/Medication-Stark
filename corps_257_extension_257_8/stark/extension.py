"""Arithmétique de l'extension F_{p^k} = F_p[X]/(X^k - c) (ici p = 257, k = 8, c = 3).

Un élément est un tableau numpy de k coordonnées ; les opérations sont vectorisées.
"""
import numpy as np
from .parametres import P, EXT_K as K, EXT_C as C
from . import polynomes

assert (P - 1) % K == 0, "l'extension binomiale demande k | p-1"
W = pow(C, (P - 1) // K, P)
EB = 8 * K

_RED = np.zeros((K * K, K), dtype=np.int64)
for _i in range(K):
    for _j in range(K):
        _RED[_i * K + _j, (_i + _j) % K] = C if _i + _j >= K else 1
_FROB = [np.array([pow(W, i * j, P) for i in range(K)], dtype=np.int64) for j in range(K)]


def e(v):
    """Élément v du corps de base vu dans l'extension."""
    a = np.zeros(K, dtype=np.int64)
    a[0] = v % P
    return a


def mul(a, b):
    a, b = np.asarray(a, dtype=np.int64), np.asarray(b, dtype=np.int64)
    sh = np.broadcast_shapes(a.shape, b.shape)[:-1]
    o = (a[..., :, None] * b[..., None, :]).reshape(sh + (K * K,)) % P
    return (o @ _RED) % P


def smul(s, a):
    """Scalaire (ou tableau de scalaires) du corps de base × élément de l'extension."""
    return (np.asarray(s, dtype=np.int64)[..., None] * a) % P


def inv(a):
    """Inverse par la norme : a^-1 = (produit des conjugués phi^j(a), j >= 1) / N(a)."""
    a = np.asarray(a, dtype=np.int64) % P
    acc = None
    for j in range(1, K):
        f = (a * _FROB[j]) % P
        acc = f if acc is None else mul(acc, f)
    n = mul(acc, a)[..., 0]
    if np.ndim(n):
        ninv = np.vectorize(lambda v: pow(int(v), P - 2, P) if v else 0)(n)
    else:
        ninv = pow(int(n), P - 2, P)
    return smul(ninv, acc)


def epow(a, n):
    r = e(1)
    while n:
        if n & 1:
            r = mul(r, a)
        a = mul(a, a)
        n >>= 1
    return r


def to_bytes(a):
    return b"".join(int(v).to_bytes(8, "little") for v in np.asarray(a).reshape(-1))


def poly_at(coef, x):
    """Polynôme (coefficients de base ou d'extension) évalué en x de l'extension."""
    r = np.zeros(K, dtype=np.int64)
    for c in reversed(range(len(coef))):
        r = mul(r, x)
        r = (r + (e(coef[c]) if np.ndim(coef[c]) == 0 else coef[c])) % P
    return r


def cinterp(vals, shift):
    """Interpolation coordonnée par coordonnée (l'interpolation est linéaire)."""
    cols = [polynomes.interp([int(v) for v in vals[:, t]], shift) for t in range(K)]
    return np.array(cols, dtype=np.int64).T


def ceval(coef, shift, m):
    cols = [polynomes.evaluate([int(v) for v in coef[:, t]], shift, m) for t in range(K)]
    return np.array(cols, dtype=np.int64).T


def efield(ts):
    """Défi tiré dans l'extension, hors du corps de base."""
    while True:
        a = np.array([ts.field() for _ in range(K)], dtype=np.int64)
        if any(a[1:]):
            return a
