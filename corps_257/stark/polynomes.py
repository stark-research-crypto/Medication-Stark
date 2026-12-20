"""Polynômes à coefficients dans F_p : NTT, interpolation, évaluation."""
from .parametres import P
from .corps import inv, root


def ntt(a, w):
    n = len(a)
    if n == 1:
        return [a[0] % P]
    w2 = w * w % P
    e, o = ntt(a[0::2], w2), ntt(a[1::2], w2)
    out = [0] * n
    x, h = 1, n // 2
    for i in range(h):
        t = x * o[i] % P
        out[i] = (e[i] + t) % P
        out[i + h] = (e[i] - t) % P
        x = x * w % P
    return out


def interp(vals, shift=1):
    """Coefficients du polynôme qui prend les valeurs vals sur shift·<w_n>."""
    n = len(vals)
    c = ntt(vals, inv(root(n)))
    ni, si, s = inv(n), inv(shift), 1
    out = []
    for v in c:
        out.append(v * ni % P * s % P)
        s = s * si % P
    return out


def evaluate(coef, shift, m):
    """Valeurs du polynôme sur shift·<w_m>."""
    a = list(coef) + [0] * (m - len(coef))
    s, b = 1, []
    for v in a[:m]:
        b.append(v * s % P)
        s = s * shift % P
    return ntt(b, root(m))


def poly_at(coef, x):
    r = 0
    for c in reversed(coef):
        r = (r * x + c) % P
    return r
