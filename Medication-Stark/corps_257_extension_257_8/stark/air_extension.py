"""Quotients de l'AIR et composition évalués en un point de l'extension."""
import numpy as np
from .parametres import P
from .air import gpow
from .extension import e, mul, inv, epow


def quotients_ext(t0, t1, t2, z, y, n):
    g, gn1, gn2 = gpow(n)
    one = e(1)
    den = np.stack([(epow(z, n) - one) % P, (z - e(gn1)) % P, (z - one) % P])
    zi, a1, a2 = inv(den)
    c1 = mul(mul(t0, (t0 - one) % P), zi)
    num2 = (t2 - t0 - t1 + 2 * mul(t0, t1)) % P
    c2 = mul(mul(mul(num2, (z - e(gn2)) % P), (z - e(gn1)) % P), zi)
    c3 = mul((t0 - e(y)) % P, a1)
    c4 = mul((t0 + t1 - mul(t0, t1) - one) % P, a2)
    return [c1, c2, c3, c4]


def compose_ext(t0, t1, t2, z, y, al, n):
    q = quotients_ext(t0, t1, t2, z, y, n)
    return sum(mul(a, c) for a, c in zip(al, q)) % P
