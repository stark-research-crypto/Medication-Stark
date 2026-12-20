"""AIR du registre : C1 booléenneté, C2 transition XOR, C3 sortie, C4 graine non nulle."""
from .parametres import P
from .corps import root, batch_inv, domain

_G, _INV3 = {}, {}


def gpow(n):
    """(g, g^(n-1), g^(n-2)) pour le sous-groupe de la trace."""
    if n not in _G:
        g = root(n)
        _G[n] = (g, pow(g, n - 1, P), pow(g, n - 2, P))
    return _G[n]


def compose(t0, t1, t2, x, y, al, n, inv3=None):
    """Polynôme de composition en x, à partir de f(x), f(gx), f(g^2 x)."""
    g, gn1, gn2 = gpow(n)
    if inv3 is None:
        inv3 = batch_inv([(pow(x, n, P) - 1) % P, (x - gn1) % P, (x - 1) % P])
    zi, a1, a2 = inv3
    c1 = t0 * (t0 - 1) % P * zi
    c2 = (t2 - t0 - t1 + 2 * t0 * t1) % P * (x - gn2) % P * (x - gn1) % P * zi
    c3 = (t0 - y) * a1
    c4 = (t0 + t1 - t0 * t1 - 1) * a2
    return (al[0] * c1 + al[1] * c2 + al[2] * c3 + al[3] * c4) % P


def domain_inv3(n, m):
    """Inverses des dénominateurs de l'AIR sur tout le domaine L (calculés une fois)."""
    if (n, m) not in _INV3:
        g, gn1, gn2 = gpow(n)
        xs = domain(m)
        flat = batch_inv([v for x in xs for v in ((pow(x, n, P) - 1) % P, (x - gn1) % P, (x - 1) % P)])
        _INV3[(n, m)] = [flat[3 * i:3 * i + 3] for i in range(m)]
    return _INV3[(n, m)]


def violations(tr, y):
    """Contraintes violées par une trace (diagnostic hors protocole)."""
    n, v = len(tr), []
    if any(t not in (0, 1) for t in tr):
        v.append("C1")
    if any((tr[i + 2] - (tr[i] + tr[i + 1] - 2 * tr[i] * tr[i + 1])) % P for i in range(n - 2)):
        v.append("C2")
    if (tr[-1] - y) % P:
        v.append("C3")
    if (tr[0] + tr[1] - tr[0] * tr[1] - 1) % P:
        v.append("C4")
    return v


def honest_trace(j0, j1, n=16):
    """Calendrier produit par le registre à partir de la graine (j0, j1)."""
    t = [j0, j1]
    while len(t) < n:
        a, b = t[-2], t[-1]
        t.append((a + b - 2 * a * b) % P)
    return t
