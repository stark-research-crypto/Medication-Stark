"""Prouveur : honnête, ou tricheur selon la stratégie choisie (tests de solidité)."""
from .parametres import P
from .corps import root, inv, batch_inv, domain, SHIFT
from .polynomes import interp, evaluate, poly_at
from .merkle import Merkle
from .transcript import Transcript
from .options import PROD, sizes
from .air import compose, domain_inv3
from .fri import plier, couche_finale

STRATEGIES = ("honnete", "naif", "ood_force", "ood_mensonge")


def tirer_z(ts, n, xs):
    """Point hors domaine : ni dans L, ni dans le sous-groupe, ni un pôle de l'AIR."""
    xset = set(xs)
    g = root(n)
    interdits = {1, pow(g, n - 1, P), pow(g, n - 2, P)}
    while True:
        z = ts.field()
        if z not in xset and pow(z, n, P) != 1 and z not in interdits \
                and (z * g) % P not in xset and (z * g * g) % P not in xset:
            return z


def prove(trace, ctx, o=PROD, strategy="honnete", bind_context=True, record=None):
    """naif = algorithme honnête sur une fausse trace ; ood_force et ood_mensonge = tricheurs adaptatifs."""
    n = len(trace)
    m, d, L = sizes(n, o)
    beta = o.beta
    g = root(n)
    xs = domain(m)
    ts = Transcript(ctx, o, n, bind_context)

    tcoef = interp([v % P for v in trace])
    T = evaluate(tcoef, SHIFT, m)
    mt = Merkle(T)
    ts.absorb(mt.root)
    al = [ts.field() for _ in range(4)]

    I3 = domain_inv3(n, m)
    Hraw = [compose(T[i], T[(i + beta) % m], T[(i + 2 * beta) % m], xs[i], ctx.y, al, n, I3[i]) for i in range(m)]
    hcoef = interp(Hraw, SHIFT)[:d]
    Hlow = evaluate(hcoef, SHIFT, m)
    Hc = Hraw if strategy == "ood_force" else Hlow
    mh = Merkle(Hc)
    ts.absorb(mh.root)

    z = tirer_z(ts, n, xs)
    t0z, t1z, t2z = poly_at(tcoef, z), poly_at(tcoef, z * g % P), poly_at(tcoef, z * g * g % P)
    hz = poly_at(hcoef, z)
    if strategy == "ood_force":
        hz = compose(t0z, t1z, t2z, z, ctx.y, al, n)
    elif strategy == "ood_mensonge":
        k = (z - pow(g, n - 2, P)) * (z - pow(g, n - 1, P)) % P * inv(pow(z, n, P) - 1) % P
        rest = (hz - compose(t0z, t1z, t2z, z, ctx.y, [al[0], 0, al[2], al[3]], n)) % P
        t2z = (rest * inv(al[1] * k) + t0z + t1z - 2 * t0z * t1z) % P
    ood = [t0z, t1z, t2z, hz]
    ts.absorb(b"".join(v.to_bytes(8, "little") for v in ood))
    ga = [ts.field() for _ in range(4)]

    pts = [z, z * g % P, z * g * g % P]
    den = batch_inv([(x - p_) % P for x in xs for p_ in pts])
    Dv = []
    for i in range(m):
        d0, d1, d2 = den[3 * i:3 * i + 3]
        Dv.append((ga[0] * (T[i] - t0z) * d0 + ga[1] * (T[i] - t1z) * d1
                   + ga[2] * (T[i] - t2z) * d2 + ga[3] * (Hc[i] - hz) * d0) % P)

    f, trees, shift = Dv, [], SHIFT
    for k in range(L):
        if k > 0:
            tr = Merkle(f)
            trees.append((tr, f))
            ts.absorb(tr.root)
        r = ts.field()
        if record is not None:
            record.setdefault("rs", []).append(r)
        f, shift = plier(f, r, shift)
    final = couche_finale(f, shift)
    ts.absorb(b"".join(v.to_bytes(8, "little") for v in final))
    qs = [ts.index(m // 2) for _ in range(o.q)]
    if record is not None:
        record.update(dict(tcoef=tcoef, T=T, al=al, hcoef=hcoef, H=Hc, z=z, ood=ood, ga=ga, D=Dv,
                           roots=[t.root for t, _ in trees], final=final, qs=qs, rT=mt.root, rH=mh.root))

    out = bytearray()
    out += n.to_bytes(2, "little") + bytes([o.q, beta]) + mt.root + mh.root
    for v in ood:
        out += v.to_bytes(8, "little")
    for tr, _ in trees:
        out += tr.root
    for v in final:
        out += v.to_bytes(8, "little")
    for j in qs:
        for tree, vals in ((mt, T), (mh, Hc)):
            for pos in (j, j + m // 2):
                out += vals[pos].to_bytes(8, "little")
                for s in tree.path(pos):
                    out += s
        idx = j
        for tr, vals in trees:
            hk = len(vals) // 2
            jk = idx % hk
            for pos in (jk, jk + hk):
                out += vals[pos].to_bytes(8, "little")
                for s in tr.path(pos):
                    out += s
            idx = jk
    return bytes(out)
