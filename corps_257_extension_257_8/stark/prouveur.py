"""Prouveur : la trace reste dans F_257, les défis et les valeurs qui en dépendent sont dans F_{257^8}."""
import numpy as np
from .parametres import P, EXT_K as K
from .corps import root, batch_inv, domain, SHIFT, INV2
from .polynomes import interp, evaluate
from .merkle import Merkle
from .transcript import Transcript
from .options import PROD, R_FINAL, sizes
from .air import compose, domain_inv3, gpow
from .extension import e, mul, smul, inv, epow, to_bytes, poly_at, cinterp, ceval, efield
from .merkle_extension import MerkleX
from .air_extension import quotients_ext, compose_ext

STRATEGIES = ("honnete", "naif", "ood_force", "ood_mensonge")
UNITE = [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]]


def tirer_z(ts):
    """Point hors domaine dans l'extension : jamais dans L ni dans le sous-groupe."""
    return efield(ts)


def prove(trace, ctx, o=PROD, strategy="honnete", bind_context=True, record=None):
    n = len(trace)
    m, d, L = sizes(n, o)
    beta = o.beta
    g = root(n)
    xs = domain(m)
    ts = Transcript(ctx, o, n, bind_context)
    ts.absorb(b"EXT" + bytes([K]))

    tcoef = interp([v % P for v in trace])
    T = evaluate(tcoef, SHIFT, m)
    mt = Merkle(T)
    ts.absorb(mt.root)
    al = [efield(ts) for _ in range(4)]

    I3 = domain_inv3(n, m)
    Q = np.array([[compose(T[i], T[(i + beta) % m], T[(i + 2 * beta) % m], xs[i], ctx.y, u, n, I3[i])
                   for u in UNITE] for i in range(m)], dtype=np.int64)
    Hraw = (Q @ np.stack(al)) % P
    hcoef = cinterp(Hraw, SHIFT)[:d]
    Hlow = ceval(hcoef, SHIFT, m)
    Hc = Hraw if strategy == "ood_force" else Hlow
    mh = MerkleX(Hc)
    ts.absorb(mh.root)

    z = tirer_z(ts)
    gz, g2z = smul(g, z), smul(g * g % P, z)
    t0z, t1z, t2z = poly_at(tcoef, z), poly_at(tcoef, gz), poly_at(tcoef, g2z)
    hz = poly_at(list(hcoef), z)
    if strategy == "ood_force":
        hz = compose_ext(t0z, t1z, t2z, z, ctx.y, al, n)
    elif strategy == "ood_mensonge":
        _, gn1, gn2 = gpow(n)
        kz = mul(mul((z - e(gn2)) % P, (z - e(gn1)) % P), inv((epow(z, n) - e(1)) % P))
        q = quotients_ext(t0z, t1z, t2z, z, ctx.y, n)
        rest = (hz - mul(al[0], q[0]) - mul(al[2], q[2]) - mul(al[3], q[3])) % P
        t2z = (mul(rest, inv(mul(al[1], kz))) + t0z + t1z - 2 * mul(t0z, t1z)) % P
    ood = [t0z, t1z, t2z, hz]
    ts.absorb(b"".join(to_bytes(v) for v in ood))
    ga = [efield(ts) for _ in range(4)]

    Xe = np.zeros((m, K), dtype=np.int64)
    Xe[:, 0] = np.array(xs, dtype=np.int64)
    den = inv(np.stack([(Xe - z) % P, (Xe - gz) % P, (Xe - g2z) % P]))
    Te = np.zeros((m, K), dtype=np.int64)
    Te[:, 0] = T
    Dv = (mul(ga[0], mul((Te - t0z) % P, den[0])) + mul(ga[1], mul((Te - t1z) % P, den[1]))
          + mul(ga[2], mul((Te - t2z) % P, den[2])) + mul(ga[3], mul((Hc - hz) % P, den[0]))) % P

    f, trees, shift, rs = Dv, [], SHIFT, []
    for k in range(L):
        if k > 0:
            tr = MerkleX(f)
            trees.append((tr, f))
            ts.absorb(tr.root)
        r = efield(ts)
        rs.append(r)
        h = len(f) // 2
        w = root(len(f))
        ix = np.array(batch_inv([shift * pow(w, i, P) % P for i in range(h)]), dtype=np.int64)
        f = smul(INV2, ((f[:h] + f[h:]) + mul(r, smul(ix, (f[:h] - f[h:]) % P))) % P)
        shift = shift * shift % P
    final = ceval(cinterp(f, shift)[:R_FINAL], shift, len(f))
    ts.absorb(to_bytes(final))
    qs = [ts.index(m // 2) for _ in range(o.q)]
    if record is not None:
        record.update(dict(tcoef=tcoef, T=T, al=al, hcoef=hcoef, H=Hc, z=z, ood=ood, ga=ga, D=Dv, rs=rs,
                           final=final, qs=qs, rT=mt.root, rH=mh.root))

    out = bytearray()
    out += n.to_bytes(2, "little") + bytes([o.q, beta, K]) + mt.root + mh.root
    for v in ood:
        out += to_bytes(v)
    for tr, _ in trees:
        out += tr.root
    out += to_bytes(final)
    for j in qs:
        for pos in (j, j + m // 2):
            out += T[pos].to_bytes(8, "little")
            for s in mt.path(pos):
                out += s
        for pos in (j, j + m // 2):
            out += to_bytes(Hc[pos])
            for s in mh.path(pos):
                out += s
        idx = j
        for tr, vals in trees:
            hk = len(vals) // 2
            jk = idx % hk
            for pos in (jk, jk + hk):
                out += to_bytes(vals[pos])
                for s in tr.path(pos):
                    out += s
            idx = jk
    return bytes(out)
