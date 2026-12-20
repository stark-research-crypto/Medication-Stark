"""Vérificateur à défis dans l'extension : verrou B (hors domaine), verrou A (Merkle), verrou C (FRI)."""
import numpy as np
from .parametres import P, MIN_BITS, EXT_K as K
from .corps import root, domain, powers, inv as inv_base, SHIFT, INV2
from .merkle import check_path
from .transcript import Transcript
from .options import R_FINAL, sizes, security_bits
from .extension import mul, smul, inv, to_bytes, cinterp, efield
from .merkle_extension import check_path_ext
from .air_extension import compose_ext
from .prouveur import tirer_z
from .format_preuve import parse, Rejet


def verify(b, ctx, min_bits=None, n_expected=16, bind_context=True):
    """Renvoie (True, 'acceptee') ou (False, étape du rejet)."""
    if min_bits is None:
        min_bits = MIN_BITS
    try:
        pr = parse(b, n_expected)
        n, o = pr["n"], pr["o"]
        if security_bits(n, o) < min_bits:
            raise Rejet("politique")
        m, d, L = sizes(n, o)
        g = root(n)
        xs = domain(m)
        ts = Transcript(ctx, o, n, bind_context)
        ts.absorb(b"EXT" + bytes([K]))
        ts.absorb(pr["rT"])
        al = [efield(ts) for _ in range(4)]
        ts.absorb(pr["rH"])
        z = tirer_z(ts)
        t0z, t1z, t2z, hz = pr["ood"]
        if not np.array_equal(compose_ext(t0z, t1z, t2z, z, ctx.y, al, n), hz):
            raise Rejet("ood")
        ts.absorb(b"".join(to_bytes(v) for v in pr["ood"]))
        ga = [efield(ts) for _ in range(4)]
        rs = [efield(ts)]
        for k in range(1, L):
            ts.absorb(pr["roots"][k - 1])
            rs.append(efield(ts))
        final = pr["final"]
        ts.absorb(to_bytes(final))
        qs = [ts.index(m // 2) for _ in range(o.q)]
        if cinterp(final, pow(SHIFT, 1 << L, P))[R_FINAL:].any():
            raise Rejet("fri_degre_final")

        for j, en in zip(qs, pr["q"]):
            for t, pos in enumerate((j, j + m // 2)):
                if not check_path(pr["rT"], pos, en["T"][t][0], en["T"][t][1]):
                    raise Rejet("merkle_trace")
                if not check_path_ext(pr["rH"], pos, en["H"][t][0], en["H"][t][1]):
                    raise Rejet("merkle_composition")

        gz, g2z = smul(g, z), smul(g * g % P, z)
        pos = np.array([[j, j + m // 2] for j in qs])
        X = np.zeros(pos.shape + (K,), dtype=np.int64)
        X[..., 0] = np.array(xs, dtype=np.int64)[pos]
        Tv = np.zeros(pos.shape + (K,), dtype=np.int64)
        Tv[..., 0] = np.array([[en["T"][0][0], en["T"][1][0]] for en in pr["q"]])
        Hv = np.array([[en["H"][0][0], en["H"][1][0]] for en in pr["q"]])
        den = inv(np.stack([(X - z) % P, (X - gz) % P, (X - g2z) % P]))
        Dv = (mul(ga[0], mul((Tv - t0z) % P, den[0])) + mul(ga[1], mul((Tv - t1z) % P, den[1]))
              + mul(ga[2], mul((Tv - t2z) % P, den[2])) + mul(ga[3], mul((Hv - hz) % P, den[0]))) % P

        W = powers(m)
        for qi, (j, en) in enumerate(zip(qs, pr["q"])):
            lo, hi = Dv[qi, 0], Dv[qi, 1]
            idx, size, shift = j, m, SHIFT
            for k in range(L):
                x = shift * W[(idx << k) % m] % P
                folded = smul(INV2, ((lo + hi) + mul(rs[k], smul(inv_base(x), (lo - hi) % P))) % P)
                size //= 2
                shift = shift * shift % P
                if k + 1 < L:
                    hk = size // 2
                    jk = idx % hk
                    pair = en["F"][k]
                    for t, p_ in enumerate((jk, jk + hk)):
                        if not check_path_ext(pr["roots"][k], p_, pair[t][0], pair[t][1]):
                            raise Rejet("fri_merkle")
                    if not np.array_equal(pair[0 if idx < hk else 1][0], folded):
                        raise Rejet("fri_pliage")
                    lo, hi, idx = pair[0][0], pair[1][0], jk
                elif not np.array_equal(final[idx], folded):
                    raise Rejet("fri_pliage_final")
        return True, "acceptee"
    except Rejet as r:
        return False, str(r)
    except Exception as ex:
        return False, "exception:" + type(ex).__name__
