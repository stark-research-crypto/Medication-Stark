"""Vérificateur : verrou B (point hors domaine), verrou A (Merkle), verrou C (FRI)."""
from .parametres import P, MIN_BITS
from .corps import root, batch_inv, domain, powers, SHIFT
from .merkle import check_path
from .transcript import Transcript
from .options import sizes, security_bits
from .air import compose
from .fri import plier_point, degre_final_correct
from .prouveur import tirer_z
from .format_preuve import parse, Rejet


def verify(b, ctx, min_bits=MIN_BITS, n_expected=16, bind_context=True):
    """Renvoie (True, 'acceptee') ou (False, étape du rejet)."""
    try:
        pr = parse(b, n_expected)
        n, o = pr["n"], pr["o"]
        if security_bits(n, o) < min_bits:
            raise Rejet("politique")
        m, d, L = sizes(n, o)
        g = root(n)
        xs = domain(m)
        ts = Transcript(ctx, o, n, bind_context)
        ts.absorb(pr["rT"])
        al = [ts.field() for _ in range(4)]
        ts.absorb(pr["rH"])
        z = tirer_z(ts, n, xs)
        t0z, t1z, t2z, hz = pr["ood"]
        if compose(t0z, t1z, t2z, z, ctx.y, al, n) != hz:
            raise Rejet("ood")
        ts.absorb(b"".join(v.to_bytes(8, "little") for v in pr["ood"]))
        ga = [ts.field() for _ in range(4)]
        rs = [ts.field()]
        for k in range(1, L):
            ts.absorb(pr["roots"][k - 1])
            rs.append(ts.field())
        final = pr["final"]
        ts.absorb(b"".join(v.to_bytes(8, "little") for v in final))
        qs = [ts.index(m // 2) for _ in range(o.q)]
        if not degre_final_correct(final, pow(SHIFT, 1 << L, P)):
            raise Rejet("fri_degre_final")

        pts = [z, z * g % P, z * g * g % P]
        W = powers(m)
        dens = []
        for j in qs:
            for pos in (j, j + m // 2):
                dens += [(xs[pos] - p_) % P for p_ in pts]
            idx, size, sh = j, m, SHIFT
            for k in range(L):
                dens.append(sh * W[(idx << k) % m] % P)
                size //= 2
                sh = sh * sh % P
                if k + 1 < L:
                    idx %= size // 2
        dinv = batch_inv(dens)
        per = 6 + L

        for qi, (j, e) in enumerate(zip(qs, pr["q"])):
            di = dinv[qi * per:(qi + 1) * per]
            Dv = []
            for t, pos in enumerate((j, j + m // 2)):
                tv, tp = e["T"][t]
                hv, hp = e["H"][t]
                if not check_path(pr["rT"], pos, tv, tp):
                    raise Rejet("merkle_trace")
                if not check_path(pr["rH"], pos, hv, hp):
                    raise Rejet("merkle_composition")
                d0, d1, d2 = di[3 * t:3 * t + 3]
                Dv.append((ga[0] * (tv - t0z) * d0 + ga[1] * (tv - t1z) * d1
                           + ga[2] * (tv - t2z) * d2 + ga[3] * (hv - hz) * d0) % P)
            idx, size = j, m
            lo, hi = Dv
            for k in range(L):
                folded = plier_point(lo, hi, rs[k], di[6 + k])
                size //= 2
                if k + 1 < L:
                    hk = size // 2
                    jk = idx % hk
                    pair = e["F"][k]
                    for t, pos in enumerate((jk, jk + hk)):
                        if not check_path(pr["roots"][k], pos, pair[t][0], pair[t][1]):
                            raise Rejet("fri_merkle")
                    if pair[0 if idx < hk else 1][0] != folded:
                        raise Rejet("fri_pliage")
                    lo, hi, idx = pair[0][0], pair[1][0], jk
                elif final[idx] != folded:
                    raise Rejet("fri_pliage_final")
        return True, "acceptee"
    except Rejet as r:
        return False, str(r)
    except Exception as ex:
        return False, "exception:" + type(ex).__name__
