"""Pliage FRI par 2 et dernière couche de degré < R_FINAL."""
from .parametres import P
from .corps import root, batch_inv, INV2
from .polynomes import interp, evaluate
from .options import R_FINAL


def plier(f, r, shift):
    """P_{k+1}(x^2) = (P_k(x) + P_k(-x))/2 + r (P_k(x) - P_k(-x))/(2x) ; renvoie (couche, nouveau décalage)."""
    h = len(f) // 2
    w = root(len(f))
    x, dom = shift, []
    for i in range(h):
        dom.append(x)
        x = x * w % P
    ix = batch_inv(dom)
    nf = [((f[i] + f[i + h]) + r * (f[i] - f[i + h]) % P * ix[i]) % P * INV2 % P for i in range(h)]
    return nf, shift * shift % P


def plier_point(lo, hi, r, x_inv):
    return ((lo + hi) + r * (lo - hi) % P * x_inv) % P * INV2 % P


def couche_finale(f, shift):
    """Meilleure approximation de degré < R_FINAL de la dernière couche."""
    return evaluate(interp(f, shift)[:R_FINAL], shift, len(f))


def degre_final_correct(final, shift):
    return not any(interp(final, shift)[R_FINAL:])
