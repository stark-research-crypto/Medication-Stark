"""Paramètres du protocole (q requêtes, facteur d'expansion beta) et niveau de sécurité."""
import math
from dataclasses import dataclass
from .parametres import P, EXT_K

R_FINAL = 4

@dataclass(frozen=True)
class Options:
    q: int = 32
    beta: int = 8


PROD = Options(32, 8)


def sizes(n, o):
    """(taille du domaine m, borne de degré d, nombre de pliages FRI L)."""
    m = n * o.beta
    d = 2 * n
    L = int(math.log2(d // R_FINAL))
    return m, d, L


def security_bits(n, o):
    """Niveau de sécurité (bits, arrondi par défaut) déduit du Théorème 1 :
    eps = (3N+1)/(|K|-|L|-|G|) + (lambda|L|+4)/|K| + rho^q, avec |K| = P^EXT_K et rho = d/|L|.
    Les termes algébriques et le terme de requêtes (conjecturé) sont additionnés."""
    m, d, L = sizes(n, o)
    K = P ** EXT_K
    alg = (3 * n + 1) / (K - m - n) + (L * m + 4) / K
    eps = alg + 2.0 ** (-o.q * math.log2(m / d))
    return max(0, int(-math.log2(eps))) if eps < 1 else 0
