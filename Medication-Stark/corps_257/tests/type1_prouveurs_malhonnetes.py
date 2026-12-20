"""TYPE 1 - Prouveurs malhonnêtes : peut-on faire accepter un calendrier faux ?

FAILLE = preuve acceptée alors que la trace viole une contrainte ou que la sortie annoncée est fausse.
Stratégies de triche appliquées à chaque calendrier non conforme :
  naif          algorithme honnête appliqué tel quel au faux calendrier
  ood_force     force le contrôle hors domaine ; la composition engagée n'est plus un polynôme
  ood_mensonge  composition de bas degré ; ment sur la valeur f(g^2 z)
"""
import os, sys, random
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
import stark as S
from outils.journal import Journal, bits
from outils.parallele import pmap

SORTIE = os.path.join(RACINE, "resultats", "type1_prouveurs_malhonnetes")
TRICHE = ("naif", "ood_force", "ood_mensonge")


def trace_de(m):
    return [(m >> i) & 1 for i in range(16)]


def essai(args):
    tr, y, o, mb = args
    ctx = S.Contexte(y=y)
    viol = S.violations(tr, y)
    out = []
    for st in (("honnete",) if not viol else TRICHE):
        ok, et = S.verifier(S.prouver(tr, ctx, o, st), ctx, min_bits=mb)
        out.append((st, ok, et))
    return tr, y, viol, out


def classe_completude(J, valides):
    J.classe("1.A", "Complétude : calendriers conformes",
             f"les {len(valides)} calendriers conformes parmi 2^16 (graines 01, 10, 11), preuve honnête, y = J15")
    for tr, y, viol, out in pmap(essai, [(t, t[-1], S.PROD, S.MIN_BITS) for t in valides], 1):
        st, ok, et = out[0]
        J.cas("1.A", f"trace={bits(tr)} y={y}", "ACCEPTE" if ok else "ERREUR", et, "doit être acceptée")
    J.resume_classe("1.A")


def classe_non_conformes(J, valides, nonconf):
    J.classe("1.B", "Tous les calendriers binaires non conformes",
             f"2^16 - {len(valides)} = {len(nonconf)} calendriers × 3 stratégies = {3 * len(nonconf)} preuves ; "
             "y = dernier bit (seules C2 et/ou C4 sont violées)")
    par_viol = {}
    for tr, y, viol, out in pmap(essai, [(t, t[-1], S.PROD, S.MIN_BITS) for t in nonconf], 256):
        key = "+".join(viol)
        par_viol.setdefault(key, [0, 0])
        par_viol[key][0] += 1
        for st, ok, et in out:
            par_viol[key][1] += ok
            J.cas("1.B", f"trace={bits(tr)} {st}", "FAILLE" if ok else "REJET", et, "viol=" + key, ligne=False)
        J.w(f"  trace={bits(tr)} viol={key:6} " + " ".join(f"{st}={et}" for st, ok, et in out))
    J.w("  répartition par contraintes violées : " +
        ", ".join(f"{k}: {v[0]} traces / {v[1]} acceptées" for k, v in sorted(par_viol.items())))
    J.resume_classe("1.B")


def classe_non_binaires(J):
    nb = [(f"XOR-valide graine ({a},{b})", S.trace_honnete(a, b))
          for a in range(17) for b in range(17) if not (a in (0, 1) and b in (0, 1))]
    nb += [(f"constante {c}", [c] * 16) for c in (1, 2, 9, S.P - 1, (S.P + 1) // 2)]
    rnd = random.Random(2026)
    nb += [(f"aléatoire #{k}", [rnd.randrange(S.P) for _ in range(16)]) for k in range(100)]
    J.classe("1.C", "Traces non binaires (la booléanité doit les fermer)",
             f"285 traces XOR-valides de graine (a,b) ∈ {{0..16}}² hors binaires, 5 constantes, "
             f"100 aléatoires : {len(nb)} traces × 3 stratégies")
    res = pmap(essai, [(t, t[-1], S.PROD, S.MIN_BITS) for _, t in nb], 16)
    for (nom, _), (tr, y, viol, out) in zip(nb, res):
        for st, ok, et in out:
            J.cas("1.C", f"{nom} {st}", "FAILLE" if ok else "REJET", et, "viol=" + "+".join(viol), ligne=False)
        J.w(f"  {nom:28} viol={'+'.join(viol):12} " + " ".join(f"{st}={et}" for st, ok, et in out))
    J.resume_classe("1.C")


def classe_fausse_sortie(J, valides):
    cas = [(t, yb, S.PROD, S.MIN_BITS) for t in valides for yb in (1 - t[-1], 2, S.P - 1)]
    J.classe("1.D", "Affirmation fausse (calendrier conforme, mauvais statut final y)",
             "3 calendriers conformes × 3 fausses sorties (1-y, 2, -1) × 3 stratégies = 27")
    for tr, y, viol, out in pmap(essai, cas, 1):
        for st, ok, et in out:
            J.cas("1.D", f"trace={bits(tr)} y'={y} {st}", "FAILLE" if ok else "REJET", et, "viol=" + "+".join(viol))
    J.resume_classe("1.D")


def classe_parametres(J, valides, nonconf):
    combos = [S.Options(q, b) for q in (1, 2, 4, 8, 16, 24, 32, 48) for b in (4, 8, 16) if 16 * b < S.P - 1]
    J.classe("1.E", "Paramètres affaiblis",
             f"(i) preuves honnêtes sous {len(combos)} combinaisons (q, facteur) × 3 calendriers : rejet attendu "
             f"si bits < {S.MIN_BITS} ; (ii) sans politique : 200 calendriers non conformes × 3 stratégies par combinaison")
    for o in combos:
        b = S.bits_securite(16, o)
        for t in valides:
            ok, et = S.verifier(S.prouver(t, S.Contexte(y=t[-1]), o), S.Contexte(y=t[-1]))
            attendu = b >= S.MIN_BITS
            v = ("ACCEPTE" if ok else "REJET") if ok == attendu else "ERREUR"
            J.cas("1.E", f"honnête q={o.q:2} β={o.beta:2} ({b:2} bits) trace={bits(t)}", v, et,
                  "accepté à juste titre" if ok else "politique : paramètres trop faibles")
    echantillon = nonconf[::len(nonconf) // 200][:200]
    J.w("")
    J.w("  (ii) solidité sans politique (min_bits = 0) :")
    total = 0
    for o in combos:
        res = pmap(essai, [(t, t[-1], o, 0) for t in echantillon], 16)
        acc = sum(ok for _, _, _, out in res for _, ok, _ in out)
        etapes = {}
        for _, _, _, out in res:
            for _, _, e in out:
                etapes[e] = etapes.get(e, 0) + 1
        total += acc
        J.w(f"    q={o.q:2} β={o.beta:2} ({S.bits_securite(16, o):2} bits) : "
            f"{len(echantillon) * 3} faux, {acc} acceptés ; {etapes}")
    J.w(f"  acceptations sans politique (toutes combinaisons) : {total}")
    J.resume_classe("1.E")


def main():
    J = Journal(SORTIE, "type1", "TYPE 1 : PROUVEURS MALHONNÊTES (solidité) - calendrier de 16 jours")
    J.w("FAILLE = preuve acceptée alors que la trace viole une contrainte ou que l'affirmation est fausse.")
    J.w("")
    toutes = [trace_de(m) for m in range(1 << 16)]
    valides = [t for t in toutes if not S.violations(t, t[-1])]
    nonconf = [t for t in toutes if S.violations(t, t[-1])]
    classe_completude(J, valides)
    classe_non_conformes(J, valides, nonconf)
    classe_non_binaires(J)
    classe_fausse_sortie(J, valides)
    classe_parametres(J, valides, nonconf)
    J.fin(["Lecture : 1.A doit être 100 % ACCEPTE ; 1.B à 1.D 100 % REJET ; 1.E conforme à la politique."])


if __name__ == "__main__":
    main()
