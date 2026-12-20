"""TYPE 2 - Protocole : une preuve valide peut-elle servir pour une autre ordonnance ?

Une preuve honnête est présentée avec un contexte modifié (chaque bit de chaque champ),
rejouée avec d'autres nonces, ou recollée avec des morceaux d'une autre preuve.
FAILLE = acceptation avec un contexte différent de celui de la preuve.
"""
import os, sys, random, dataclasses
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
import stark as S
from outils.journal import Journal, bits
from outils.parallele import pmap

SORTIE = os.path.join(RACINE, "resultats", "type2_protocole_contexte")
VALIDES = [S.trace_honnete(a, b) for a, b in ((0, 1), (1, 0), (1, 1))]
CHAMPS = [
    ("2.A", "Rejeu : nonce modifié", "nonce", "le serveur émet un nouveau nonce, l'attaquant rejoue l'ancienne preuve"),
    ("2.B", "Relais vers un autre vérificateur", "verifier_id", "la preuve destinée au serveur A est présentée au serveur B"),
    ("2.C", "Substitution de l'ordonnance", "prescription", "même preuve, autre ordonnance"),
    ("2.D", "Substitution du patient", "patient", "même preuve, autre pseudonyme de patient"),
    ("2.E", "Prolongation de l'expiration", "expiry", "même preuve, date d'expiration changée"),
    ("2.F", "Changement du statut final y", "y", "même preuve, autre statut annoncé"),
]
_PREUVES = {}


def ctx_de(t, **kw):
    return dataclasses.replace(S.Contexte(y=0), y=t[-1], **kw)


def preuve(i, ctx):
    if (i, ctx) not in _PREUVES:
        _PREUVES[(i, ctx)] = S.prouver(VALIDES[i], ctx)
    return _PREUVES[(i, ctx)]


def inverser_bit(args):
    i, champ, bit, lie = args
    ctx = ctx_de(VALIDES[i])
    p = preuve(i, ctx) if lie else S.prouver(VALIDES[i], ctx, bind_context=False)
    ctx2 = dataclasses.replace(ctx, **{champ: getattr(ctx, champ) ^ (1 << bit)})
    return args, S.verifier(p, ctx2, bind_context=lie)


def classes_champs(J):
    for code, titre, champ, scenario in CHAMPS:
        J.classe(code, titre, f"{scenario} ; 3 calendriers conformes × 64 bits du champ '{champ}' = 192 cas")
        for (i, _, bit, _), (ok, et) in pmap(inverser_bit, [(i, champ, b, True) for i in range(3) for b in range(64)], 8):
            J.cas(code, f"trace={bits(VALIDES[i])} {champ} bit {bit:2}", "FAILLE" if ok else "REJET", et)
        J.resume_classe(code)


def classe_nonces(J):
    J.classe("2.G", "Rejeu sur 300 nonces aléatoires", "3 calendriers × 100 nonces tirés au hasard (graine fixe)")
    rnd = random.Random(7)
    for i in range(3):
        ctx = ctx_de(VALIDES[i])
        p = preuve(i, ctx)
        for _ in range(100):
            n2 = rnd.getrandbits(64)
            ok, et = S.verifier(p, dataclasses.replace(ctx, nonce=n2))
            J.cas("2.G", f"trace={bits(VALIDES[i])} nonce={n2:016x}", "FAILLE" if ok else "REJET", et)
    J.resume_classe("2.G")


def classe_epissage(J):
    ctxs = [ctx_de(t) for t in VALIDES] + [ctx_de(t, nonce=0xABCDEF0123456789) for t in VALIDES]
    prs = [preuve(i % 3, ctxs[i]) for i in range(6)]
    z = {nom: (a, b) for nom, a, b in S.disposition(16, S.PROD)[0]}
    morceaux = {"racine_trace": (z["racines T,H"][0], z["racines T,H"][0] + 32),
                "racine_composition": (z["racines T,H"][0] + 32, z["racines T,H"][1]),
                "valeurs_OOD": z["valeurs OOD"], "racines_FRI": z["racines FRI"],
                "couche_finale": z["couche finale"], "ouvertures": (z["ouvertures"][0], None)}
    J.classe("2.H", "Épissage de deux preuves valides",
             f"6 preuves (3 calendriers × 2 nonces) ; pour chaque couple ordonné (30), un des {len(morceaux)} "
             f"morceaux de la 1re est remplacé par celui de la 2e : {30 * len(morceaux)} cas")
    for a in range(6):
        for b in range(6):
            if a == b:
                continue
            for nom, (s, e) in morceaux.items():
                pa, pb = prs[a], prs[b]
                new = pa[:s] + pb[s:e] + (pa[e:] if e else b"")
                if new == pa:
                    J.cas("2.H", f"P{a}<-P{b} {nom}", "NEUTRE", "identique", "morceau identique")
                    continue
                ok, et = S.verifier(new, ctxs[a])
                J.cas("2.H", f"P{a}<-P{b} {nom}", "FAILLE" if ok else "REJET", et)
    J.resume_classe("2.H")


def classe_verificateur_faible(J):
    J.classe("2.I", "Contre-exemple : vérificateur FAIBLE (ctx absent du transcript)",
             "mêmes rejeux qu'en 2.A à 2.E avec un transcript qui n'absorbe que y ; "
             "ces acceptations montrent pourquoi ctx doit entrer dans Fiat-Shamir (ce ne sont pas des failles)")
    acc = 0
    for champ in ("nonce", "verifier_id", "prescription", "patient", "expiry"):
        res = pmap(inverser_bit, [(i, champ, b, False) for i in range(3) for b in range(64)], 8)
        a = sum(ok for _, (ok, _) in res)
        acc += a
        for (i, _, bit, _), (ok, et) in res:
            J.cas("2.I", f"FAIBLE trace={bits(VALIDES[i])} {champ} bit {bit:2}",
                  "ACC_FAIBLE" if ok else "REJET", et, ligne=False)
        J.w(f"  champ {champ:12}: {a}/192 rejeux acceptés par le vérificateur faible")
    J.w(f"  => vérificateur faible : {acc}/960 acceptés ; vérificateur testé : 0 (classes 2.A à 2.E)")
    J.resume_classe("2.I")


def main():
    J = Journal(SORTIE, "type2", "TYPE 2 : PROTOCOLE - liaison de la preuve à l'ordonnance (ctx)")
    J.w("FAILLE = preuve acceptée pour un contexte différent de celui pour lequel elle a été produite.")
    J.w("")
    classes_champs(J)
    classe_nonces(J)
    classe_epissage(J)
    classe_verificateur_faible(J)
    J.fin(["2.I est une démonstration : ACC_FAIBLE n'est pas compté comme faille."])


if __name__ == "__main__":
    main()
