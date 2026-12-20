"""TYPE 3 - Serveur : l'état du serveur reste-t-il sûr quel que soit l'ordre des événements ?

3.A toutes les séquences de 1 à 6 événements sur 8 types (299 592 séquences)
3.B scénarios nommés   3.C concurrence (8 fils)   3.D force brute (10 000 essais)

Événements : I émettre un nonce pour A | V A soumet une preuve valide | R A rejoue sa dernière
soumission | W l'attaquant B présente la preuve de A | F A soumet une preuve falsifiée |
X le temps dépasse l'expiration | U nonce jamais émis | M 70 Ko de données quelconques
Invariants : S1 aucune acceptation pour F/U/M/W ; S2 un nonce accepté une seule fois ; S3 rien après
expiration ; S4 verrouillage après 5 échecs ; S5 mémoire bornée ; C1 une preuve légitime est acceptée.
"""
import os, sys, itertools, threading, collections, functools, random
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
import stark as S
import outils.serveur as SV
from outils.journal import Journal

SORTIE = os.path.join(RACINE, "resultats", "type3_serveur")
TR = S.trace_honnete(0, 1)
FAUX = list(TR)
FAUX[7] ^= 1
DECHETS = bytes(random.Random(1).getrandbits(8) for _ in range(70 * 1024))
INCONNU = dict(nonce=0x0BADC0DE0BADC0DE, verifier_id=S.Contexte(y=0).verifier_id, prescription=150000,
               patient=0xDEADBEEF, expiry=2 * 10 ** 9)


@functools.lru_cache(maxsize=None)
def preuve_pour(nonce, vid, prescription, patient, expiry, falsifiee=False):
    c = S.Contexte(y=TR[-1], nonce=nonce, verifier_id=vid, prescription=prescription, patient=patient, expiry=expiry)
    return S.prouver(FAUX if falsifiee else TR, c, strategy="ood_force" if falsifiee else "honnete")


@functools.lru_cache(maxsize=None)
def verifier_memo(p, c):
    return S.verifier(p, c)


def pf(ctx, falsifiee=False):
    return preuve_pour(ctx["nonce"], ctx["verifier_id"], ctx["prescription"], ctx["patient"], ctx["expiry"], falsifiee)


def executer(seq):
    """Exécute une séquence d'événements ; renvoie (événement, accepté, raison) pour chaque pas et les violations."""
    s = SV.Serveur(verify=verifier_memo)
    dernier_ctx, derniere_soumission = None, None
    acceptes = set()
    out, viol = [], []
    for ev in seq:
        res = None
        if ev == "I":
            dernier_ctx = s.emettre("A")
        elif ev == "X":
            s.now += SV.TTL + 1
        else:
            ctx = dernier_ctx or INCONNU
            if ev == "V":
                p = pf(ctx)
                frais = (dernier_ctx is not None and ctx["nonce"] not in acceptes
                         and s.nonces.get(ctx["nonce"], [0, 0, "x"])[2] == "ouvert"
                         and s.now <= ctx["expiry"] and "A" not in s.locked)
                res = s.soumettre("A", ctx, TR[-1], p)
                derniere_soumission = (ctx, p)
                if frais and not res[0]:
                    viol.append(f"C1 refus d'une preuve légitime ({res[1]})")
            elif ev == "R":
                c, p = derniere_soumission if derniere_soumission else (INCONNU, pf(INCONNU))
                res = s.soumettre("A", c, TR[-1], p)
            elif ev == "W":
                res = s.soumettre("B", ctx, TR[-1], pf(ctx))
            elif ev == "F":
                res = s.soumettre("A", ctx, TR[-1], pf(ctx, falsifiee=True))
            elif ev == "U":
                res = s.soumettre("A", INCONNU, TR[-1], pf(INCONNU))
            elif ev == "M":
                res = s.soumettre("A", ctx, TR[-1], DECHETS)
            ok, _ = res
            if ok:
                if ev in "FUMW":
                    viol.append(f"S1 acceptation illégitime ({ev})")
                if ctx["nonce"] in acceptes and ev in "VR":
                    viol.append("S2 nonce accepté deux fois")
                if ev in "VR" and s.now > ctx["expiry"]:
                    viol.append("S3 acceptation après expiration")
                acceptes.add(ctx["nonce"] if ev != "R" else derniere_soumission[0]["nonce"])
        if any(len(q) > SV.MAX_PENDING for q in s.order.values()):
            viol.append("S5 mémoire non bornée")
        out.append((ev, None if res is None else res[0], None if res is None else res[1]))
    if s.fail.get("A", 0) >= SV.MAX_FAIL and "A" not in s.locked:
        viol.append("S4 verrouillage absent")
    return out, viol


def resume(out):
    return " ".join(f"{ev}:{'-' if ok is None else ('OK' if ok else why)}" for ev, ok, why in out)


def classe_exhaustive(J):
    J.classe("3.A", "Exploration exhaustive des séquences d'événements",
             "toutes les séquences de longueur 1 à 6 sur {I,V,R,W,F,X,U,M} : 8+64+...+262144 = 299 592")
    par_longueur, acc_par_ev = collections.Counter(), collections.Counter()
    for L in range(1, 7):
        for seq in itertools.product("IVRWFXUM", repeat=L):
            out, viol = executer(seq)
            par_longueur[L] += 1
            for ev, ok, _ in out:
                if ok:
                    acc_par_ev[ev] += 1
            J.cas("3.A", "".join(seq), "FAILLE" if viol else "CONFORME", viol[0] if viol else "invariants",
                  resume(out), ligne=(L <= 3 or bool(viol)))
    J.w(f"  séquences par longueur : {dict(par_longueur)}")
    J.w(f"  acceptations par type d'événement : {dict(acc_par_ev)} (seul V doit apparaître)")
    J.resume_classe("3.A")


SCENARIOS = [
    ("connexion normale", "IV", [True]),
    ("rejeu immédiat de la même preuve", "IVR", [True, False]),
    ("rejeu après une nouvelle émission", "IVIR", [True, False]),
    ("preuve volée présentée par B", "IW", [False]),
    ("B vole puis A se connecte", "IWV", [False, True]),
    ("preuve falsifiée", "IF", [False]),
    ("falsifiée puis légitime sur le même nonce", "IFV", [False, False]),
    ("nonce expiré", "IXV", [False]),
    ("nonce jamais émis", "U", [False]),
    ("données géantes ou malformées", "IM", [False]),
    ("5 échecs puis verrouillage", "IFIFIFIFIFIV", [False] * 6),
    ("4 échecs puis succès", "IFIFIFIFIV", [False] * 4 + [True]),
    ("5 nonces émis, le plus ancien est oublié", "IIIII", []),
    ("un succès remet le compteur d'échecs à zéro", "IFIFIVIFIFIFIV", [False, False, True, False, False, False, True]),
]


def classe_scenarios(J):
    J.classe("3.B", "Scénarios nommés", f"{len(SCENARIOS)} situations typiques, résultat attendu indiqué")
    for nom, seq, attendu in SCENARIOS:
        out, viol = executer(seq)
        obtenu = [ok for _, ok, _ in out if ok is not None]
        J.cas("3.B", nom, "CONFORME" if obtenu == attendu and not viol else "FAILLE",
              "attendu=" + "".join("A" if a else "r" for a in attendu), "obtenu=" + resume(out))
    J.resume_classe("3.B")


def classe_concurrence(J):
    J.classe("3.C", "Concurrence : même preuve soumise par 8 fils en parallèle",
             "200 tours ; exactement une acceptation attendue par tour")
    for k in range(200):
        s = SV.Serveur(verify=verifier_memo)
        c = s.emettre("A")
        p = pf(c)
        res, fils = [], []
        barriere = threading.Barrier(8)

        def soumettre():
            barriere.wait()
            res.append(s.soumettre("A", c, TR[-1], p)[0])
        for _ in range(8):
            f = threading.Thread(target=soumettre)
            f.start()
            fils.append(f)
        for f in fils:
            f.join()
        n = sum(res)
        J.cas("3.C", f"tour {k:3}", "CONFORME" if n == 1 else "FAILLE", f"{n} acceptation(s)", ligne=(k < 5 or n != 1))
    J.resume_classe("3.C")


def classe_force_brute(J):
    J.classe("3.D", "Force brute : 10 000 fausses preuves d'affilée", "nouveau nonce à chaque essai")
    s = SV.Serveur(verify=verifier_memo)
    appels = [0]
    base = s.verify

    def compter(p, c):
        appels[0] += 1
        return base(p, c)
    s.verify = compter
    acc = 0
    for k in range(10000):
        c = s.emettre("A")
        acc += s.soumettre("A", c, TR[-1], pf(c, falsifiee=True) if k < 10 else DECHETS[:100])[0]
    J.cas("3.D", "10 000 essais", "CONFORME" if acc == 0 and appels[0] == SV.MAX_FAIL else "FAILLE",
          f"vérifications exécutées={appels[0]}", f"acceptées={acc}, verrouillé={'A' in s.locked}")
    J.resume_classe("3.D")


def main():
    J = Journal(SORTIE, "type3", "TYPE 3 : SERVEUR - nonces, propriétaire, expiration, verrouillage")
    J.w(f"Serveur : nonce à usage unique consommé dès la 1re tentative, durée {SV.TTL} s, verrouillage après "
        f"{SV.MAX_FAIL} échecs, {SV.MAX_PENDING} nonces en attente au plus, preuve ≤ {SV.MAX_PROOF} octets.")
    J.w("")
    classe_exhaustive(J)
    classe_scenarios(J)
    classe_concurrence(J)
    classe_force_brute(J)
    J.fin()


if __name__ == "__main__":
    main()
