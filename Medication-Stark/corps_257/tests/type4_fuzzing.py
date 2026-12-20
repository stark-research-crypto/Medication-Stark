"""TYPE 4 - Fuzzing : une preuve endommagée est-elle toujours rejetée proprement ?

4.A tous les retournements d'un bit   4.B toutes les troncatures   4.C octets ajoutés
4.D encodages non canoniques (v + p, p)   4.E 20 000 mutations aléatoires (graine fixe)
FAILLE = octets différents mais acceptés ; PANNE = exception non rattrapée ; REJET = refus propre.
"""
import os, sys, random, collections
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
import stark as S
from outils.journal import Journal
from outils.parallele import pmap

SORTIE = os.path.join(RACINE, "resultats", "type4_fuzzing")
TR = S.trace_honnete(1, 1)
CTX = S.Contexte(y=TR[-1])
PREUVE = S.prouver(TR, CTX)
ZONES, POSITIONS_CORPS, _ = S.disposition(16, S.PROD)


def juger(b):
    if b == PREUVE:
        return "NEUTRE", "identique"
    ok, et = S.verifier(b, CTX)
    if ok:
        return "FAILLE", et
    if et.startswith("exception"):
        return "PANNE", et
    return "REJET", et


def zone(off):
    for nom, a, b in ZONES:
        if a <= off < b:
            return nom
    return "hors preuve"


def inverser(i):
    b = bytearray(PREUVE)
    b[i >> 3] ^= 1 << (i & 7)
    return i, juger(bytes(b))


def non_canonique(p):
    v = int.from_bytes(PREUVE[p:p + 8], "little")
    out = []
    for nv, nom in ((v + S.P, "v+p"), (S.P, "p")):
        if nv < 1 << 64 and nv != v:
            out.append((p, nom, juger(PREUVE[:p] + nv.to_bytes(8, "little") + PREUVE[p + 8:])))
    return out


def muter(k):
    r = random.Random(k)
    b = bytearray(PREUVE)
    genre = r.choice(["octets", "bloc_copie", "bloc_echange", "insertion", "suppression"])
    if genre == "octets":
        for _ in range(r.randint(1, 16)):
            b[r.randrange(len(b))] = r.getrandbits(8)
    elif genre == "bloc_copie":
        n = r.randint(8, 256); s, t = r.randrange(len(b) - n), r.randrange(len(b) - n)
        b[t:t + n] = b[s:s + n]
    elif genre == "bloc_echange":
        n = r.randint(8, 256); s, t = r.randrange(len(b) - n), r.randrange(len(b) - n)
        b[s:s + n], b[t:t + n] = b[t:t + n], b[s:s + n]
    elif genre == "insertion":
        i = r.randrange(len(b)); b[i:i] = bytes(r.getrandbits(8) for _ in range(r.randint(1, 32)))
    else:
        i = r.randrange(len(b)); del b[i:i + r.randint(1, 32)]
    return k, genre, juger(bytes(b))


def main():
    J = Journal(SORTIE, "type4", "TYPE 4 : FUZZING DE LA PREUVE - calendrier de 16 jours")
    J.w(f"preuve de référence : trace {''.join(map(str, TR))}, {len(PREUVE)} octets, acceptée = {S.verifier(PREUVE, CTX)}")
    J.w("FAILLE = octets différents mais acceptés ; PANNE = exception ; REJET = refus propre.")
    J.w("")

    nb = len(PREUVE) * 8
    J.classe("4.A", "Tous les retournements d'un bit", f"{len(PREUVE)} octets × 8 = {nb} preuves modifiées")
    par_zone = collections.defaultdict(collections.Counter)
    for i, (v, et) in pmap(inverser, range(nb), 2048):
        J.cas("4.A", f"bit {i}", v, et, zone(i >> 3), ligne=False)
        par_zone[zone(i >> 3)][et] += 1
    for z, c in par_zone.items():
        J.w(f"  zone {z:14}: {sum(c.values()):>7} bits -> {dict(c)}")
    J.resume_classe("4.A")

    J.classe("4.B", "Toutes les troncatures", f"longueurs 0 à {len(PREUVE) - 1}")
    for n in range(len(PREUVE)):
        v, et = juger(PREUVE[:n])
        J.cas("4.B", f"longueur {n}", v, et, ligne=False)
    J.resume_classe("4.B")

    J.classe("4.C", "Extensions", "1 octet ajouté (256 valeurs) puis 1 à 64 octets nuls ajoutés")
    for x in range(256):
        v, et = juger(PREUVE + bytes([x]))
        J.cas("4.C", f"+1 octet 0x{x:02x}", v, et, ligne=False)
    for n in range(1, 65):
        v, et = juger(PREUVE + bytes(n))
        J.cas("4.C", f"+{n} octets nuls", v, et, ligne=False)
    J.resume_classe("4.C")

    J.classe("4.D", "Encodages non canoniques des éléments de corps",
             f"{len(POSITIONS_CORPS)} éléments ; chacun remplacé par v+p (alias de v) si v+p < 2^64, et par p (alias de 0)")
    for lst in pmap(non_canonique, POSITIONS_CORPS, 64):
        for p, nom, (v, et) in lst:
            J.cas("4.D", f"octet {p} {nom}", v, et, zone(p), ligne=False)
    J.resume_classe("4.D")

    J.classe("4.E", "20 000 mutations aléatoires multiples",
             "octets aléatoires (1-16), copie ou échange de blocs, insertion, suppression ; graines 0 à 19 999")
    genres = collections.defaultdict(collections.Counter)
    for k, genre, (v, et) in pmap(muter, range(20000), 256):
        J.cas("4.E", f"mutation {k} {genre}", v, et, ligne=False)
        genres[genre][et] += 1
    for g, c in genres.items():
        J.w(f"  {g:13}: {dict(c)}")
    J.resume_classe("4.E")
    pannes = sum(b["verdicts"].get("PANNE", 0) for b in J.bilan.values())
    J.fin([f"PANNES (exceptions) : {pannes}", "Le détail de chaque cas est dans type4.csv."])


if __name__ == "__main__":
    main()
