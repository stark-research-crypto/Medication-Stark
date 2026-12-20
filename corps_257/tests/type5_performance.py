"""TYPE 5 - Performance : que coûtent la sécurité et le rejet ? (Python pur : seuls les rapports comptent)

5.A paramètres q × facteur d'expansion   5.B passage à l'échelle en N
5.C coût de la vérification selon l'entrée   5.D débit sur tous les cœurs
"""
import os, sys, time, statistics, random
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)
import stark as S
from outils.journal import Journal
from outils.parallele import pmap, THREADS

SORTIE = os.path.join(RACINE, "resultats", "type5_performance")


def mediane(f, k=15):
    ts = []
    for _ in range(k):
        a = time.perf_counter()
        r = f()
        ts.append(time.perf_counter() - a)
    return statistics.median(ts) * 1000, r


def verifier_un(args):
    p, c = args
    return S.verifier(p, c)[0]


def classe_parametres(J, tr, ctx, lignes):
    J.classe("5.A", "Effet des paramètres (N = 16)", "q × facteur d'expansion, médiane de 15 exécutions")
    J.w(f"  {'q':>3} {'β':>3} {'bits':>5} {'preuve ms':>10} {'vérif ms':>9} {'taille o':>9}")
    for b in [b for b in (4, 8, 16) if 16 * b < S.P - 1]:
        for q in (8, 16, 24, 32, 48, 64):
            o = S.Options(q, b)
            tp, p = mediane(lambda: S.prouver(tr, ctx, o))
            tv, _ = mediane(lambda: S.verifier(p, ctx, min_bits=0))
            bits = S.bits_securite(16, o)
            lignes.append(("5.A", 16, q, b, bits, tp, tv, len(p)))
            J.w(f"  {q:3} {b:3} {bits:5} {tp:10.2f} {tv:9.2f} {len(p):9}")
            J.cas("5.A", f"q={q} β={b}", "MESURE", f"{bits} bits",
                  f"preuve={tp:.2f}ms verif={tv:.2f}ms taille={len(p)}", ligne=False)
    J.resume_classe("5.A")


def classe_echelle(J, lignes):
    J.classe("5.B", "Passage à l'échelle en N", f"q = {S.PROD.q}, facteur {S.PROD.beta}, médiane de 7")
    J.w(f"  {'N':>4} {'preuve ms':>10} {'vérif ms':>9} {'taille o':>9}")
    for n in [n for n in (4, 8, 16, 32, 64, 128, 256, 512) if n * S.PROD.beta < S.P - 1 and (n >= 16 or S.P < 1 << 32)]:
        t = S.trace_honnete(0, 1, n)
        c = S.Contexte(y=t[-1])
        tp, p = mediane(lambda: S.prouver(t, c, S.PROD), 7)
        tv, r = mediane(lambda: S.verifier(p, c, n_expected=n), 7)
        assert r[0], r
        lignes.append(("5.B", n, S.PROD.q, S.PROD.beta, S.bits_securite(n, S.PROD), tp, tv, len(p)))
        J.w(f"  {n:4} {tp:10.2f} {tv:9.2f} {len(p):9}")
        J.cas("5.B", f"N={n}", "MESURE", "acceptee", f"preuve={tp:.2f}ms verif={tv:.2f}ms taille={len(p)}", ligne=False)
    J.resume_classe("5.B")


def classe_cout_rejet(J, tr, ctx, lignes):
    J.classe("5.C", "Coût de la vérification selon l'entrée",
             "médiane de 50 ; un attaquant ne doit pas coûter plus qu'un client honnête")
    faux = list(tr)
    faux[6] ^= 1
    cfaux = S.Contexte(y=faux[-1])
    entrees = {
        "preuve valide": (S.prouver(tr, ctx), ctx),
        "faux calendrier, naif (rejet au verrou B)": (S.prouver(faux, cfaux, strategy="naif"), cfaux),
        "faux calendrier, ood_force (rejet au verrou C)": (S.prouver(faux, cfaux, strategy="ood_force"), cfaux),
        "paramètres faibles (q = 4)": (S.prouver(tr, ctx, S.Options(4, 4)), ctx),
        "octets aléatoires (lecture)": (bytes(random.Random(3).getrandbits(8)
                                              for _ in range(S.taille_preuve(16, S.PROD))), ctx),
    }
    J.w(f"  {'entrée':46} {'vérif ms':>9}  verdict")
    for nom, (p, c) in entrees.items():
        tv, r = mediane(lambda: S.verifier(p, c), 50)
        J.w(f"  {nom:46} {tv:9.3f}  {r}")
        J.cas("5.C", nom, "MESURE", r[1], f"verif={tv:.3f}ms", ligne=False)
        lignes.append(("5.C", 16, 0, 0, 0, 0, tv, len(p)))
    J.resume_classe("5.C")


def classe_debit(J, tr, ctx):
    J.classe("5.D", "Débit de vérification", f"2 000 vérifications de preuves valides sur {THREADS} cœurs")
    p = S.prouver(tr, ctx)
    a = time.perf_counter()
    ok = sum(pmap(verifier_un, [(p, ctx)] * 2000, 50))
    dt = time.perf_counter() - a
    J.w(f"  {ok}/2000 acceptées en {dt:.2f} s -> {2000 / dt:.0f} vérifications/s")
    J.cas("5.D", "débit", "MESURE", f"{2000 / dt:.0f}/s", f"{ok}/2000 acceptées")
    J.resume_classe("5.D")


def ecrire_mesures(lignes):
    with open(os.path.join(SORTIE, "mesures.csv"), "w") as f:
        f.write("classe;N;q;beta;bits;preuve_ms;verif_ms;taille\n")
        for r in lignes:
            f.write(";".join(str(round(x, 3)) if isinstance(x, float) else str(x) for x in r) + "\n")


def figure(lignes):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(1, 2, figsize=(9, 3.4))
    for b, c in zip((4, 8, 16), ("#1C3F8A", "#C8642A", "#5C3AAA")):
        r = [x for x in lignes if x[0] == "5.A" and x[3] == b]
        if r:
            ax[0].plot([x[2] for x in r], [x[6] for x in r], "o-", color=c, label=f"facteur {b}")
    ax[0].set_xlabel("nombre de requêtes q"); ax[0].set_ylabel("vérification (ms)"); ax[0].legend(frameon=False)
    ax[0].set_title("5.A coût de la vérification")
    r = [x for x in lignes if x[0] == "5.B"]
    ns = [x[1] for x in r]
    ax[1].plot(ns, [x[5] for x in r], "o-", color="#1C3F8A", label="preuve")
    ax[1].plot(ns, [x[6] for x in r], "s-", color="#C8642A", label="vérification")
    ax[1].set_xscale("log", base=2); ax[1].set_yscale("log", base=2)
    ax[1].set_xlabel("N (jours de la trace)"); ax[1].set_ylabel("ms"); ax[1].legend(frameon=False)
    ax[1].set_title("5.B passage à l'échelle")
    for a in ax:
        a.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(SORTIE, "performance.pdf"))
    fig.savefig(os.path.join(SORTIE, "performance.png"), dpi=150)


def main():
    J = Journal(SORTIE, "type5", "TYPE 5 : PERFORMANCE (Python pur, temps relatifs)")
    tr = S.trace_honnete(0, 1)
    ctx = S.Contexte(y=tr[-1])
    lignes = []
    classe_parametres(J, tr, ctx, lignes)
    classe_echelle(J, lignes)
    classe_cout_rejet(J, tr, ctx, lignes)
    classe_debit(J, tr, ctx)
    ecrire_mesures(lignes)
    try:
        figure(lignes)
    except Exception as e:
        J.w(f"(figure non produite : {e})")
    J.fin(["Temps en Python pur : seuls les rapports entre mesures sont significatifs."])


if __name__ == "__main__":
    main()
