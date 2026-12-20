"""Journal des tests : un fichier .log lisible et un fichier .csv avec une ligne par cas."""
import os, time, platform, datetime, collections
import stark as S


def bits(tr):
    return "".join(str(v) if v in (0, 1) else "*" for v in tr)


class Journal:
    def __init__(self, dossier, nom, titre):
        os.makedirs(dossier, exist_ok=True)
        self.log = open(os.path.join(dossier, nom + ".log"), "w", encoding="utf-8")
        self.csv = open(os.path.join(dossier, nom + ".csv"), "w", encoding="utf-8")
        self.csv.write("classe;cas;verdict;etape;detail\n")
        self.t0 = time.time()
        self.bilan = collections.OrderedDict()
        self.failles = 0
        defis = f"extension F_{{{S.P}^{S.EXT_K}}}" if S.EXT_K > 1 else "corps de base"
        self.w("=" * 78)
        self.w(titre)
        self.w("=" * 78)
        self.w(f"date            : {datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
        self.w(f"machine         : {platform.machine()}, {os.cpu_count()} coeurs, Python {platform.python_version()}")
        self.w(f"corps           : {S.NOM_CORPS}, générateur {S.GEN}, domaine L = {S.GEN}·<w_M>")
        self.w(f"défis           : tirés dans le {defis}")
        self.w("trace           : calendrier de 16 jours J_0..J_15 (1 = dose, 0 = repos)")
        self.w("contraintes     : C1 booléanité, C2 J(i+2) = J(i+1) xor J(i), C3 J15 = y, C4 graine non nulle")
        self.w(f"production      : q = {S.PROD.q} requêtes, facteur {S.PROD.beta}, {S.bits_securite(16, S.PROD)} bits, "
               f"politique ≥ {S.MIN_BITS} bits, preuve de {S.taille_preuve(16, S.PROD)} octets")
        self.w("")

    def w(self, s=""):
        self.log.write(s + "\n")
        self.log.flush()

    def classe(self, code, titre, construction):
        self.w("-" * 78)
        self.w(f"CLASSE {code} : {titre}")
        self.w(f"construction : {construction}")
        self.w("-" * 78)
        self.bilan[code] = {"titre": titre, "n": 0, "verdicts": collections.Counter(), "etapes": collections.Counter()}

    def cas(self, code, nom, verdict, etape, detail="", ligne=True):
        b = self.bilan[code]
        b["n"] += 1
        b["verdicts"][verdict] += 1
        b["etapes"][etape] += 1
        if verdict == "FAILLE":
            self.failles += 1
        self.csv.write(f"{code};{nom};{verdict};{etape};{detail}\n")
        if ligne:
            self.w(f"  [{verdict:8}] {nom:44} étape={etape:20} {detail}")

    def resume_classe(self, code):
        b = self.bilan[code]
        self.w(f"  => {b['n']} cas ; verdicts : {dict(b['verdicts'])}")
        self.w(f"     étapes de rejet / acceptation : {dict(b['etapes'])}")
        self.w("")

    def fin(self, extra=None):
        self.w("=" * 78)
        self.w("BILAN")
        self.w("=" * 78)
        tot = 0
        for code, b in self.bilan.items():
            tot += b["n"]
            self.w(f"{code:5} {b['titre'][:46]:46} {b['n']:>8} cas  {dict(b['verdicts'])}")
        self.w(f"TOTAL {'':46} {tot:>8} cas")
        self.w(f"FAILLES : {self.failles}")
        for l in extra or []:
            self.w(l)
        self.w(f"durée : {time.time() - self.t0:.1f} s")
        self.log.close()
        self.csv.close()
        return tot
