"""Serveur de vérification : nonce à usage unique, propriétaire, expiration, taille bornée,
verrouillage après 5 échecs, nombre de nonces en attente borné."""
import hashlib, threading
import stark as S

# 64 KiB : la preuve de production (q = 32, facteur 8) fait 65 413 octets pour l'extension ;
# une autre politique de paramètres exige de relever cette borne.
MAX_PROOF = 64 * 1024
TTL = 60
MAX_FAIL = 5
MAX_PENDING = 4


class Serveur:
    def __init__(self, verifier_id=S.Contexte(y=0).verifier_id, verify=None):
        self.vid = verifier_id
        self.nonces = {}
        self.order = {}
        self.fail, self.locked = {}, set()
        self.now, self.ctr = 1_000_000, 0
        self.lock = threading.Lock()
        self.verify = verify or S.verifier

    def emettre(self, user, prescription=150000, patient=0xDEADBEEF):
        with self.lock:
            self.ctr += 1
            n = int.from_bytes(hashlib.sha256(f"{self.vid}|{self.ctr}".encode()).digest()[:8], "little")
            self.nonces[n] = [user, self.now + TTL, "ouvert"]
            q = self.order.setdefault(user, [])
            q.append(n)
            while len(q) > MAX_PENDING:
                self.nonces.pop(q.pop(0), None)
            return dict(nonce=n, verifier_id=self.vid, prescription=prescription, patient=patient,
                        expiry=self.now + TTL)

    def _echec(self, user, raison):
        self.fail[user] = self.fail.get(user, 0) + 1
        if self.fail[user] >= MAX_FAIL:
            self.locked.add(user)
        return False, raison

    def soumettre(self, user, ctx, y, proof):
        with self.lock:
            if user in self.locked:
                return False, "verrouille"
            if not isinstance(proof, (bytes, bytearray)) or len(proof) > MAX_PROOF:
                return self._echec(user, "taille")
            e = self.nonces.get(ctx["nonce"])
            if e is None:
                return self._echec(user, "nonce_inconnu")
            if e[0] != user:
                return self._echec(user, "mauvais_proprietaire")
            if e[2] != "ouvert":
                return self._echec(user, "nonce_deja_utilise")
            if self.now > e[1]:
                return self._echec(user, "expire")
            e[2] = "consomme"
            self.order[user].remove(ctx["nonce"])
            c = S.Contexte(y=y, nonce=ctx["nonce"], verifier_id=self.vid, prescription=ctx["prescription"],
                           patient=ctx["patient"], expiry=e[1])
            ok, et = self.verify(bytes(proof), c)
            if not ok:
                return self._echec(user, "preuve:" + et)
            self.fail[user] = 0
            return True, "acceptee"
