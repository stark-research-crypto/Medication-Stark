"""Entrées publiques : statut final y et contexte de l'ordonnance (ctx)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Contexte:
    y: int
    nonce: int = 0x1122334455667788
    verifier_id: int = 0x5345525645555231
    prescription: int = 150000
    patient: int = 0x00000000DEADBEEF
    expiry: int = 1_800_000_000

    CHAMPS = ("y", "nonce", "verifier_id", "prescription", "patient", "expiry")

    def encode(self):
        return b"".join(getattr(self, c).to_bytes(8, "little") for c in self.CHAMPS)
