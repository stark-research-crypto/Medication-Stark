"""Mini-STARK du modèle réduit : trace de 16 jours J_{i+2} = J_{i+1} xor J_i."""
from .parametres import P, GEN, EXT_K, MIN_BITS, NOM_CORPS
from .options import Options, PROD, R_FINAL, sizes as tailles, security_bits as bits_securite
from .contexte import Contexte
from .air import violations, honest_trace as trace_honnete
from .prouveur import prove as prouver, STRATEGIES
from .verificateur import verify as verifier
from .format_preuve import parse as lire_preuve, proof_len as taille_preuve, layout as disposition, Rejet
