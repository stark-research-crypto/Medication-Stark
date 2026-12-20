"""Arbres de Merkle dont les feuilles sont des éléments de l'extension."""
from .merkle import H, Merkle, check_path
from .extension import to_bytes


def leaf_ext(a):
    return H(b"\x00" + to_bytes(a))


class MerkleX(Merkle):
    def __init__(self, rows):
        super().__init__(rows, feuille=leaf_ext)


def check_path_ext(racine, i, a, path):
    return check_path(racine, i, a, path, feuille=leaf_ext)
