"""Exécution parallèle des cas de test (THREADS=1 pour tout exécuter dans un seul processus)."""
import os
from multiprocessing import Pool

THREADS = int(os.environ.get("THREADS", os.cpu_count() or 1))


def pmap(f, items, chunksize=64):
    if THREADS <= 1:
        return [f(x) for x in items]
    with Pool(THREADS) as p:
        return p.map(f, items, chunksize)
