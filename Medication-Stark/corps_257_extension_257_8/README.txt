Field F_257 with challenges in the extension F_{257^8} (proposed configuration)
===============================================================================



The trace, the subgroup of order 16, the domain L = 3·<w_128>, the constraints and the Merkle
tree of f stay in F_257. The verifier's challenges (alpha, z, gamma, FRI challenges) and all
the values that depend on them (composition, out-of-domain values, DEEP polynomial, FRI layers)
live in the extension F_{257^8} = F_257[X]/(X^8 − 3), which has about 2^64 elements.

Estimated security: 55 bits (conjectured, formula of Theorem 1); the verifier rejects any
parameter set below 48 bits.

Running
-------

    pip install numpy
    sh lancer_tests.sh          (or lancer_tests.bat on Windows)

Running time on 2 cores: type 1 about 17 min, type 4 about 11 min, the others a few seconds.

Results obtained
----------------

| Type | Cases | False proofs accepted |
|---|---|---|
| 1 Dishonest provers | 197,847 | 0 |
| 2 Protocol and context | 2,592 | 0 |
| 3 Server | 299,807 | 0 |
| 4 Fuzzing | 612,557 | 0 (0 exceptions) |
| 5 Performance | 21 measurements | - |

- All 196,599 false proofs of type 1.B are rejected: the naive strategy at lock B
  (out-of-domain point), the other two at lock C (FRI).
- Without policy (1.E, weakened parameters): 0 acceptances.
- The weak verifier of type 2.I, which forgets ctx in the transcript, accepts all 960 replays:
  this shows that the binding to the prescription comes from the transcript.
- Cost (q = 32, blow-up factor 8): proof about 6.3 ms, verification about 4.5 ms, 65,413 bytes,
  about 380 verifications per second on 2 cores. Rejecting is cheaper than accepting
  (0.9 ms at lock B, 2.9 ms at lock C). Timings vary from machine to machine;
  only the ratios between configurations are meaningful.

Layout
------

    stark/parametres.py        P = 257, generator 3, degree-8 extension (X^8 − 3), 48-bit policy
    stark/extension.py         arithmetic of F_{257^8} (product, inverse via the norm, Frobenius)
    stark/merkle_extension.py  Merkle trees whose leaves are in the extension
    stark/air_extension.py     constraints evaluated at a point of the extension
    stark/prouveur.py          prover with challenges in the extension
    stark/format_preuve.py     proof format (8 coordinates per extension element)
    stark/verificateur.py      verifier with challenges in the extension
    stark/...                  modules shared by the three folders (field, polynomials, Merkle, AIR, FRI)
    tests/                     the 5 test types
    resultats/                 logs (.log) and CSV files of this run
