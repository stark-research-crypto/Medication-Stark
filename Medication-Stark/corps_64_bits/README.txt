64-bit field (reference)
========================



The whole protocol runs in the field p = 2^64 − 2^32 + 1. This folder serves as a point of
comparison for the proposed configuration: same tests, same cases, same code.

Estimated security: 55 bits (conjectured, formula of Theorem 1); the verifier rejects any
parameter set below 48 bits.

Running
-------

    sh lancer_tests.sh          (or lancer_tests.bat on Windows)

Running time on 2 cores: type 1 about 5 min, type 4 about 4 min, the others a few seconds.

Results obtained
----------------

| Type | Cases | False proofs accepted |
|---|---|---|
| 1 Dishonest provers | 197,871 | 0 |
| 2 Protocol and context | 2,592 | 0 |
| 3 Server | 299,807 | 0 |
| 4 Fuzzing | 502,456 | 0 (0 exceptions) |
| 5 Performance | 30 measurements | - |

Cost (q = 32, blow-up factor 8): proof about 1.9 ms, verification about 1.4 ms, 53,540 bytes.
The security results are the same as in the proposed configuration; the difference lies only
in the cost, and in the fact that the trace and the prover's computations do not stay in an
8-bit field.

Layout
------

    stark/parametres.py   P = 2^64 − 2^32 + 1, generator 7, no extension, 48-bit policy
    stark/...             the STARK (see the general README)
    tests/                the 5 test types
    resultats/            logs (.log) and CSV files of this run
