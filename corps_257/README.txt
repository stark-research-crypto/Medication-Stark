Field F_257 only
================



The whole protocol runs in the Fermat field p = 257 = 2^8 + 1: trace, subgroup of order 16,
domain L = 3·<w_128>, and also the random challenges (z, alpha, gamma, FRI challenges).

Purpose of this folder: to show that the base field alone is not enough. A challenge drawn
from 257 values can hit a root of a low-degree polynomial; Theorem 1 of the article then gives
an upper bound above 1, that is, no guarantee. The security policy is disabled
(MIN_BITS = 0) to measure what F_257 alone actually accepts.

Running
-------

    sh lancer_tests.sh          (or lancer_tests.bat on Windows)

Running time on 2 cores: type 1 about 3 min, type 4 about 3 min, the others a few seconds.

Results obtained
----------------

| Type | Cases | False proofs accepted |
|---|---|---|
| 1 Dishonest provers | 197,847 | 38,472 |
| 2 Protocol and context | 2,592 | 0 |
| 3 Server | 299,807 | 0 |
| 4 Fuzzing | 502,732 | 0 (0 exceptions) |
| 5 Performance | 21 measurements | - |

Type 1 in detail:
- 1.B, the 65,533 non-compliant calendars × 3 strategies: 38,245 accepted out of 196,599 (19.5%);
  naive 18,654, forced out-of-domain point 464, lying out-of-domain values 19,127;
- 1.C, non-binary traces: 224 accepted out of 1,170;
- 1.D, false final status: 3 accepted out of 27;
- 1.E, without policy: 1,586 acceptances, whatever the number of queries.

Types 2, 3 and 4 find no flaw: context binding, the server and strict proof parsing do not
depend on the field size. The problem is only algebraic soundness, which justifies drawing
the challenges in the extension (folder corps_257_extension_257_8).

Layout
------

    stark/parametres.py   P = 257, generator 3, no extension, policy disabled
    stark/...             the STARK (see the general README)
    tests/                the 5 test types
    resultats/            logs (.log) and CSV files of this run
