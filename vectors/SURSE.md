# SURSE: de unde vin vectorii de proba din acest director

Act de provenienta cerut de poarta de secrete (`scripts/poarta-secrete.cjs`, clasa COD TERT): fiecare fisier
de aici e o fixtura PUBLICATA de NIST sau de echipa de referinta a schemei, copiata in pachet ca sa poata fi
rulata de oricine impotriva precompilelor vii (`scripts/verify-live-precompiles.mjs`). Cheile publice si
semnaturile din ele sunt ale vectorilor de proba, nu ale nimanui de la Aere Network. Provenienta de mai jos
e citita din campul `katSource` al fiecarui fisier, scris 2026-09-02.

| fisier | schema | sursa declarata in fisier | sha256 (16) |
|---|---|---|---|
| `falcon1024_kat0.json` | NIST Falcon-1024 (round-3) — official KAT vector 0 and 1 | falcon1024-KAT.rsp (Falcon round-3 NIST submission) | `5f430ea31548fde0` |
| `falcon512_kat0.json` | NIST Falcon-512 (round-3), KAT oficial | fisierul nu poarta camp `katSource`; `README.md` (randul "official NIST Falcon KAT vector 0 for both parameter sets") il declara vectorul KAT 0 al trimiterii Falcon round-3, ca si perechea lui `falcon1024_kat0.json` | `5011efbb97f68027` |
| `mldsa44-acvp-tg8.json` | ML-DSA-44 (Dilithium2), FIPS 204 | NIST ACVP ML-DSA-sigVer-FIPS204 test vectors | github.com/usnistgov/ACVP-Server | gen-val/json-files/ML-DSA-sigVer-FIPS204 | `d9850650abdf446c` |
| `sphincs-sha2-128s-acvp-tg31.json` | SLH-DSA-SHA2-128s (SPHINCS+-SHA2-128s-simple), FIPS 205 | NIST ACVP SLH-DSA-sigVer-FIPS205 test vectors | github.com/usnistgov/ACVP-Server | gen-val/json-files/SLH-DSA-sigVer-FIPS205 | `943811677f3a2549` |
