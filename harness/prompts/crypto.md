# Crypto playbook

## Triage
```bash
ls -la dist/
file dist/*
# text-based tasks: read only head and structure summary
for f in dist/*; do echo "== $f"; wc -c "$f"; head -c 500 "$f"; echo; done
```
- Identify primitive: RSA, ECC, DH, AES/block cipher mode, LFSR/stream, hash length extension, lattice, PRNG, custom math.
- Log parameters (n/e/c, curves, modulus size, IV/mode) in `notes.md`; avoid dumping full ciphertexts/keys into context—write scripts to parse them.

## RSA checklist
- Small `e` (3/5/17) with small message -> integer root (`gmpy2.iroot` / Python `nthroot`).
- Common modulus, shared prime (`gcd(n1,n2)`), close primes (Fermat), `p` or `q` leaked, `d` small (Wiener), `phi` leaked.
- Factoring: `factordb` offline DB if provided, `sympy.factorint` for small, `yafu`/`cado-nfs` if installed, Pollard p-1/rho scripts.
- `e` and `phi(n)` not coprime / multi-prime / partial key exposure (Coppersmith via Sage if available).
- Padding/oracle tasks: inspect server protocol, use scripted oracle (acquire container only when exploit ready).

```bash
python3 - <<'PY'
from Crypto.Util.number import *
# parse n,e,c and run targeted checks; print only conclusions
PY
python3 -c "import gmpy2; print(gmpy2.iroot(123456789, 3))"
# Sage scripts: save to exp/solve.sage, run `sage exp/solve.sage`
```

## Symmetric / misc checklist
- ECB detection: repeated 16-byte blocks (`blocks = [ct[i:i+16] for i in range(0,len(ct),16)]`).
- CBC bit flipping, padding oracle, IV reuse, CTR nonce reuse (XOR ciphertexts), fixed nonce.
- AES key = hash/weak password -> `john`/`hashcat` only with small candidate wordlist, or direct derivation from source.
- Hash length extension (`hashpump`/custom), weak HMAC, Merkle-Damgard.
- LFSR/PRNG: Berlekamp-Massey (`sage` or Python), recover state from outputs.
- Lattice/knapsack: Sage `Matrix` / fpylll if available.

## Workflow
1. Summarize the math/protocol in `notes.md` and write parser script in `exp/` or `work/`.
2. Test the hypothesis locally with synthetic values before touching any server.
3. Write final reproducible solver in `exp/solve.py` (or `exp/solve.sage`); print only the recovered key/plaintext.
4. If live oracle needed, acquire a container slot only once the scripted interaction is ready; release immediately after.

## Pitfalls
- Validate decrypted plaintext format locally; do not assume `long_to_bytes` direction.
- Watch endianness and byte/bit conversions; log intermediate checks in `notes.md`.
- Keep huge matrices/ciphertexts in files, not in the conversation.
