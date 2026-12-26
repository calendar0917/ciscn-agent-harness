# Crypto playbook

## Hard execution rules (mandatory)
- Wrap every self-written script/exploit with `timeout` (e.g. `timeout 60 python3 exp/solve.py`).
- Never leave an interactive program waiting for stdin; pipe input from a file/`printf` or use `subprocess.DEVNULL` plus `timeout`.
- Append a short bullet to `notes.md` after each key step / tool call; save intermediate artifacts to `work/`/`exp/` before long experiments.
- **Flag format discipline**: only wrap plaintext/passwords in `flag{...}` when the statement/attachments/game protocol explicitly requires that format; record `flag_confidence` and `evidence`, and report unconfirmed plaintext as low confidence.

## Blocked preflight (mandatory)
- Before deep enumeration, confirm the task's required runtime data/service/oracle is actually present (files, deployment data, live endpoint, oracle/flag path, complete attachments). If genuinely missing and you cannot continue, record concrete evidence in `notes.md` and report `"status":"blocked"` with `blocked_reason` (`missing_runtime_data`, `missing_oracle`, `needs_live_target`, or `incomplete_attachment`) and actionable `next_steps` instead of burning attempts as `stuck`. This is a preflight check, not an effort/efficiency limit.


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
<!-- live:start -->
- Padding/oracle tasks: inspect server protocol, use scripted oracle (acquire a target slot only when the exploit script is ready).
<!-- live:end -->

```bash
python3 - <<'PY'
from Crypto.Util.number import *
# parse n,e,c and run focused checks; print only conclusions
PY
python3 -c "import gmpy2; print(gmpy2.iroot(123456789, 3))"
# Sage scripts: save to exp/solve.sage, run `sage exp/solve.sage`
```

## ECC checklist
- Check for nonce reuse / predictable nonce / biased nonce: with two signatures sharing `k`, recover `k=(z1-z2)/(s1-s2)`, then `d=(s*k-z)/r mod n`; verify recovered key against all signatures and public key.
- For hashed private keys or derived values, record every plausible serialization convention (raw bytes, decimal, hex, minimal hex) and verify against local artifacts before finalizing.

## Symmetric / misc checklist
- ECB detection: repeated 16-byte blocks (`blocks = [ct[i:i+16] for i in range(0,len(ct),16)]`).
- CBC bit flipping, padding oracle, IV reuse, CTR nonce reuse (XOR ciphertexts), fixed nonce.
- AES key = hash/weak password -> `john`/`hashcat` only with small candidate wordlist, or direct derivation from source.
- Hash length extension (`hashpump`/custom), weak HMAC, Merkle-Damgard.
- LFSR/PRNG: Berlekamp-Massey (`sage` or Python), recover state from outputs.
- Lattice/knapsack: Sage `Matrix` / fpylll if available.

## Workflow
1. Summarize the math/protocol in `notes.md` and write parser script in `exp/` or `work/`.
2. Test the hypothesis locally with synthetic values before using any external service.
3. Write final reproducible solver in `exp/solve.py` (or `exp/solve.sage`); print only the recovered key/plaintext.
<!-- live:start -->
4. If a live oracle is needed, acquire a target slot only once the scripted interaction is ready; release it immediately after.
<!-- live:end -->

## Pitfalls
- Validate decrypted plaintext format locally; do not assume `long_to_bytes` direction.
- Watch endianness and byte/bit conversions; log intermediate checks in `notes.md`.
- Keep huge matrices/ciphertexts in files, not in the conversation.
