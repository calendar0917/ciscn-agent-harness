# Web playbook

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
find dist -maxdepth 3 -type f | head -100
cat dist/README* 2>/dev/null | head -100
# if source is provided:
find dist -name '*.py' -o -name '*.js' -o -name '*.php' -o -name 'Dockerfile' -o -name '*.conf' | head -100
grep -RInE "flag|secret|admin|debug|exec|system|eval|include|upload|sql|jwt|session" dist --include='*.py' --include='*.js' --include='*.php' | head -120
```
- Identify stack/framework, routes, auth mechanism, session/JWT, uploads, SSRF, template rendering, deserialization, SQL, command injection.
- Record attack surface table in `notes.md` (route -> source file -> candidate bug).

## Source review checklist
- [ ] Auth bypass / IDOR / weak comparison (`==`, type juggling, `strcmp` bypass, empty password).
- [ ] SQL injection (string concat, raw queries), second-order SQLi.
- [ ] SSTI (Jinja2/Twig/Freemarker): probe `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`.
- [ ] Command injection / unsafe `eval` / `pickle` / `yaml.load` / PHP unserialize.
- [ ] File read/path traversal (`../`, symlink, `/proc/self/environ`), LFI/RFI.
- [ ] SSRF (internal services, cloud metadata, gopher/file), redirects.
- [ ] Upload bypass (extension/MIME/magic bytes, path control, archive extraction).
- [ ] JWT (`alg:none`, weak HS256 secret, `jku`/`kid` injection).
- [ ] Prototype pollution / XSS (if bot/admin visits).
- [ ] Race conditions / replay / weak random / predictable tokens.

<!-- live:start -->
## Live target workflow
- A live remote challenge instance is scarce (global 2 slots). **Acquire a target slot only when you have a concrete exploit hypothesis to verify against the live instance**, not for blind fuzzing of huge wordlists.
```bash
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-acquire --challenge <id> --hypothesis "SSTI in /profile name param -> RCE" --ttl 600
# use curl/python requests with session cookies; keep output small
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-release --challenge <id>
```
- Use short, targeted requests first:
```bash
curl -sS -i http://TARGET:PORT/ | head -60
curl -sS -b work/cookies.txt -c work/cookies.txt -d 'user=admin&pass=admin' http://TARGET:PORT/login
python3 - <<'PY'
import requests
s = requests.Session()
r = s.get("http://TARGET:PORT/", timeout=5)
print(r.status_code, len(r.text), r.text[:500])
PY
```
- For local source reproduction, run the app in `work/` if dependencies allow; do not hold a live slot while reading source.
<!-- live:end -->

## Exploit script
- Put the reproducible exploit in `exp/solve.py`.
<!-- live:start -->
- Accept the live service address via env `TARGET_URL` / argv.
<!-- live:end -->
- Save raw responses/exfil results in `work/`; summarize in `notes.md`.
- If successful, report candidate flag(s) with `"status":"solved"` in your final structured JSON and finish (do not edit `status.json`).
