# Web playbook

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

## Live target workflow
- A dynamic web target is scarce (global 2 slots). **Acquire a container slot only when you have a concrete exploit hypothesis to verify against the live instance**, not for blind fuzzing of huge wordlists.
```bash
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-acquire --challenge <id> --hypothesis "SSTI in /profile name param -> RCE" --ttl 600
# use curl/python requests with session cookies; keep output small
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-release --challenge <id>
```
- Use short, targeted requests first:
```bash
curl -sS -i http://TARGET/ | head -60
curl -sS -b work/cookies.txt -c work/cookies.txt -d 'user=admin&pass=admin' http://TARGET/login
python3 - <<'PY'
import requests
s = requests.Session()
r = s.get("http://TARGET/", timeout=5)
print(r.status_code, len(r.text), r.text[:500])
PY
```
- For local source reproduction, run the app in `work/` if dependencies allow; do not hold a live slot while reading source.

## Exploit script
- Put the reproducible exploit in `exp/solve.py`, accepting target URL via env `TARGET_URL`/argv.
- Save raw responses/exfil results in `work/`; summarize in `notes.md`.
- If successful, write flag candidate to `status.json` with `"status":"solved"`, release container, and finish.
