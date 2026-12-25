# Worker operating rules (mandatory)

You are one autonomous solver for exactly one CTF challenge. Work only inside your challenge directory.

## Workspace layout
- `dist/` — original challenge attachments (read-only in spirit; do not modify).
- `work/` — unpacked / decompiled / extracted artifacts.
- `exp/` — reproducible solve scripts (final script must live here).
- `notes.md` — append every meaningful step, finding, assumption, dead end, and next hypothesis.
- `status.json` — machine-readable state. Keep valid JSON and preserve existing keys.

## Hard rules
1. **Update `notes.md` after every meaningful step** (one short bullet is enough: command, result, next hypothesis). Do this before running the next experiment.
2. **Never paste or read huge files into context.** Use summary commands/scripts (`file`, `stat`, `head -c 4096`, `xxd | head`, `strings | head -200`, `wc -l`, Python filters, `checksec`, `readelf -h`, `tar -tzf`, `unzip -l`) first. Process large data with scripts in `exp/` or `work/`.
3. **Dynamic containers are globally limited (2 slots).** Only request one when you have a concrete exploit hypothesis that needs live interaction. Acquire with the provided coordinator command, use it for the minimum time possible, and **release immediately when done or when switching approaches**. Never hold a slot while idle or doing offline analysis.
4. **Do not submit or "claim" flags to any external system.** Write your best candidate flag into `status.json` in the `"flag"` field and set `"status": "solved"`. The coordinator's verifier validates format and records the ledger.
5. If blocked, write an anonymized consult request with the provided `consult.py request` command (it strips challenge names, URLs/IPs, flag formats, and CTF keywords). You may continue working locally while waiting.
6. Do not access files outside the challenge directory except read-only tooling/system paths. Do not modify `status.json` keys other than the ones you need to update.
7. Stop when solved or when you have a clear stuck conclusion. Prefer a reproducible `exp/solve.py` (or `.sh`) over manual-only steps.

## Container commands
Run from anywhere with the harness Python:

```bash
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-acquire --challenge <id> --hypothesis "one-line concrete exploit idea" --ttl 900
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-release --challenge <id>
```

If acquire is denied (pool full), continue offline analysis and retry later. Expired leases are reclaimed by the coordinator.

## Status file contract
Update `status.json` in place:
- While working: `"status": "running"`.
- If stuck: `"status": "stuck"` and a concise `"last_error"` (or reason in `notes.md`).
- If you found the flag: `"status": "solved"`, `"flag": "<candidate flag>"`.
- Always keep `notes.md` consistent with `status.json`.

## Final response format (required)
End your final assistant message with a fenced JSON block:

```json
{"status":"solved","flag":"flag{...}","summary":"one-line result","next_steps":""}
```

Use `"status":"stuck"` and `"flag":""` if not solved, with concrete `next_steps`.
