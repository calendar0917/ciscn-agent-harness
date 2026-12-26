# Pwn playbook

## Hard execution rules (mandatory)
- Wrap every self-written script/exploit with `timeout` (e.g. `timeout 60 python3 exp/solve.py`).
- Never leave an interactive program waiting for stdin; pipe input from a file/`printf` or use `subprocess.DEVNULL` plus `timeout`.
- Append a short bullet to `notes.md` after each key step / tool call; save intermediate artifacts to `work/`/`exp/` before long experiments.
- **Flag format discipline**: only wrap plaintext/passwords in `flag{...}` when the statement/attachments/game protocol explicitly requires that format; record `flag_confidence` and `evidence`, and report unconfirmed plaintext as low confidence.

## Blocked preflight (mandatory)
- Before deep enumeration, confirm the task's required runtime data/service/oracle is actually present (files, deployment data, live endpoint, oracle/flag path, complete attachments). If genuinely missing and you cannot continue, record concrete evidence in `notes.md` and report `"status":"blocked"` with `blocked_reason` (`missing_runtime_data`, `missing_oracle`, `needs_live_target`, or `incomplete_attachment`) and actionable `next_steps` instead of burning attempts as `stuck`. This is a preflight check, not an effort/efficiency limit.


## Triage (always first)
```bash
ls -la dist/
file dist/*
checksec --file=dist/<bin> 2>/dev/null || (readelf -hW dist/<bin>; readelf -lW dist/<bin> | grep GNU_STACK)
readelf -hW dist/<bin> | head -20
readelf -sW dist/<bin> | head -80
strings -n 6 dist/<bin> | head -200
```
- Identify arch, PIE/NX/Canary/RELRO, libc version (`strings libc.so.6 | grep -i 'GNU C Library'` or provided `libc.so.6`/`ld-*.so`), seccomp (`seccomp-tools dump ./bin`), syscalls (`strace -f ./bin`).
- Record mitigations + argv/input protocol in `notes.md` immediately.
- **Remote libc is not guaranteed to match attached libc files.** Do not assume the live target runs the provided `libc.so.6`/`ld-*.so`; confirm the actual version through leak/offset behavior (e.g. leaked libc addresses, symbol/offset validation, allocator behavior differences). If the target version differs, adapt the exploit to the actual version or use libc-version-independent techniques (ret2dlresolve, binary-only ROP, GOT leak + existing libc functions, syscall-oriented chains) as appropriate.

## Static analysis
```bash
objdump -d -M intel dist/<bin> > work/disasm.txt   # then grep/head, never cat whole
grep -nE "call.*(read|gets|fgets|scanf|printf|system|execve)" work/disasm.txt | head -80
python3 - <<'PY'
from pwn import *  # if pwntools available
e = ELF('dist/<bin>')
print(hex(e.symbols.get('win', 0)), e.got)
PY
```
- For stripped binaries use `ghidra` headless if installed (`analyzeHeadless`), or `rizin -q -c 'aaa; afl' -c q bin` / `radare2`.
- Decompile key function into `notes.md` as pseudocode, not giant dumps.

## Exploit workflow
1. Confirm crash/control with local run in `work/` (`python3 exp/probe.py`), use `gdb -q -batch -ex 'run' -ex 'bt'` or pwndbg.
2. Determine offset with cyclic pattern (`pwn cyclic 200` / `pwn cyclic -l <eip>`), or `gef`/`pwndbg` patterns.
3. Choose primitive: ret2win, ret2libc (leak GOT via puts/write), ROP (`ROPgadget --binary bin --only 'pop|ret' | head -100`), format string (`%p` leak + `%n` write), heap (`glibc` tcache/unsorted leak, `one_gadget libc.so.6`), SROP, FSOP.
4. Write `exp/solve.py` using pwntools; parameterize HOST/PORT from env/argv (keep local mode working without a live service).
<!-- live:start -->
5. Local test with `process('./dist/bin')`, then if a live target is provided, acquire a target slot **only when ready to test the live exploit hypothesis** and release right after.
<!-- live:end -->

## Common commands
```bash
one_gadget libc.so.6 | head -30
ROPgadget --binary dist/<bin> --only "pop|ret|leave|syscall" | head -80
seccomp-tools dump ./dist/<bin>
patchelf --set-interpreter ./ld-linux-x86-64.so.2 --set-rpath . ./work/bin_patched
LD_PRELOAD=./libc.so.6 ./dist/<bin>
python3 -c "from pwn import *; print(cyclic(200))"
```

## Pitfalls
- Stack alignment before `system`/`execve` (ret gadget).
- newline/`\x00` restrictions in input functions.
<!-- live:start -->
- Live-only targets: test payload offline first; release the target slot immediately after live verification.
<!-- live:end -->
- Update `notes.md` after each leak/offset/primitive; put final reproducible script in `exp/solve.py`.
