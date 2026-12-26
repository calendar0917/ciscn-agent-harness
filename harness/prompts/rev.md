# Reverse engineering playbook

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
checksec --file=dist/<bin> 2>/dev/null || true
strings -n 6 dist/<bin> | head -200
readelf -hW dist/<bin>; readelf -sW dist/<bin> | head -60
```
- Identify language/packer: PE (`pefile`), .NET (`dnSpy`/`ilspycmd`), Go/Rust symbols, PyInstaller (`pyinstxtractor`), Java (`jar tf`, `jadx`/`cfr`), APK (`jadx`), Wasm (`wasm2wat`), VM/bytecode custom.
- Check for packing/obfuscation (`upx -d`, section entropy script, `binwalk`). Log findings in `notes.md` before going deeper.
- Wasm: inspect `.wasm.map` source maps (may contain original AssemblyScript/TypeScript source), and load `.js` glue code directly with `node` as an oracle (you can stub `Date.now` etc. to reproduce checks).

## Unpack / decompile
```bash
mkdir -p work && cp dist/<bin> work/ && cd work
upx -d <bin> -o unpacked 2>/dev/null || true
binwalk -e dist/<bin> 2>/dev/null || true
# Ghidra headless (if installed):
analyzeHeadless /tmp/ghidra_proj proj -import ../dist/<bin> -postScript /dev/null 2>&1 | tail -40
# Rizin/radare2 quick pass:
rizin -q -c 'aaa; afl' -c 'q' dist/<bin> | head -100
# gdb batch / objdump focused:
objdump -d -M intel dist/<bin> > work/disasm.txt
grep -nE "call|jmp|cmp" work/disasm.txt | head -80
```

## Static analysis approach
1. Find entry/main via symbols or entrypoint; list imports (`readelf -sW`, `objdump -T`).
2. Identify input source (`read`, `fgets`, `scanf`, `argv`) and success branch (xref to "correct"/"wrong"/puts).
3. Rename/decompile only the relevant functions. For large binaries, script extraction of function ranges instead of reading whole disassembly.
4. Represent algorithm in Python (`exp/model.py`), test round-trips with known input/output.
5. For flags-checking routines, invert transform step by step or use symbolic execution (`angr` if installed) on the checker function:
```python
import angr
p = angr.Project("dist/<bin>", auto_load_libs=False)
# set up find/avoid addresses based on strings/xrefs, explore limited steps
```
6. For packed/VM/anti-debug, dump memory at OEP (`gdb -batch -ex 'b *0x...' -ex run -ex 'dump memory work/dump.bin ...'`), or instrument with `ltrace`/`strace`/`frida` if available.
7. Write final solver/reproducer in `exp/solve.py` printing the flag; update `notes.md` at each stage.

## Dynamic hints (local only)
```bash
ltrace -s 200 ./dist/<bin> 2>&1 | head -80
strace -f -e trace=read,write,openat ./dist/<bin> 2>&1 | head -120
gdb -q -batch -ex 'set pagination off' -ex 'b main' -ex run -ex 'info functions' ./dist/<bin>
```

## Pitfalls
- Never cat full disassembly/decompiler output; grep/slice with scripts and summarize in `notes.md`.
<!-- live:start -->
- Verify recovered input by running the binary locally; if a remote target is required, only acquire a target slot right before sending the solved input, then release.
<!-- live:end -->
