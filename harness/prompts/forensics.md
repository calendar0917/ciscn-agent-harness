# Forensics playbook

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
# metadata first (never dump huge binaries)
exiftool dist/* 2>/dev/null | head -100
stat dist/*
# identify archive/image formats before extracting
binwalk dist/* 2>/dev/null | head -100
```
- Common artifacts: pcap/pcapng, disk/memory images, archives (zip/7z/tar/gz), images (png/jpg), logs, encrypted blobs, stego, USB/registry hives, mail.
- Log file types, sizes, hashes (`sha256sum`) and extraction plan in `notes.md`.

## Disk / archive / memory
```bash
mkdir -p work/extracted
7z l dist/<archive> 2>/dev/null | head -80
unzip -l dist/<archive> | head -80
tar -tvf dist/<archive> | head -80
binwalk -e --run-as=root dist/<img> 2>/dev/null || true
# filesystems:
mmls dist/<disk.img> 2>/dev/null | head -40
fls -r -o <offset> dist/<disk.img> 2>/dev/null | head -120
# memory:
volatility3 -f dist/<mem> windows.info 2>/dev/null | head -60 || vol.py -f dist/<mem> imageinfo 2>/dev/null | head -60
```
- For archives with large members, list first and extract selectively into `work/`.
- For deleted files, use `fls`/`icat` or `photorec`/`foremost` outputs into `work/`; grep only specific strings.

## PCAP
```bash
tshark -r dist/<cap> -q -z io,phs 2>/dev/null | head -80
tshark -r dist/<cap> -q -z conversations 2>/dev/null | head -80
tshark -r dist/<cap> -Y "http.request" -T fields -e http.host -e http.request.uri 2>/dev/null | head -80
tshark -r dist/<cap> -Y "tcp contains \"flag\"" -T fields -e tcp.stream 2>/dev/null | head -20
# extract objects only into work/
tshark -r dist/<cap> --export-objects http,work/http_objs 2>/dev/null
```
- Check DNS exfil, TLS with provided keys, USB HID (`tshark -Y usb`), FTP/SMTP creds, websocket.
- Reassemble streams to files (`tshark -r cap -q -z follow,tcp,raw,<n>`) and grep/parse with Python; don't print whole hex dumps.
- For HTTP attack traffic: inspect POST bodies and server responses (e.g. Flask SSTI `{{ config }}`), and unwrap nested encodings (repeated base64/zlib) with a script rather than manual decoding.
- For custom protocols/ciphers: extract the binary/payload from streams, reverse the transform offline, then replay/decrypt captured streams in `exp/`.

## Stego / image / log
```bash
pngcheck -v dist/<img.png> 2>/dev/null || true
zsteg dist/<img.png> 2>/dev/null | head -80
steghide info dist/<file> 2>/dev/null || true
foremost -i dist/<file> -o work/foremost 2>/dev/null || true
strings -n 8 dist/<img.jpg> | head -100
```
- Check appended data after end-of-image marker, EXIF comments, ZIP password hints, bit planes, LSB, palette order.
- Logs: normalize timestamps, grep for anomalies (`grep -iE "error|login|sudo|flag|admin"`), use Python scripts to summarize.

## Pitfalls
- Always extract into `work/`, keep `dist/` untouched.
- Summarize large outputs (`head`, counts, histograms) and update `notes.md` each step.
<!-- live:start -->
- If a task involves a live/remote forensic service, only acquire a target slot when needed and release it immediately.
<!-- live:end -->
