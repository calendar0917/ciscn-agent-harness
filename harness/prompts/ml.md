# ML / AI playbook

## Triage
```bash
ls -la dist/
file dist/*
find dist -maxdepth 2 -type f -printf '%s %p\n' | sort -n | head -60
python3 - <<'PY'
import os
for root, dirs, files in os.walk("dist"):
    for f in files[:50]:
        p = os.path.join(root, f)
        print(os.path.getsize(p), p)
PY
```
- Identify task type: adversarial examples, model extraction, backdoor/poisoning, prompt injection, membership inference, data reconstruction, image/audio classification, notebook/code reading.
- Do not load giant weights into context; inspect shapes/architecture with scripts and save summaries to `work/`.
- Record model input/output interface, constraints (epsilon, query budget), and any provided API/source in `notes.md`.

## Inspection
```bash
python3 - <<'PY'
import torch
sd = torch.load("dist/model.pt", map_location="cpu")
if isinstance(sd, dict):
    for k, v in list(sd.items())[:40]:
        print(k, getattr(v, "shape", type(v)))
PY
python3 - <<'PY'
from PIL import Image
im = Image.open("dist/sample.png")
print(im.size, im.mode)
PY
jupyter nbconvert --to script dist/*.ipynb --output-dir work 2>/dev/null || true
```
- For pickles, inspect safely if untrusted (`pickletools.dis` grep for `GLOBAL`/`REDUCE`), or use restricted unpickler in a scratch dir.
- For prompts/LLM tasks, identify the exact rule/secret location in source; test minimal crafted inputs locally if a mock is provided.

## Common attack patterns
- **Adversarial example**: optimize perturbation (FGSM/PGD) or targeted patch; respect epsilon/format constraints; save generated sample to `exp/`.
- **Model extraction / inversion**: query interface systematically, log responses in `work/`; recover decision boundary/labels.
- **Backdoor / trojan**: inspect training code/data for triggers; test trigger candidates on model locally.
- **Membership inference / privacy**: compare confidence/loss distributions; script statistical tests, print only metrics.
- **Prompt injection / agent bypass**: read system prompt handling, find filter parsing mismatches, test locally with a mock first; split payloads and encode if filters block keywords.
- **Poisoned data / preprocessing**: check normalization, label mapping (`class_to_idx`), hidden files, extra metadata in checkpoints.

## Live interface workflow
- If a remote scoring API/container is required, prefer offline model analysis first. Acquire a container slot **only when your exploit script is ready to test a concrete hypothesis**, keep queries batched/minimal, and release immediately:
```bash
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-acquire --challenge <id> --hypothesis "targeted PGD with eps=8/255 against /predict" --ttl 600
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-release --challenge <id>
```

## Pitfalls
- Keep heavy artifacts in `work/` and terse metric summaries in `notes.md`; update notes after each experiment.
- Verify input shape/dtype/range and submission format locally before finalizing.
- Final reproducible script goes in `exp/solve.py` (or `exp/attack.py`); write candidate flag to `status.json`.
