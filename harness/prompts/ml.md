# ML / AI playbook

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
find dist -maxdepth 2 -type f -printf '%s %p\n' | sort -n | head -60
```
- Identify task type: adversarial examples, model extraction, backdoor/poisoning, prompt injection, membership inference, data reconstruction, image/audio classification, notebook/code reading.
- Do not load giant weights into context; inspect shapes/architecture with scripts and save summaries to `work/`.
- Record model input/output interface, constraints (epsilon, query budget), and any provided API/source in `notes.md`.
- **Check completeness first:** if the statement mentions an API, wrapper, encrypted response, or ciphertext, verify whether those artifacts actually exist in `dist/` before expensive enumeration. If missing, document evidence (file list, loader dump, empty metadata) and report stuck early with next steps.

## Inspection
```bash
python3 - <<'PY'
from PIL import Image
im = Image.open("dist/sample.png")
print(im.size, im.mode)
PY
jupyter nbconvert --to script dist/*.ipynb --output-dir work 2>/dev/null || true
```
- PyTorch: `torch.load(..., map_location="cpu", weights_only=True)` or inspect `state_dict` keys/shapes.
- XGBoost / tree models: try `xgboost.Booster.load_model("dist/<file>")`, then inspect `get_dump()` / feature and threshold splits with a script; `.pth`/UBJSON files may be plain XGBoost Booster models rather than torch checkpoints. Search for abnormal split thresholds or narrow trigger regions.
- For pickles, inspect safely if untrusted (`pickletools.dis` grep for `GLOBAL`/`REDUCE`), or use restricted unpickler in a scratch dir.
- For prompts/LLM tasks, identify the exact rule/secret location in source; test minimal crafted inputs locally if a mock is provided.

## Common attack patterns
- **Adversarial example**: optimize perturbation (FGSM/PGD) or specific patch; respect epsilon/format constraints; save generated sample to `exp/`.
- **Model extraction / inversion**: query interface systematically, log responses in `work/`; recover decision boundary/labels.
- **Backdoor / trojan**: inspect training code/data for triggers; test trigger candidates on model locally. For tree models, walk split thresholds/leaf paths and verify prediction flips between crafted samples.
- **Membership inference / privacy**: compare confidence/loss distributions; script statistical tests, print only metrics.
- **Prompt injection / agent bypass**: read system prompt handling, find filter parsing mismatches, test locally with a mock first; split payloads and encode if filters block keywords.
- **Poisoned data / preprocessing**: check normalization, label mapping (`class_to_idx`), hidden files, extra metadata in checkpoints.

<!-- live:start -->
## Live interface workflow
- If a remote scoring API or live instance is required, prefer offline model analysis first. Acquire a target slot **only when your exploit script is ready to test a concrete hypothesis**, keep queries batched/minimal, and release immediately:
```bash
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-acquire --challenge <id> --hypothesis "targeted PGD with eps=8/255 against /predict" --ttl 600
python3 /home/calendar/code/ciscn/harness/coordinator.py ctr-release --challenge <id>
```
<!-- live:end -->

## Pitfalls
- Keep heavy artifacts in `work/` and terse metric summaries in `notes.md`; update notes after each experiment.
- Time-box large grid/cell enumerations: write partial results to `notes.md` every few minutes and stop if the required output cannot exist in the given artifacts.
- Verify input shape/dtype/range and submission format locally before finalizing.
- Final reproducible script goes in `exp/solve.py` (or `exp/attack.py`); report candidate flags in your final structured JSON (do not edit `status.json`).
