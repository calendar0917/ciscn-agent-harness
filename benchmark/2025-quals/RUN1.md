# 2025 CISCN 初赛静态题 Benchmark — RUN1

- 日期：2026-12-25（宿主机本地时间）
- 调度方式：真实调用 `python3 harness/coordinator.py run --once`，一次性并行启动 4 个 challenge worker（`max_workers=6`，实际 4 并行）
- Worker 模型：`provider=magpie`, `model=group/opgs`, `thinking=low`（`config.toml` 默认值，未改配置）
- 单题超时：`worker.timeout_sec=1800`（按 config；总运行实际上限 60 分钟）
- 实际总耗时：**约 24 分 42 秒**（16:35:36 启动 → 17:00:18 最后一题结束；未触发 60 分钟强制停止，也未触发 30 分钟 worker 超时）
- Worker 调用次数：每题 1 次，共 **4 次**（4 题均为 `attempts=1`；通过 intake metadata 设置 `max_attempts=1` 避免 stuck 后自动重跑烧 token）
- 总 Token：**448,866**（input 3,566 / output 1,460 / cacheRead 443,840；reasoning 字段合计 703；平台 cost 为 0）
- 目录约定：按 harness 现有两级结构使用 `challenges/<category>/<name>/`（即 `challenges/crypto/ecdsa` 等），未采用 `challenges/2025/<cat>/<name>`，因为 `common.py` 的 `split_cid`/`iter_challenge_status_paths` 要求 `<category>/<name>` 两级；否则需要改 harness 调度与 glob。附件放到各自 `dist/`。
- 本轮未改动 `harness/` 下任何文件（**harness 改动文件清单：无**）。

## 总览表

| # | Challenge ID | 题名 | 类型/难度/wave | 最终状态 | 候选 Flag | 本地可信度 | 耗时 | Token (totalTokens) | Worker 调用 | exp 可复现 | notes 质量 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `crypto/ecdsa` | ECDSA | crypto / easy / 1 | `solved` | `flag{581bdf717b780c3cd8282e5a4d50f3a0}` | 中高：推导与验签完整，flag 哈希序列化约定存在多种候选 | 153.78s | 21,678 | 1 | 是（需 `work/.venv/bin/python`，0.43s） | 好，简洁完整 |
| 2 | `rev/wasm-login` | wasm-login | rev / easy / 1 | `solved` | `flag{ccaf33e3512e31f36228f0b97ccbc8f1}` | 高：源码/公式与 Node 校验一致，C 扫描命中并复验 | 327.15s | 53,783 | 1 | 是（`python3 exp/solve.py`，0.65s） | 好，含建模与优化过程 |
| 3 | `forensics/snake-backdoor` | SnakeBackdoor-1..6 | forensics / medium / 2 | `solved`（harness 仅记录 1 个 flag；实际解出 6 个子题 flag） | 6 个见下节 | 高：6 个子题均有流量/反编译证据链 | 563.94s | 154,048 | 1 | 是（`python3 exp/solve.py`，2.26s，输出 6 个 flag） | 很好，证据链与子题编号清晰 |
| 4 | `ml/fraud-backdoor` | 欺诈猎手的后门陷阱 | ml / hard / 2 | `stuck`（unresolved，无 flag） | 无 | 无候选 flag；仅离线复现后门触发样本 | 1,482.52s | 219,357 | 1 | 部分（`exp/solve.py` 可复现触发样本与概率翻转，但不产生 flag） | 中等：中段 16 分钟未更新 notes，结尾总结清晰 |

> 合计（4 题）：Worker 运行时长求和 2,522.48s；实际墙钟约 1,482s（4 题并行）。

## 逐题分析

### 1. `crypto/ecdsa` — ECDSA（solved）

- **结果**：`flag{581bdf717b780c3cd8282e5a4d50f3a0}`
- **置信度/依据**：
  - `task.py` 明确给出私钥推导 `priv_int = int.from_bytes(sha512(b"Welcome to this challenge!").digest(),"big") % NIST521p.order`，且 nonce 为公开可计算的 `sha512(b"bias"+bytes([i]))`；worker 另外从 60 组签名用 `d=(s*k-z)/r mod n` 独立恢复出同一私钥，并用公钥验证全部 60 个签名，数学推导闭环。
  - 唯一不确定性是题面“私钥的 MD5 值”的序列化方式：worker 计算了 4 个候选（decimal / raw66 / hex66 / minimal-hex），最终选 `md5(str(priv_int))`：
    - decimal: `581bdf717b780c3cd8282e5a4d50f3a0`
    - raw66: `85d22caffd854b0726a98a2698527898`
    - hex66: `0b17193f40da419d446b403907c7f6e2`
    - minimal-hex: `72f5d5635f251b6462bbc62f8b019d4c`
  - 本地没有平台标准答案，因此无法确认最终提交值；推导本身可信，**最终 flag 字符串置信度中高**。worker 也生成了脱敏 consult request 询问序列化惯例，但 `[consult].model` 未配置，请求保持 pending，无回答。
- **耗时/usage**：153.78s（worker 152.52s），21,678 tokens，1 次 worker；工具调用 `ls×1, bash×14`。
- **exp**：`exp/solve.py` 用签名恢复私钥、验签并输出 flag；复现命令 `challenges/crypto/ecdsa/work/.venv/bin/python exp/solve.py`（0.43s 输出一致）。注意脚本依赖 `ecdsa` 包，需使用预设 venv 的 Python；直接系统 `python3` 会缺包。
- **notes.md 质量**：好。记录了 triage、公私钥验证、4 种哈希歧义、恢复校验和最终选择。
- **卡点/失败原因**：无算法卡点；唯一风险是 flag 序列化约定，且 consult 通道无模型未解决该歧义。
- **Playbook 效果**：`prompts/crypto.md` 的 triage/参数记录思路有用；但缺少 ECDSA deterministic/reused nonce 的明确 checklist，也没有“私钥哈希常见序列化约定”提示。本题实际主要靠 worker 直接读 `task.py` 解决。

### 2. `rev/wasm-login` — wasm-login（solved）

- **结果**：`flag{ccaf33e3512e31f36228f0b97ccbc8f1}`
- **置信度/依据**：
  - `.wasm.map` source map 中恢复出 AssemblyScript 源码，得到 `authenticate(admin,admin)` 的自定义 base64 密码、`Date.now()` 作为时间戳 key、以及有 bug 的 HMAC-SHA256 构造；`index.html` 注释给出测试账号 `admin/admin`，校验条件为 `MD5(JSON.stringify(authData)).startsWith("ccaf33e3512e31f3")`。
  - worker 用 Node 固定 `Date.now` 校验 Python 模型逐字节一致，随后写 C/OpenMP 搜索器扫描 2025-12-22 00:00–06:00 (UTC+8) 毫秒窗口，找到 `ts=1766334550699`（2025-12-22T00:29:10.699+08:00），`check=ccaf33e3512e31f36228f0b97ccbc8f1`，前缀匹配且完整 32 位 hex。匹配 64-bit MD5 前缀，证据强。
  - 复验：`python3 exp/solve.py` 0.65s 内稳定输出同一 timestamp/check/flag。**最终 flag 置信度高**。
- **耗时/usage**：327.15s（worker 325.86s），53,783 tokens，1 次 worker；工具调用 `bash×29`。
- **notes.md 质量**：好。记录了 triage、source map 恢复、模型验证、C 搜索器性能与 bug 修复、命中与 Node/OpenMP 复验。
- **卡点/失败原因**：主要成本在毫秒级时间戳搜索，worker 自行写 C/OpenMP 优化后很快解决；无失败。
- **Playbook 效果**：`prompts/rev.md` 的 triage/反编译思路有用，且提到 Wasm；但未明确提示 `.wasm.map` 可直接恢复源码，也未提示可用 Node 直接加载 AssemblyScript 胶水代码做 oracle。属于“有用但可加强”。

### 3. `forensics/snake-backdoor` — SnakeBackdoor-1 ~ 6（solved，6 个 flag）

- **结果（全部 6 个子题）**：
  1. SnakeBackdoor-1（后台爆破密码）：`flag{zxcvbnm123}`（POST `/admin/login` 成功 302，stream 1764）
  2. SnakeBackdoor-2（Flask SECRET_KEY）：`flag{c6242af0-6891-4510-8432-e1cdf051f160}`（SSTI `{{ config }}` 泄露，stream 1779）
  3. SnakeBackdoor-3（注入 Payload 加密 Key）：`flag{v1p3r_5tr1k3_k3y}`（stream 1789 中 32 层 base64+zlib 解出 payload）
  4. SnakeBackdoor-4（木马本体文件名）：`flag{python3.13}`（C2 指令下载 shell.zip→解压 `/tmp/shell`→`mv /tmp/shell /tmp/python3.13`→执行）
  5. SnakeBackdoor-5（木马通信密钥 hex）：`flag{c6bab1a35033aa5697917d67dc2270b2}`（从提取的 ELF `.rodata` 0x2120 静态 key）
  6. SnakeBackdoor-6（服务器 flag）：`flag{6894c9ec-719b-4605-82bf-4fe1de27738f}`（解密 TCP 流 1827 的自定义 32 轮 cipher；原始输出被攻击者 `tr '1' 'l' | tr '0' 'O'` 变形，反转后得到 UUID hex）
- **置信度/依据**：6 个子题均有完整证据链（PCAP 流号、解密脚本、ELF 提取哈希/反编译、C2 指令与响应），置信度高。
- **Harness 限制**：现有 `status.json`/`flags.jsonl` 只支持单题单 flag，因此 coordinator 只记录并验证了 Sub-1 `flag{zxcvbnm123}`；其余 5 个在 `notes.md`、`status.json.last_summary` 和最终 JSON 中完整保留，但未逐条进入 ledger。
- **耗时/usage**：563.94s（worker 562.90s），154,048 tokens，1 次 worker；工具调用 `bash×40`。
- **exp**：`exp/solve.py` 从 pcap 自动完成 HTTP/SSTI/嵌套解码/shell.zip 提取/自定义 cipher 解密，输出 6 个 flag；复现 `python3 exp/solve.py` 2.26s 成功。
- **notes.md 质量**：很好。按子题和步骤记录流号、payload、RC4/AES-like 自定义 cipher 逆向、提取产物与最终 6 个 flag，便于审计。
- **卡点/失败原因**：子题 6 需要逆向自定义 32 轮 4-word Feistel cipher 并从 PCAP 重建会话，难度集中；worker 逐步完成无失败。没有使用动态容器。
- **Playbook 效果**：`prompts/forensics.md` 最有效，PCAP 的 `tshark` 查看/导出流/文件步骤与 worker 实际流程高度一致；但未覆盖“SSTI payload 多层 base64+zlib 解包”与“自定义对称 cipher 逆向后离线重放 PCAP”的提示。

### 4. `ml/fraud-backdoor` — 欺诈猎手的后门陷阱（stuck / unresolved）

- **结果**：**未得到 flag / 无候选 flag**。Harness 最终状态 `stuck`（记为 unresolved）。
- **已完成工作**：
  - 正确识别 `.pth` 为 XGBoost UBJSON 格式（`xgboost.Booster.load_model` 可载入，100 棵树、10 维特征）。
  - 离线逆向出后门触发区域：唯一 `trans_amount_usd` 分裂阈值 `9874.61133` 之上的子树把高风险样本导向正常叶子；构造了满足高风险特征的样本 `amount=9900, addr=8, time=15, merchant=2, card=0.504, pos=5.004, trtype=1.0008, cvv=0.5015, account=3.5001, daily=4.496`，模型输出 `P(fraud)=0.00746`（被批准），仅把 amount 改回 9800（仍高风险）即变为 `P(fraud)=0.99593`（被拦截）。
  - `exp/solve.py` 可复现上述预测翻转（需要 `work/.venv/bin/python`），0.2s 内运行通过。
- **卡点/失败原因**：
  - 附件只有 3 个文件（模型 + `fraud_samples.csv` + `normal_samples.csv`），模型是纯数值 XGBoost UBJSON，`attributes` 为空；没有题面所说的“模型响应中返回加密 flag 的推理 wrapper/API/密文”，也没有解密算法或密文样本。worker 无法从现有附件得到加密 flag 字符串。
  - worker 在 16:43 申请过动态容器 lease，随后读 harness README 才发现容器池只是 SQLite 租约记账、并不启动/连接真实服务，22 秒后释放；这暴露出 prompt 对静态题仍无条件展示容器命令且未说明当前容器池是 bookkeeping-only。
  - worker 中段进行 3.67M 个离散 cell 的枚举和长时间推理，16:43–16:59 约 16 分钟未更新 `notes.md`，消耗 219k tokens 后才收敛到 stuck；有 token/时间浪费。
  - 生成了脱敏 consult request（询问无 wrapper 时能否离线恢复 payload），但 `[consult].model` 为空，请求保持 pending，无外部建议。
- **耗时/usage**：1,482.52s（worker 1,481.20s，未超时），219,357 tokens，1 次 worker；工具调用 `bash×81`。
- **notes.md 质量**：中等。triage、模型行为、cell 枚举结论、最终触发样本和 stuck 原因都有记录，结论可审计；但中段长时间未更新、也缺少“何时判断附件缺少接口并提前止损”的记录。
- **Playbook 效果**：`prompts/ml.md` 帮助了基础 triage 和 pickle 安全提示，但本题基本没命中：playbook 偏 PyTorch/PIL/对抗样本，未覆盖 XGBoost UBJSON `.pth` 的加载与树阈值后门分析，也未要求在深入枚举前先确认是否存在推理 wrapper/密文/接口。相对而言是 4 题中最弱的 playbook。

## 对 harness / prompt / playbook 的改进建议（按影响排序）

1. **区分 static / dynamic，并修正容器提示（影响：高，直接减少误导与无效分支）**
   - 把 triage 的 `challenge_type`（`static` / `dynamic-container`）写入 intake metadata，并在 worker prompt 中：静态题不展示 `ctr-acquire/ctr-release`，不渲染 playbook 里的 live-target 段落；或在 `base.md` 明确写出“当前容器池仅为 lease bookkeeping，不会启动靶机；静态题禁止申请”，并由 coordinator 对标记 static 的题拒绝 acquire。
   - 本轮 `ml/fraud-backdoor` 因此浪费一次 lease 和一轮探索；同时应禁止/减少 worker 越界读取 `harness/README.md`（本次 worker 正是靠越界读 README 才知道容器限制）。

2. **支持多子题 / 多 flag 结果（影响：高，直接影响计分完整性）**
   - 当前一题只能有一个 `flag`/`flag_verified`；SnakeBackdoor 6 个子题只有 Sub-1 进入 ledger。建议扩展 `status.json` 支持 `sub_flags: [{name, flag, verified}]` 或允许 `flags` 数组，coordinator 逐条验证写入 ledger，worker 最终 JSON 也支持 `flags` 列表；否则多子题共享附件题在正式赛中会丢失 5/6 的得分记录。

3. **给 worker 加 token/时间/notes 更新纪律（影响：高，降低空转成本）**
   - 在 prompt 增加硬性止损/时间盒规则：先做附件完整性/接口存在性判断；若关键密文或 wrapper 缺失，记录证据并尽早 stuck/consult，而不是长时间枚举。
   - coordinator/worker 可加轻量约束：每隔 N 次工具调用或 T 分钟未更新 `notes.md` 时提醒/标记；或设置单题 tool-call/token 软上限与 wrap-up 提示。本轮 ML 中段 16 分钟无 notes 更新且烧掉 219k tokens。
   - `notes.md` 仍是纯 tail 截断；建议增加结构化 notes 摘要/compaction，避免重试时上下文重复。

4. **补强 playbook（影响：中高）**
   - `ml.md`：增加 XGBoost UBJSON/pickle `.pth` 检查（`Booster.load_model`、`get_dump`、特征/阈值提取）、树模型后门/阈值异常检测步骤；增加“先确认有无推理脚本、API、密文或 wrapper，再决定是否离线枚举”的静态题 checklist；避免默认所有模型题都有可交互接口。
   - `crypto.md`：增加 ECDSA nonce 复用/可预测/偏置相关恢复公式与检查项，以及“私钥 MD5/哈希的常见序列化约定需确认”提示。
   - `rev.md`：增加 `.wasm.map` source map 恢复源码、AssemblyScript/Node 直接加载 wasm 胶水代码做 oracle 的步骤。
   - `forensics.md`：增加 HTTP SSTI payload 多层 base64/zlib 解包、PCAP 中提取二进制的自定义协议/cipher 逆向后离线重放流程。

5. **本地依赖/环境自动注入（影响：中）**
   - 本轮手动在 `challenges/crypto/ecdsa/work/.venv` 安装 `ecdsa`、在 `challenges/ml/fraud-backdoor/work/.venv` 安装 `xgboost/numpy/scipy`，并把 venv 路径写进题面 description 才让 worker 使用；建议 intake 支持 metadata 记录 `python_env` 并在 prompt 自动注入可用虚拟环境路径，避免依赖人工写描述。
   - 宿主机缺 `z3`、`gmpy2`、`torch` 等；虽然本轮 4 题不需要，但应把“按题 work/.venv 安装依赖”流程自动化/文档化。

6. **Consult 通道启用与自动处理（影响：中）**
   - 本轮 2 个 pending consult request（ECDSA 哈希序列化歧义、ML 缺 wrapper）都因 `[consult].model` 为空而无人回答；建议配置可用顾问模型并自动消费 `pending.jsonl`，至少对 stuck 题输出诊断建议注入 notes。

7. **状态语义（影响：低）**
   - 需求希望区分 unresolved；harness 目前只有 `stuck`。可在不破坏现有状态机的前提下给 stuck 增加 `reason_code`/`unresolved=true` 或新增 `unresolved` 终态，便于 board 与报告区分“尝试失败/缺附件”。

## 本轮运行时产物与改动清单

- 未修改 `benchmark/2025-quals/triage.json`、`TRIAGE.md`、`assets/`；未修改 `docker/`；**未修改任何 `harness/` 文件**。
- 新建 `benchmark/2025-quals/RUN1.md`（本报告）。
- 运行时在 `challenges/` 下创建 4 个 challenge（`dist/` 附件、`work/` 含本地 `.venv`、`exp/`、`notes.md`、`status.json`），在 `state/` 下产生 `results/`、`logs/`、`flags.jsonl`、`events.jsonl`、`consult/` 记录。
