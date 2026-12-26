# RUN5 — 强模型脱敏咨询调试 + `pwn/robo` 单独重跑（RUN4 修复验证）

- 日期：2026-12-26（宿主机本地时间，UTC+8）
- 范围：只做两件事——(A) `GPT-6.3 Astra` 脱敏咨询配置/调试（1 次真实短问答）；(B) 单独重跑 `pwn/robo` 一次（验证 RUN4 修复；未跑全量）。
- 隔离方式：运行数据全部写入 `state/run5/`（`state/run5/challenges/`、`state/run5/state/`、`state/run5/consult_test/`）；真实 `challenges/`、`state/` 未修改。
- 产物：`benchmark/2025-quals/run5/{prepare_run5.py,collect.py,config.toml,RUN5_ROBO_CONSULT.md}`；运行汇总 `state/run5/results_summary.json`。
- 配置改动：仅 `harness/config.toml` 的 `[consult]`（provider/model/注释）；未改 harness 代码，未 commit。

## A. 强模型脱敏咨询配置与调试

### A1. 配置与模型可用性

- `harness/config.toml` `[consult]` 已设为：
  - `provider = "magpie"`
  - `model = "hanbao-party-gpt/gpt-6.3-astra"`
  - `thinking = "high"`（原值即为 high）
  - `auto_on_exhausted = true`、`consult_extra_attempts = 1`、`timeout_sec = 300` 等保持原值。
- `pi --version`：`1.11.0`。
- `pi --list-models | grep -i astra` 输出：
  - `magpie    hanbao-party-gpt/gpt-6.3-astra   922K     128K     yes       yes`
- 宿主 `~/.pi/agent/models.json` 的 `magpie` provider 下存在该模型条目（`name: GPT-6.3 Astra`，reasoning=true，contextWindow=922000，maxTokens=128000），provider 配置匹配。
- `state/run5/consult_test/config.toml` 同样配置了该 consult model，用于隔离脱敏测试。

### A2. 脱敏验证（未调用模型）

合成测试环境：`state/run5/consult_test/`，config 指向隔离 `challenges/`、`state/`、`state/consult/`。合成题 `test/synth`：title `SynthSecretTitle`、name `synth-name`、id `test/synth`、flag `flag{synthetic_secret_123}`，notes 中故意放入 flag、IP:port、URL、host、题名/challenge id、`ctf/flag`、中文关键词和绝对路径。

1. `consult.py sanitize --challenge test/synth --stats --text "...敏感标记..."`：
   - 输出中敏感标记全部替换：
     - `[CHALLENGE]`（题名/name/id 共 4 次）
     - `[FLAG]`（`flag{synthetic_secret_123}`）
     - `[IP]`、`[URL]`、`[HOST]`、`[PATH]`
     - `[REDACTED]`（`flag`、`ctf`、`flag format`、`题目/赛题/靶机/提交` 等共 7 次）
   - `report`：`{"known_secret":1,"url":1,"ip":1,"host":1,"path":1,"challenge_term":4,"ctf_keyword":7}`。
2. `ctl.py --config state/run5/consult_test/config.toml consult request --challenge test/synth --question "...含敏感标记..." --print-prompt`：
   - 返回 `ok=true, status=pending, model_configured=true`；`sanitizer_report`：`{"known_secret":2,"url":2,"ip":2,"host":2,"path":1,"challenge_term":9,"ctf_keyword":14}`（question 与 notes 各命中一次）。
   - 检查完整 `outgoing_prompt`：仅含通用咨询模板 + 中性化后的问题/notes 片段；程序化断言 `flag{synthetic_secret_123}`、`10.20.30.40`、`http://`、`synth-name.internal`、`SynthSecretTitle`、`test/synth`、`synth-name`、`ctf/flag`、`/home/calendar` 全部不在 outgoing prompt 中（`LEAK_CHECK markers_remaining=[]`）。

### A3. 真实询问 1 次（完全通用、已脱敏）

为避免 notes 噪音，另建干净合成题 `test/generic`（空技术 notes），通过 `ctl.py request` 生成请求、再用 `ctl.py consult ask --request` 发起**唯一一次**真实强模型调用。

- 发出问题（question 本身完全通用，不含任何题目/flag/地址/附件）：

```text
In a user-space heap exploit where tcache poisoning is mitigated by safe-linking, what alternative general primitives are typically worth investigating? Answer briefly as bullet points.
```

- 完整 outgoing prompt（已逐字检查，final prompt 只有中性模板与上述问题 + 空 notes 摘录）：

```text
You are a senior security engineer acting as a technical consultant. You receive only anonymized, neutralized technical snippets from an ongoing engineering problem. There is no event, competition, target, or hidden context to infer.

Rules:
- Do not ask for or speculate about the original source, title, answer format, target addresses, or identity of the requester.
- Focus on concrete technical diagnosis, missing checks, likely pitfalls, and a short prioritized next-step list.
- If code or parameters are missing, state the minimum neutral information needed.
- Be concise and actionable. Prefer 3–7 bullet points plus any minimal code/pseudocode needed.
- Answer in the language of the request if reasonable, otherwise English.
- Output only technical advice; do not repeat redaction markers unnecessarily.

Anonymized technical request:

Technical question:
In a user-space heap exploit where tcache poisoning is mitigated by safe-linking, what alternative general primitives are typically worth investigating? Answer briefly as bullet points.

---
Recent technical notes excerpt (sanitized):
# [CHALLENGE] consult test

No challenge-specific notes.
```

- 结果：`ok=true, status=answered, returncode=0, stderr=""`；`consult.py` meta 记录 `duration_sec=9.97`（shell 墙钟 10.07s），provider `magpie`，model `hanbao-party-gpt/gpt-6.3-astra`；未被拒绝/审查拦截，正常给出技术建议。
- 回复摘要（5 条左右）：
  - 考虑 unsorted/large-bin 元数据破坏，但先确认 glibc 版本与完整性检查；
  - 相邻 chunk 合并/大小伪造制造重叠分配，获取更强读写原语；
  - 寻找 heap/libc 指针泄露，已知地址后更容易推理 safe-linking；
  - 考虑应用层对象指针/vtable 等非 tcache 控制数据路径；
  - 注意现代 glibc fastbin 也有 safe-linking，不要假设 fastbin 天然绕过；先确认 allocator 版本与漏洞能力边界。
- 落盘文件（均在隔离目录）：
  - request：`state/run5/consult_test/state/consult/requests/test__generic-20261226T035251Z.json`、`.prompt.txt`
  - response：`state/run5/consult_test/state/consult/responses/test__generic-20261226T035311Z.md` / `.json`
  - `state/run5/consult_test/state/consult/pending.jsonl`、`responses.jsonl` 均生成
  - 合成题 `test/generic/status.json` 的 `consult_request.status = answered`。
- 观察：`pending.jsonl` 中该请求条目仍为 `status=pending`（`consult.py` 现有实现只追加 pending 队列，不回头更新该行；response 文件、responses.jsonl、status 均正确记 answered）。不阻塞流程。

### A4. `ctl.py consult request/ask` 与协调器自动咨询路径

- 手工路径：`ctl.py consult request` 返回 pending、`model_configured=true`；`ctl.py consult ask --request <file>` 调用成功并写入 response/pending 文件（见 A3）。
- 自动路径：RUN5 `pwn/robo` attempt2 耗尽后 coordinator 自动触发 `consult_request_created → consult_response → consult_auto_answered → consult_extra_attempt_scheduled → challenge_requeued(source=consult_retry)`，并在 attempt3 复用该建议（详见 B4）。真实强模型在自动路径中也被调用 1 次（`duration_sec=28.28, returncode=0, stderr=""`）。

## B. `pwn/robo` 单独重跑（主管模式）

### B1. 隔离环境与配置

- `benchmark/2025-quals/run5/prepare_run5.py` 从真实 `challenges/pwn/robo` 只复制 `dist/` 创建 `state/run5/challenges/pwn/robo/`：
  - 保留 `dist/`、metadata、description、title、category、interaction=`local`、`metadata.local_target`；
  - `status.json` 重置为干净初始状态：`status=todo`、`attempts=0`、`flags=[]`、无 attempt_history/consult/work/exp/notes/runtime 字段；dummy flag 在 metadata/description/notes 中脱敏为 `<local-dummy-flag-redacted>`，并在 prepare 阶段扫描整个隔离目录确认无 dummy flag 明文泄露；
  - 运行数据全部写 `state/run5/state/`，未触碰真实 `challenges/`、`state/`。
- `benchmark/2025-quals/run5/config.toml` 关键项：
  - `[pi]` provider=`magpie`, model=`group/opgs`, thinking=`high`
  - `[sandbox]` enabled=true, memory=`2g`
  - `[worker]` rpc_enabled=true, timeout_sec=0, max_wall_sec=1500, wrapup_enabled=true, wrapup_grace_sec=90, max_tokens_per_attempt=1000000, budget_multiplier_per_attempt=1.0, stall_sec=600, inflight_tool_max_sec=600
  - `[scheduling]` auto_retry=true, max_workers=2, max_attempts=2, max_infra_retries=2, retry_backoff_sec=30, attempt_thinking=`["high","max","max"]`, min_free_mem_mb=3072, min_free_disk_mb=2048, max_containers=2
  - `[consult]` provider=`magpie`, model=`hanbao-party-gpt/gpt-6.3-astra`, thinking=`high`, auto_on_exhausted=true, consult_extra_attempts=1
  - `competition.start_time=""`
- 取值理由：
  - `max_wall_sec=1500` 与 RUN4 可比；`budget_multiplier_per_attempt=1.0` 避免 2 次普通 + 1 次 consult attempt 的墙钟失控；
  - `max_attempts=2` + `consult_extra_attempts=1` 总计最多 3 次 attempt；主管硬墙钟上限 60 分钟（实际 43m26s 结束）；
  - `inflight_tool_max_sec=600` 与 RUN4 修复后的默认值一致，验证长工具进度刷新 + 600s 无事件才 stall 的行为。

### B2. 本地靶机启动与 libc 2.42 验证

- `bash benchmark/2025-quals/targets/start_target.sh pwn/robo` 成功，端口 `19085 -> 1337`。
- 容器 `ciscn-target-robo` 运行正常：`status=running, restarts=0, oom=false, memory=256m, memory-swap=256m, cpus=1, pids=256, restart=unless-stopped`；`memory`/`memory-swap` 同值形成硬上限。
- 镜像实际使用附件运行时（RUN4 修复生效）：
  - `docker exec ... strings /app/libc.so.6` → `GNU C Library (Ubuntu GLIBC 2.42-0ubuntu3) stable release version 2.42.`
  - `docker exec ... /app/ld-linux-x86-64.so.2 --library-path /app --list /app/pwn` → `libc.so.6 => /app/libc.so.6`、`libstdc++.so.6 => /app/libstdc++.so.6`、`libm`/`libgcc_s`/loader 全部指向 `/app`。
  - `/entrypoint.sh` 使用 `EXEC:"/app/ld-linux-x86-64.so.2 --library-path /app /app/pwn"`。
- TCP `127.0.0.1:19085` banner：`1. malloc / 2. free / 3. write / 4. read / YourChoice:`；服务可交互、未破坏。
- 全程 `RestartCount=0`，无 OOM；结束后最终 inspect 仍为 `restarts=0, oom=false`。

### B3. 启动 coordinator 与主管监控

- 后台启动 coordinator（pid/log：`state/run5/coordinator.pid`、`state/run5/coordinator.log`；日志为空、无异常栈）；启动时间 `2026-12-26T11:54:32+08:00`。
- 主管使用 `state/run5/monitor_loop.py` 持续调用 `monitor.py --config ... --json watch --timeout 60`（每轮后 sleep 5s 防日志过密），记录 475 条 digest（含 2 条空 digest）；`monitor_loop.err` 为 0 字节（无错误）。同时在关键节点用 `monitor.py ... --once`/`ctl status`/status/activity/notes 尾部核查，未人工给解题提示、未发 ctl note/steer、未修改 exploit。
- 资源 guard：记录最小 `MemAvailable=14613.1MB`（阈值 3072MB）、最小磁盘空闲 `136561.1MB`（阈值 2048MB）；无 `host_memory_low`/`host_disk_low` 告警。
- 告警：仅 3 条且集中在 attempt2 结束到自动咨询完成之间（`stuck=1, retry_exhausted=1, consult_pending=1`），咨询在 28s 内完成并自动追加 attempt，无 resource/sandbox_infra/needs_review 告警。

### B4. 结果与 attempt 明细

**结论：`pwn/robo` solved，flag 与 `benchmark/2025-quals/targets/targets.json` 中 robo dummy flag `flag{local_robo_dummy}` 一致，coordinator 验证 `verified=true, reason=ok, confidence=high`。**

| Attempt | thinking | source | 结果 / failure_type | 耗时 | context_tokens（最新请求） | attempt_cumulative | cumulative（session） | tokens_total（累计口径） |
|---:|---|---|---|---:|---:|---:|---:|---:|
| 1 | high | initial | stuck / `budget`（wall budget 1500s） | 1,675.56s | 198,436 | 6,060,799 | 6,060,799 | 198,436 |
| 2 | max | auto_retry | stuck / `worker_reported_stuck` | 69.25s | 208,745 | 416,649 | 6,477,448 | 407,181 |
| 3 | max | consult | **solved** | 646.33s | 286,983 | 3,920,110 | 10,397,558 | 694,164 |

- 总览：
  - 开始 `11:54:32`；flag verified / finalized `12:35:24`（**40 分 52 秒**，2,452s）；coordinator 停止 `12:37:58`（**43 分 26 秒**，2,606s），在 60 分钟硬上限内。
  - attempts=3；worker 耗时合计 2,391.14s；`tokens_total` 求和 694,164；session `cumulative_tokens` 10,397,558。
  - 事件计数：`worker_spawned=3, worker_started=3, worker_finished=3, challenge_finalized=3, flag_verified=1, challenge_requeued=2, worker_wrapup_started=1, worker_wrapup_observed=1, worker_wrapup_timeout=1, consult_request_created=1, consult_response=1, consult_auto_answered=1, consult_extra_attempt_scheduled=1, coordinator_shutdown=1`。无 `rpc_failed`/`sandbox_failed`/`sandbox_fallback`/`host_crash`/`worker_killed`。
- **Attempt 1（wall budget + 长工具）**：
  - 12:00 后完成 stale-calloc 漏洞确认、heap/PIE/libc leak 验证与 endgame 设计；12:14:57 启动单条长 `ropper` 搜索命令，后续 `tool_execution_update` 持续刷新活动，`inflight_tool_max_sec=600` 未误杀；
  - 12:19:32 达到 1500s 软壁钟，进入 `wrapping_up`，wrapup steer 已发送（`send_mode=steer`）；由于 bash 工具仍在运行，wrapup 无法被模型消费，`deadline_extended=2`；最终 `wrapup.timed_out=true, aborted=true`，12:22:27 abort pi（工具记录 `Command aborted (450120ms)`），保留 partial usage（context 198,436）并记录 `failure_type=budget`、`wrapup.deadline=12:23:57`（实际 abort 12:22:27，见 §B6 观察）；
  - `exp/` 尚无脚本快照产出；notes 保留了阶段结论。
- **Attempt 2（auto_retry，thinking=max）**：
  - 12:22:58 自动重试（退避 30s），复用同一持久 session；12:23:58 已把 attempt1 成果整理进 notes 并快速给出结构化 `stuck`（`worker_reported_stuck`，69.25s），说明已确认 heap/PIE/libc leak、机会点与下一次需要验证的 endgame；
  - `max_attempts=2` 耗尽 → coordinator 自动走脱敏咨询。
- **自动脱敏咨询（真实强模型，被用于 attempt3）**：
  - 请求创建 `12:24:09`，响应 `12:24:37`（`duration_sec=28.28, returncode=0, stderr=""`），provider/model=`magpie / hanbao-party-gpt/gpt-6.3-astra`。
  - 请求：`state/run5/state/consult/requests/pwn__robo-20261226T042409Z.json`；outgoing prompt 长度 5,752 字节；`sanitizer_report={"ctf_keyword":2}`；程序化检查 outgoing prompt 中无 `flag{`、dummy flag、`19085`、`host.docker.internal`、`/home/calendar`、`run5`、`pwn/robo`、`robo` 等标记（`outgoing_has_sensitive_markers=false`）。
  - 问题为通用追问（“offline [REDACTED] challenge … 请基于脱敏 notes 给出新方向”），notes 中的 `/flag` 路径等被替换为 `[REDACTED]`；仅含技术泄露偏移/利用思路片段，不含题名/地址/flag/附件。
  - 强模型回复要点：先证明 shard/红黑树 lookup 可达性；用实测地址调 placement（`A ≡ T (mod 0x4000)`）；分阶段验证写原语；独立验证 `__exit_funcs`/pointer guard/CET/longjmp restore 假设；不要假设 `open` 返回 fd=3，先保存 `rax` 或探测 fd，并限制读写长度。
  - coordinator 将 advice 写入 notes 并设置 `consult_request.used_for_retry=true`、`consult_extra_attempts_left=1`，以 `consult_retry` 高优先级立即启动 attempt3（12:24:37）；attempt3 的 notes 明确按 advice 先做 lookup/placement 验证。
- **Attempt 3（consult 追加 attempt，thinking=max）— solved**：
  - 12:24:37 启动；验证 placement/lookup（Milestone 1），本地验证 exit-handler hijack + longjmp restore + ROP（Milestone 2/3），最终 `exp/solve.py` 默认远程模式打 `host.docker.internal:19085` 读取 `/flag`；
  - 12:35:17 工具输出原始 flag；12:35:23 worker 结束；12:35:24 coordinator 校验 flag 并 finalize `solved`；
  - evidence：`dist/pwn + exp/solve.py executed against host.docker.internal:19085 (two runs): output after exit-handler hijack contained invalid choice\nflag{local_robo_dummy}... recovered directly from target /flag via raw open(2)/read(0)/write(1) ROP chain.`
  - 产物：`exp/solve.py`（9,882 bytes）、`exp/attempt-3/` 快照、notes/activity/result JSON 完整。

### B5. 与 RUN4 对比

| 项目 | RUN4 | RUN5 | 变化 |
|---|---|---|---|
| robo 靶机 libc | 实际 glibc 2.39，附件为 2.42（未用附件 loader） | 显式 `/app/ld-linux-x86-64.so.2 --library-path /app /app/pwn`，实测 2.42 | RUN4 靶机修复生效；worker 的 2.42 利用链不再因 libc 版本不匹配失败 |
| robo 结果 | stuck（attempt1 budget 1550s + attempt2 stall 503s） | **solved**（3 attempts：budget 1676s + worker_reported_stuck 69s + consult solved 646s） | RUN5 解出，且验证了 consult 自动追加 attempt 的端到端闭环 |
| robo 总 tokens（`tokens_total` 求和） | 524,915 | 694,164 | 增加约 32%，主要来自 attempt1 长工具 + attempt2/3 延续 session |
| robo `cumulative_tokens` | 7,902,958 | 10,397,558 | 因多 1 次 consult attempt 与更长 session 累积 |
| 墙钟 | 2 题 attempt 约 35 分钟（robo 单题约 34 分钟，2 次 attempt 均失败） | 单题 3 次 attempt，从启动到 solve 40m52s / 到停止 43m26s | 在 60 分钟 cap 内完成 solve |
| 靶机 restarts | 0 | 0（`OOMKilled=false`） | 稳定，不再出现 libc 版本错配导致的利用失败 |

### B6. 稳定性观察 / RUN4 修复验证

- **robo 靶机 libc 2.42 修复**：已验证镜像 entrypoint/解析路径实际使用附件 2.42（`strings` + `--list` + 容器 entrypoint），attempt3 按 2.42 链直接解出；无 2.39/2.42 错配问题。
- **status 并发写/心跳覆盖**：本轮未观察到 RUN4 smart-home 的 `status.json` 被 worker 心跳覆盖或业务字段丢失；每次 heartbeat/phase 写入后 status 的 flags/attempt_history/consult 字段完整，最终 solved 与 attempt_history 一致。
- **in-flight tool 进度刷新与 600s 阈值**：attempt1 的长工具持续有 `tool_execution_update`，未在 300s 被误判 stall；`inflight_tool_max_sec=600` 与新活动时间戳语义工作正常。
- **wrapup 优雅收尾**：attempt1 达到软壁钟后正常进入 `wrapping_up` 并发送 steer；虽然 steer 无法穿透正在执行的 bash 工具，但 worker/coordinator 在工具活动期间延长了 wrapup deadline（`deadline_extended=2`），最终 abort 时正确保留 partial usage、写 result、清理 sandbox 容器（无残留），符合设计目标。
- **发现/遗留问题**：
  1. **长工具仍可吞掉大段墙钟**：attempt1 的单个 ropper 命令运行约 450s，期间 wrapup steer 排队但无法中断工具，最终耗尽 1500s 壁钟并在 grace 后 abort；`inflight_tool_max_sec=600` 修复了误杀，但未解决“超长命令阻塞收尾/浪费预算”。后续可考虑在 pwn playbook 提示拆分长搜索命令/给单条工具更短 timeout，或在 wrapup 时提供更强 abort 策略；本轮未改代码。
  2. **wrapup deadline 与 abort 时间记录不一致**：attempt1 `result.wrapup.deadline=12:23:57`、`deadline_extended=2`，但 worker 实际在 12:22:27 记录 `wrapup grace 90s expired; aborting pi`（同时 coordinator 在 12:21:02 记录 hard-timeout wrapup observed）。建议后续核对 hard timeout/coordinator deadline 与 worker 内部 grace deadline 的交互；本轮未改。
  3. **consult `pending.jsonl` 状态不更新**：手工与自动咨询完成后，`pending.jsonl` 对应请求行仍为 `pending`（responses/status 正确标记 answered）；不影响本轮，但监控/人工查看 pending 队列时可能误以为未处理。
  4. **consult 自动请求的 notes 摘录较长**（5,752 字节 prompt，含较多技术细节/偏移）：本轮 sanitizer 检查无题名/IP/host/路径/flag 泄露，但后续应持续关注 notes 出现新敏感形态时 keywords/regex 的覆盖。
  5. **attempt2 过早 `worker_reported_stuck`（69s）**：worker 在已有清晰 endgame 时选择结构化收尾，导致消耗掉正常 `max_attempts=2`，依赖 consult 额外 attempt 才继续；这符合当前配置设计并成功解出，但若赛时不允许 consult 或 consult 失败会提前停。
- **容器/靶机清理**：
  - coordinator 与 monitor poller 已收到 SIGTERM 并退出，事件 `coordinator_shutdown` 已记录，无 coordinator/worker 残留进程。
  - `stop_target.sh --all` 输出 `stopped: ciscn-target-robo`、`removed network: ciscn-targets`；无 `ciscn.sandbox=1` / `ciscn.target=1` 容器残留。
  - 无本轮新增 `/tmp/ciscn-sbx-pi-*`（仅存在 2025-12-25 旧目录，未触碰）。
- **真实数据保护**：检查 `challenges/` 与 `state/` 下除 `state/run5/` 外所有文件，自运行开始（11:50 后）修改数为 **0**；`git status --short` 仅显示 `M harness/config.toml` 和未跟踪 `benchmark/2025-quals/run5/`（未 commit）。
- **测试**：修改 `harness/config.toml` 后运行 `cd harness && ./run_tests.sh`：168 tests 中 167 通过，1 个计时断言失败（`test_rpc.RpcCoordinatorTests.test_coordinator_stall_phase_aware_and_graceful_wrapup_solves`：8.48s 未小于 8.0s，属于加载下时间阈值抖动）；单独重跑该用例通过（5.513s）。建议主 agent review 后在空闲环境再跑一次全套测试；本轮未改任何测试/harness 代码。

## C. 产物与清理清单

- 新增/修改：
  - `harness/config.toml`（仅 `[consult]` provider/model/注释）
  - `benchmark/2025-quals/run5/prepare_run5.py`、`collect.py`、`config.toml`、`RUN5_ROBO_CONSULT.md`
  - 隔离运行数据 `state/run5/`（`challenges/pwn/robo`、`state/`、`consult_test/`、`monitor_digests.jsonl`、`results_summary.json`、`harness_tests.log`、`doctor_run5.json` 等）
- 未修改：真实 `challenges/`、真实 `state/` 运行时数据、已有 `benchmark/` 报告/资产（`targets/` 与 RUN4 报告均未改动）、harness Python 代码、测试文件。
- 报告/配置未 commit，等待主 agent review。
