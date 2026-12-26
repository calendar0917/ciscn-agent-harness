# 比赛日运行手册（CISCN 2026 线上初赛）

状态：生产 `challenges/` 与 `state/` 已清空（旧数据归档在 `state/archive/pre_competition_*`），`state/platform/` 无 cookie/adapter，无残留 coordinator/worker/容器。

## 0. 开赛前 5 分钟checklist（在仓库根目录）

```bash
cd /home/calendar/code/ciscn
python3 harness/ctl.py --json doctor          # 失败项必须为 0（local_targets warn 可忽略，仅 benchmark）
python3 harness/platform_cli.py doctor        # 确认 credentials=false, adapter=false, pending=0
docker ps --format '{{.Names}} {{.Image}}'    # 确认无残留 sandbox/target 容器
ps -eo pid,cmd | grep -E 'harness/(coordinator|worker|monitor)' | grep -v grep  # 确认无残留进程
free -m && df -h .                            # 确认内存/磁盘充足
grep -n "claude-opus-5-5\|gemini-4-neon\|gpt-6.3-astra" harness/config.toml
```

预检通过后不要提前启动 coordinator，等比赛开始再启动；`state/coordinator/started_at` 会在首次启动时自动创建（用于 `global_max_wall_sec` 墙钟语义）。

## 1. 打开两个普通 pi 会话（都在 `/home/calendar/code/ciscn`）

### A. 主管会话（调度/决策）

提示词示例：

```
读 .pi/skills/ctf-orchestrator/SKILL.md，接管今天的 CISCN 流水线。
先跑 doctor，然后启动 coordinator（后台），进入 monitor loop。平台侧由另一个 platform-ops 会话负责；题目/靶机会通过 ctl/intake 进入 state。
```

主管会话负责：
- `python3 harness/ctl.py intake ...` / `--from-inbox` 收题（platform-ops 拉题会自动 intake）
- 启动 coordinator（见下）与 monitor loop：`python3 harness/monitor.py --json watch --timeout 60`
- 处理告警：并发/资源、retry、stop/abandon、note/steer、consult、target-grant、flag-result、needs_review、blocked/unblock
- 需要 dashboard 给队友看时：`nohup python3 harness/dashboard.py --port 8765 --host 0.0.0.0 > state/orchestrator/dashboard.log 2>&1 &`

手动启动 coordinator（若想自己掌控，也可让主管会话按 skill 启动）：

```bash
mkdir -p state/orchestrator
nohup python3 harness/coordinator.py run > state/orchestrator/coordinator.log 2>&1 &
echo $! > state/orchestrator/coordinator.pid
```

注意：
- 平台下发的 remote 靶机：收到 `host:port` 后 `python3 harness/ctl.py target-grant --challenge <cat/name> --host <host> --port <port>`；全队最多 2 个动态容器槽，不要编造地址。
- 自动重试/consult/fan-out/static 分支/共享知识默认开启；`[[consult.models]]` 已配置 astra(high)/opus(xhigh)/gemini(xhigh)；`broker_enabled=true`；target lease 自动续租。
- 生产配置默认 `max_wall_sec=1800`（按题可用 `ctl set --challenge ... --max-wall-sec 2400` 调整）、`max_attempts=4`、`max_consult_rounds=3`、`max_workers=6`。硬件紧张用 `ctl policy set --max-workers 4`。
- 重要：不要直接编辑 `status.json`；所有动作走 `ctl.py`/`ops.py`；强模型咨询必须走 `consult.py` 脱敏通道。
- 到比赛结束或需要停：`python3 harness/ctl.py policy set --pause-all`，再停 coordinator / dashboard / 仍在跑的 worker 由 coordinator 收尾；不要直接 rm state。

### B. Platform-ops 会话（平台交互/自动提交）

提示词示例（开赛后把平台地址/cookie/HAR 提供给它）：

```
读 .pi/skills/platform-ops/SKILL.md，接管比赛平台交互。
平台地址是 <URL>，cookie/HAR 在这里：<路径或按 skill 用 stdin 导入>。
先 probe/discover 平台接口并写 adapter，做完只读彩排和 dry-run 提交确认后再启用自动拉题/容器申请/提交。
```

流程（详见 `.pi/skills/platform-ops/SKILL.md` 与 `harness/PLATFORM_OPS.md`）：
1. 安全导入 cookie（推荐 stdin，避免 argv/history）：
   ```bash
   python3 harness/platform_cli.py cookie import --file - --format header <<'EOF'
   Cookie: ...
   EOF
   ```
   cookie 只存 `state/platform/cookies.json`（目录 700/文件 600）；绝不发 sandbox/consult/日志/聊天。
2. 发现接口并配置 adapter：
   ```bash
   python3 harness/platform_cli.py probe --url '<平台页面URL>'   # 或 probe --har <file.har>
   # 人工/会话核对输出与 adapter_draft，写到 /tmp/adapter.json 后：
   python3 harness/platform_cli.py adapter import --file /tmp/adapter.json
   ```
3. 只读彩排（dry-run）：
   ```bash
   python3 harness/platform_cli.py challenges list
   python3 harness/platform_cli.py challenges pull --no-intake
   python3 harness/platform_cli.py container status
   python3 harness/platform_cli.py submit-pending --dry-run
   ```
4. 确认无误后：
   ```bash
   python3 harness/platform_cli.py challenges pull                 # 拉题 + intake
   python3 harness/platform_cli.py container request --challenge <cat/name>   # 自动 ops target-grant；遵守 2 槽
   python3 harness/platform_cli.py submit-pending --apply         # 只提交 verified 非 low/needs_review flag；回执自动 ops flag-result
   python3 harness/platform_cli.py container release --challenge <cat/name>   # 不再需要时释放
   python3 harness/platform_cli.py sync --apply                   # 周期循环：提交 pending + 容器状态
   ```
   也可在只读彩排+小流量验证通过后，把 adapter `"allow_auto_submit": true` 打开，让无 `--apply` 的 `submit-pending` 自动发送；`--dry-run` 仍可强制只计划。
5. 遇到 captcha/2FA/登录失效/接口变更：`platform_cli.py` 会返回 `needs_human=true`，暂停自动提交，人工重新登录/导 cookie 或更新 adapter；不要尝试绕过验证码。

## 2. 两个会话如何协作

- platform-ops 拉题 → 写 `challenges/<cat>/<name>/` 并调用 `intake`；主管的 `monitor.py watch` 会发现新 challenge 并调度。
- platform-ops `container request` → 自动调用 `ops.py target-grant` → coordinator 把 remote 题从 `waiting_target` 转入 running。
- 主管/worker 验证出 flag → 主管可 `ctl flag-result --ok`（人工/platform 确认后）；platform-ops 的 `submit-pending --apply` 自动挑 verified 非 low/needs_review 的 flag 提交平台，回执自动写 `ops flag-result --ok/--fail`。
- 队友需要看进度：可开 dashboard；或直接在主管会话问，主管读 `monitor`/`ctl status`/notes/`knowledge.md` 回答。
- 重要：两个会话不要同时做同一动作；平台操作归 platform-ops，调度/重试/consult/target 授权归主管。

## 3. 告警/人工介入速记

- `waiting_target`：需要平台 host:port → `ctl target-grant`（或 platform-ops 自动 grant）。
- `needs_review` / 低置信 flag：向人报告候选 + evidence；人工确认后 `ctl flag-result --challenge ... --sub ... --flag '...' --ok|--fail`。
- `blocked`（缺运行数据/靶机/附件不完整）：不要自动重试；人工判断补附件/改用 remote，或 `ctl unblock --challenge ...`。
- `stuck` / 预算耗尽 / 多轮 consult 无进展：`ctl stop`/`retry`/`abandon`；static 题可查看 `status.branches[]`，`ctl stop --branch <id>` 单独止损。
- 资源：`ctl policy get/set`；磁盘紧张 `ctl prune --dry-run` 再 `ctl prune`。
- 比赛结束：保存 `state/flags.jsonl`、`state/submissions.jsonl`、`benchmark`/报告；停止会话与后台进程；不要删除 `state/`（但可归档）。

## 4. 已修复但需留意的行为（RUN7 后）

- consult/fanout 异步后台执行，不阻塞调度；`status.consult_in_progress=true` 表示进行中；shutdown 会记录 `consult_interrupted`。
- broker 输出先确定性 sanitize 再扫描；audit `trace.fallback=true` 表示回退到确定性脱敏文本。
- 拒答/provider_filter（含 soft guidelines / `content_filter`）会记录并触发抽象改写重试；拒答文本不会进入 advice/knowledge/notes/prompt。
- 根 `tokens_total`/`cumulative_tokens` 已汇总 main+branches（拆分字段见 README）。
- `global_max_wall_sec` 在未设 `competition.start_time` 时按 `state/coordinator/started_at` 真实墙钟；如要重新计时用 `python3 harness/coordinator.py reset-run-clock --reason ...`。
- `ctl stop --branch` 的 cancelled 终态不会被 worker 退出覆盖。
- monitor 不再把已 failed/refused 的 consult request 当 pending 告警。
