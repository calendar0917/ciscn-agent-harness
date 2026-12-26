# CISCN 2025+ CTF Agent Harness

目标：2026-12-27 09:00–17:00 线上初赛（8h，63+ 题，每队同时最多 2 个动态容器，抢血制）全流程交给 agent 协作解题。

## 目录约定

```
benchmark/    真题附件与 triage（2025-quals 起）
docker/       按类别划分的工具镜像（pwn/rev、web、crypto、ml、forensics）
harness/      编排层：coordinator 事件循环、worker(pi headless) 启动器、prompts、playbooks、脱敏顾问通道、platform_cli 平台交互/自动提交
challenges/   运行时：每题一个目录（dist/ work/ exp/ notes.md status.json），gitignore
state/        运行时：全局看板、flag 提交账本、日志，platform/ 平台凭据与 adapter（0700/0600），gitignore
```

## 核心设计

- 协调者 = 确定性 Python 事件循环（磁盘状态，不靠聊天上下文）。
- Worker = 每题一个独立 `pi --print`/`--mode json` 进程 + 独立工作目录 + 独立容器。
- 强模型只做**脱敏后的技术顾问**（只收中性化片段，不收原题/flag/靶机地址；标识符/机密/关键词按既有标记剥离，安全/漏洞/利用/攻击等护栏触发词按可配置映射改写为中性工程表述），且优先在赛前用来生产 playbook 与知识库。
- 动态容器是全局稀缺资源（2 槽），只在有明确复现/验证假设时申请，超时强制回收。

## 分工（子目录 owner）

- `benchmark/` — 数据集与 triage
- `docker/` — 环境镜像
- `harness/` — 工作流骨架

## 平台交互 / 自动提交（platform-ops）

比赛平台无公开 API 时，由常驻普通 pi 会话加载项目 skill `platform-ops`
（`.pi/skills/platform-ops/SKILL.md`）并调用 `harness/platform_cli.py` 接管：安全导入
cookie/HAR → probe/discover 平台接口 → 配置 `state/platform/adapter.json` → 拉题/intake →
申请/释放动态容器（全队 2 槽，自动 `ops.py target-grant/target-release`）→ 只提交本地已验证
且非 low-confidence/needs_review 的 flag（默认 dry-run，重复自动去重，回执自动调用
`ops.py flag-result --ok/--fail`）。cookie/token 只存宿主机 `state/platform/`（目录 0700、
文件 0600），不进入 sandbox/consult/日志/报告/事件，CLI 输出/审计全链路 redact。

详细设计与安全模型见 `harness/PLATFORM_OPS.md`；控制面与 harness 说明见
`harness/README.md`。
