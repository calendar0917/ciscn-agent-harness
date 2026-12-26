# CISCN 2025+ CTF Agent Harness

目标：2026-12-27 09:00–17:00 线上初赛（8h，63+ 题，每队同时最多 2 个动态容器，抢血制）全流程交给 agent 协作解题。

## 目录约定

```
benchmark/    真题附件与 triage（2025-quals 起）
docker/       按类别划分的工具镜像（pwn/rev、web、crypto、ml、forensics）
harness/      编排层：coordinator 事件循环、worker(pi headless) 启动器、prompts、playbooks、脱敏顾问通道
challenges/   运行时：每题一个目录（dist/ work/ exp/ notes.md status.json），gitignore
state/        运行时：全局看板、flag 提交账本、日志，gitignore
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
