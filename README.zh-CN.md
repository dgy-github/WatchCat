# WatchCat（守望猫 `wcx`）

[English](README.md) | 简体中文

**WatchCat（守望猫）** 是一个基于原生 Rust 与 Tauri 2 + Svelte 5 构建的 **Local-First（本地优先）、有界自主个人智能代理（Personal Agent）运行时引擎**。

WatchCat 脱胎于 [BugleCat](https://github.com/dgy-github/BugleCat) 的系统级底座，专门针对 24×7 个人助理最核心的工程难题进行架构演进：**默认撤防（Disarmed）的持久委托状态机**、**人工零延迟抢占**、**Windows AppContainer 内核级沙箱**、**跨应用软真值回执（ActionReceipt）**，以及受 **14 天 Shadow 基线与 60 分奇点门禁**保护的在线智能复利闭环。

## 核心架构特性

1. **事件驱动的持久 Goal 与人工优先抢占（`wcx-protocol` / `wcx-app-server`）**
   - 跨进程文件锁 + 版本号原子 CAS 更新 `GoalSnapshot`，进程内 `Armed` 激活位绝不静默落盘自启。
   - 前置低成本 `TriggerGate` 预筛外部信号，去重且命中目标后才唤醒主循环；无人值守唤醒态默认剥离不可逆外部写工具 Schema。
   - 延迟槽抢占（Deferred Slot）：人工消息到达瞬间暂停后台轮次并移交会话租约。
2. **跨领域软真值回执与 Shadow 复利闭环（`wcx-core/src/outcome.rs`）**
   - 持续度量带 Wilson 95% 置信区间的无人工介入完成率（`ACR-strict` / `ACR-tolerant`）。
   - 通过 `ActionReceipt` 将代码真值泛化至个人事务（草稿发送编辑距离、日程/待办回滚检测、主动建议卡片采纳与忽略率）。
   - 记忆调权、模型路由升级与主动提醒阈值默认运行于 `shadow` 观测模式，跨过 14 天基线门禁后方可开启线上生效。
3. **注意力优先的三级触达姿态（`L0` / `L1` / `L2`）**
   - `L0 静默摘要`：低置信或高频信息静默归档至定时简报（Digest），零弹窗打扰。
   - `L1 待确认草稿`：未跨过 60 分奇点的任务自动备齐上下文与待发送草稿卡片，一键确认。
   - `L2 有界自动执行`：滚动 30 天满足 `n >= 30`、`ACR-strict` 下界 `>= 60%` 且返工率 `<= 15%` 的可逆动作自动执行并支持回滚；不可逆外部动作始终经 `action_review` 强确认。
4. **原生轻量与内核级安全边界（`wcx-tools` / `wcx-sandbox`）**
   - 免管理员权限的 Windows AppContainer 内核沙箱、只读并发批处理与写操作串行屏障、软/硬工具收敛熔断，以及零重型脚本运行时依赖的原生桌面端。

## 目录结构

- `rust/crates/wcx-*` —— 11 个核心 Rust Crates（`wcx-protocol`、`wcx-thread-store`、`wcx-config`、`wcx-sandbox`、`wcx-provider`、`wcx-mcp`、`wcx-context`、`wcx-tools`、`wcx-core`、`wcx-app-server`、`wcx-cli`）
- `rust/gui/` —— Tauri 2 + Svelte 5 桌面客户端
- `rust/harness/` —— 模块化 TOML Profile 与能力 Bundle 配置
- `docs/` —— 核心架构设计文档：
  - [PA 后台引擎改造路线图](docs/pa-background-engine-roadmap.zh-CN.md)
  - [上下文压缩安全协议](docs/context-compression-safety-protocol.zh-CN.md)
  - [智能复利回流与 60 分奇点方案](docs/intelligence-compounding-feedback-plan.zh-CN.md)
  - [底座优势复盘与认知回路优化备忘录](docs/cognitive-loop-audit-and-harness-comparison.zh-CN.md)

## 快速开始

```powershell
# 编译校验整个 Rust 工作区
cargo check --manifest-path rust\Cargo.toml --workspace

# 运行 CLI
cargo run --manifest-path rust\Cargo.toml -p wcx-cli -- --help

# 启动 Tauri 2 桌面端开发模式
cd rust\gui
npm ci
npm.cmd run tauri -- dev --target x86_64-pc-windows-msvc
```

默认用户配置文件路径为 `~/.watchcat/config.toml`（可参考根目录 `config.example.toml` 与 `mcp.example.toml`）。

## 许可证

MIT
