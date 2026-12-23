# WatchCat 底座优势复盘与认知回路优化备忘录

> 记录时间：2026-11-12
> 状态：架构审计与待办归档（暂未改动源码，供后续迭代参考）
> 核心结论：将 Coding Agent 拆分为**下半身（系统运行时 / 沙箱隔离 / 状态机与防失控治理）**与**上半身（面向弱先验模型的认知调度回路）**来看——`WatchCat` 的下半身已达 90+ 分准商业级水准，在性能、OS 内核级安全边界和失控熔断上实质性优于 `deepseek-harness` 等 TypeScript/Python 预览框架；当前主要短板集中在 `wcx-core` 上层认知回路的 5 处细节折损（约 200～300 行 Rust 代码可定点闭环）。

---

## 1. 背景观察：为什么国产模型在常规 Harness 中容易“高缓存死循环”

结合实际运行轨迹（如基于 Electron + Node + Cordis 的桌面端插件任务耗费 18 分钟、750 万 Token、98% 缓存命中仍卡死），根因并非单纯的模型参数量差距，而是**训练范式与 Harness 调度耦合失配**：

1. **缺乏执行前全局探路（Reactive CoT vs. Upfront Reconnaissance）**
   - 强 Coding 模型倾向于先用极少步数摸清目录树、导出表和构建契约，在脑内完成架构对齐后再落笔。
   - 国产模型普遍偏向“边执行边局部思考”（单步 ReAct 局部贪心）：读一个文件猜一个路径，遇到 `Error: cannot read ... not found` 再临时换路径盲猜，缺少全局 Repo Map 先验。
2. **简单任务下的“98% KV 缓存命中”反而是死循环警报**
   - 在健康的多步编码中，读写推进会带来合理的新增上下文；而在简单任务中出现极高缓存读取（如 731 万缓存读取 vs. 8 万输出），意味着长前缀完全固化，模型在尾部不断重复 `错误假设 → 工具报错 → 换个近似错误假设` 的原地打转。
   - 若 Harness 缺少**前置结构注入**、**重复失败熔断**与**工具集收敛机制**，就会把 API 缓存折扣变成持续空转的时间与金钱黑洞。

---

## 2. 底座对比：`WatchCat` 相比 `deepseek-harness` 等框架的四大优势

对照 `docs/deepseek-harness-adoption.md`（审阅上游 commit `47f94385`）与 `rust/crates/*` 现有实现，`WatchCat` 在工程底座上具备以下明确领先项：

### 2.1 原生 Rust + Tauri 2 运行时与读写分离调度
- **零重型脚本运行时依赖**：不依赖 Electron `app.asar`、Node.js、pnpm 或 Cordis 动态插件容器；由 `wcx-protocol` / `wcx-thread-store` / `wcx-app-server` / `wcx-core` 组成纯原生 Rust 多 Crate 架构，配合 Tauri 2 WebView2，冷启动、常驻内存与流式序列化开销远低于 TS/Python Harness。
- **调度层读写隔离**：`rust/crates/wcx-core/src/agent_loop/tool_dispatch.rs` 在运行时层面严格切分**只读工具并发批处理（Bounded Read-Only Batch，默认上限 8 并发）**与**写操作串行屏障（Serial Write Barrier）**，且写工具绝不自动重试或静默替换，防止副作用重放。

### 2.2 免管理员权限的 Windows AppContainer 内核级沙箱
- 区别于大多数开源 Harness 仅在应用层做命令字符串正则过滤，`rust/crates/wcx-tools/src/appcontainer.rs`（1,196 行原生 `windows-sys` 实现）落地了真正的 OS 内核级隔离：
  - 动态派生专属 AppContainer SID，仅对工作区授予读写 ACL、对工具链授予只读 ACL，`~/.ssh`、外部项目与系统敏感凭据默认不可见；
  - 针对 Windows AppContainer 下普通 Deny ACE 不生效的底层机制，专门通过 `restrict` 拆解并收窄继承树中的 Allow ACE，精确锁死工作区内的 `.git/hooks`、`.git/config`、`.env` 等高危路径；
  - 配合网络 Capability 按需开关、`CREATE_SUSPENDED` 挂起注入与 Job Object 进程树回收。

### 2.3 防失控收敛熔断与跨进程 CAS 状态机
针对“18 分钟 750 万 Token 空转”类事故，`WatchCat` 已内置双重硬护栏：
1. **单 Turn 软/硬收敛熔断（`rust/crates/wcx-core/src/agent_loop/turn.rs:21-23, 649-655`）**
   - 工具调用达 `SOFT_CONVERGENCE_TOOL_CALLS`（32 次）注入收敛提示；
   - 达到 `HARD_CONVERGENCE_TOOL_CALLS`（40 次）且累计失败达 `HARD_CONVERGENCE_FAILURES`（6 次）时触发 `force_convergence`，直接清空 `schemas`（剥离工具调用能力），强制模型基于已有证据立即输出结论。
2. **持久 Goal 的 Fail-Closed 治理（`docs/deepseek-harness-adoption.md:40-104`）**
   - 明确拒绝上游 `deepseek-harness` 危险的默认 256 轮自动续跑策略：桌面端默认 `disarmed`，且激活位仅驻留进程内存、绝不持久化，仅允许顶层人工操作显式开启；
   - `GoalSnapshot` 采用跨进程文件锁 + 版本号原子 CAS（Compare-And-Set）更新，连续 3 轮相同阻塞原因自动转入 `blocked`；
   - 人工普通输入到达时通过延迟槽（deferred slot）立即取消并暂停当前 Goal 轮次，待租约释放后优先无缝执行人工指令；宿主退出时 Join 全部协调器与 Worker 线程句柄，杜绝孤儿后台任务。

### 2.4 路由真值与会话防污染契约
- **请求模型与响应声明模型解耦**：严格区分客户端请求的 `requested model` 与服务端返回的 `response model field`，切换自定义中转路由时原子清零单价估算，防止中转站改写模型名或沿用旧渠道单价污染成本统计。
- **零信任外部元数据与错误体隔离**：MCP 工具仅在显式满足 `readOnlyHint == true && destructiveHint == false` 时才准入只读快速通道；Provider 非 2xx 响应仅向会话暴露 `HTTP <status>`，绝不把远端 HTML/JSON 错误页或请求凭据写入模型上下文。

---

## 3. 待优化项：`wcx-core` 认知调度回路的 5 个具体问题

底座稳固的前提下，当前影响复杂编码一次成功率（ACR）与前缀缓存效率的瓶颈主要集中在以下 5 处代码：

### P0-1：动态 `system_notes` 插入消息头部，打碎 Provider 前缀 KV Cache
- **涉及代码**：
  - `rust/crates/wcx-core/src/agent_loop/turn.rs:658-722`
  - `rust/crates/wcx-core/src/session.rs:708-725`
  - `rust/crates/wcx-core/src/tools/catalog.rs:42-50`
- **现状问题**：
  - `turn.rs:658-661` 的注释原本明确约定：*“保持头部 `system_notes` 跨迭代静态，以保护 `system + notes + 历史消息` 的前缀 KV Cache；动态告警应追加到最新 tool result 尾部”*。
  - 但后续在 `turn.rs:669-722` 追加了多条随迭代动态变化的 `notes.push(...)`（如 `state.tool_failures >= 4` 动态计数、`has_unfinished_plan(agent)`、`SOFT_CONVERGENCE_TOOL_CALLS`、`deliverable_finish_rejections` 等）。
  - `session.rs:716-721` 将整个 `system_notes` 作为 `role: "system"` 插在**所有历史对话消息之前**。一旦某一轮触发上述任一条件，第 2 条 System Message 发生字节级变化，后续整段多轮对话历史的 KV Cache 前缀瞬间全部失效。同理，`tool_search` 动态修改 `tool_hints` 也会改变顶层 `schemas` 前缀。
- **修复方向**：
  - 恢复 `turn.rs:658` 的设计契约：`for_model_edited` 头部的 `system_notes` 仅保留整轮恒定不变的静态信息（平台说明、初始预算静态头、固定 runtime_notes）；
  - 将迭代中动态变化的运行态提示（失败计数、未完成 Plan 提醒、软收敛警告等）在发送视图中追加到**最后一条消息（最新 Tool Result）的尾部**，确保前缀 `100%` 字节级稳定。

### P0-2：`Orchestrator` 规划层（`Tier::Main`）无只读探路权限，被迫“盲排”
- **涉及代码**：`rust/crates/wcx-core/src/orchestrator/support.rs:4-5`
- **现状问题**：
  - `PLAN_SYS` 与 `DECOMPOSE_SYS` 硬编码 `You have NO tools and cannot read files — work only from the task text`。
  - 主规划模型在完全看不见仓库目录、Cargo/TS 配置与目标文件结构的情况下凭空拆解 `SUBTASK`，导致拆出的子任务容易与真实代码结构错位；随后多个 `Tier::Fast` Worker 又各自从零重复扫描同一批目录和文件。
- **修复方向**：
  - 在 `Orchestrator` 进入 `PLAN_SYS` 前，增加一个轻量级**只读侦察阶段（Reconnaissance Pass）**：自动注入顶层目录骨架 / Repo Map，或允许 `Tier::Main` 执行最多 3～5 步只读工具（`list_directory` / `grep` / `read_file`），拿到真实文件锚点后再生成 Plan 与 Subtasks。

### P1-3：`ToolSearch` 分词器不支持中文无空格查询
- **涉及代码**：`rust/crates/wcx-core/src/tools/catalog.rs:68-80`
- **现状问题**：
  - 当注册工具数超过阈值（如挂载较多 MCP 工具后），系统依赖 `schemas_for_query` / `tool_search` 按用户 Query 召回工具。
  - `tool_words(s)` 使用 `.split(|c: char| !c.is_alphanumeric() && c != '_')`。由于中文字符在 Rust 中均为 `is_alphanumeric() == true` 且词间无空格，整句中文指令会被当成**单个超长词**，与英文工具名和描述匹配得分为 `0`，导致首轮无法自动浮现相关扩展工具。
- **修复方向**：
  - 对 ASCII 保持现有词切分；对连续 CJK 字符生成双字切分（2-gram），并补充一层轻量级中文高频意图词到 `ToolCapability` / 英文关键词的静态映射表（如 `搜索/查找 → grep search`、`修改/编辑 → patch edit write`、`网页/浏览器 → web fetch browser`）。

### P1-4：请求发送侧的历史大输出裁剪默认关闭
- **涉及代码**：
  - `rust/crates/wcx-core/src/agent_loop.rs:616-622`
  - `rust/crates/wcx-core/src/agent_loop/compaction.rs:7-12`
- **现状问题**：
  - `call_model` 中显式传入 `ContextEditPolicy { enabled: false, .. }`，完全依赖上下文达到窗口 `7/8` 水位线时的持久化 `compact_context`。
  - 在水位线触发前，早期轮次产生的数千行测试报错或大文件全文会持续留在活跃上下文中，既稀释国产模型的长程注意力，又放大每轮输入规模。
- **修复方向**：
  - 采用与 KV Cache 友好的**分代归档策略**：最近 `N` 轮保持原文不动（保护增量缓存与即时推理精度）；仅在触发阶段性检查点（如每 8～10 轮或超长单条 Tool Output 退入历史区时）将超阈值旧只读输出替换为带文件路径与行号摘要的紧凑引用。

### P2-5：通用 `turn.rs` 内嵌特定交付物与语言特化校验
- **涉及代码**：`rust/crates/wcx-core/src/agent_loop/turn.rs:231, 478-510, 669-680`
- **现状问题**：
  - 核心循环内直接包含针对 PDF 交付物完成度（`deliverable_finish_rejections`）及特定脚本语法检查的硬编码分支，增加了通用 Coding 主循环的耦合度。
- **修复方向**：
  - 抽象为统一的 `DeliverableValidator` / `TurnContextProvider` 扩展钩子，按任务类型或 Profile 按需挂载，使 `turn.rs` 保持纯粹的语言无关调度内核。

---

## 4. 建议推进优先级（后续排期参考）

| 优先级 | 改动模块 | 预估改动量 | 预期收益 |
| :--- | :--- | :--- | :--- |
| **Step 1** | `turn.rs` + `session.rs` 动态 `system_notes` 尾置改造 | ~60 行 | 彻底修复迭代中途前缀 KV Cache 失效问题，显著降低多步任务延迟与费用 |
| **Step 2** | `tools/catalog.rs` 中文分词与意图词映射 | ~50 行 | 修复中文 Prompt 下多工具/MCP 场景的工具召回盲区 |
| **Step 3** | `orchestrator` 增加只读预探路（Recon Pass） | ~120 行 | 解决国产模型“边做边盲猜”，减少 Worker 重复扫盘与拆解错位 |
| **Step 4** | 仓库卫生清理（本地未跟踪测试脚本密钥环境变量化、Git 提交作者信息统一） | 配置级 | 消除开源仓库潜在凭据泄露与提交元数据混用风险 |
