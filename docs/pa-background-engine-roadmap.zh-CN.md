# WatchCat 通用 PA 后台引擎演进路线图

> 本文档定义如何基于 WatchCat（`wcx`）现有的 `GoalSnapshot` + `GoalRoundDriver` + `TaskOutcome` / `Shadow` 底座，分阶段构建有界自主、低打扰、可自进化的通用个人代理（PA）后台引擎。

## 1. 五层闭环架构设计

1. **事件与条件驱动的持久委托（`WakePolicy` + `TriggerGate`）**
   - 在 `wcx-protocol` 的 `GoalSnapshot` 中扩展 `WakePolicy`：`Continuous`（连续多步）、`Schedule`（Cron / 时间窗简报）、`EventWatch`（MCP 资源变更、邮件/日历事件、本地文件监听）。
   - 配额拆分为 `max_rounds_per_day` + `max_total_rounds`。
   - `GoalRoundDriver::reserve_next` 前置零/低成本 `TriggerGate`（规则过滤 + `event_digest` 指纹去重 + 可选轻量模型打分），仅高价值信号才扣减配额唤醒 `AgentLoop`。
   - 无人值守唤醒态（`GoalAuthoritySource::TriggerWake`）默认收窄 `ToolContext`，剥离外部不可逆写工具 Schema，仅开放只读检索与本地草稿暂存（`stage_draft`）。
2. **跨领域软真值回执（`ActionReceipt` + 延迟对账）**
   - 消息/邮件/文档草稿：记录 `draft_hash` 与外部草稿引用，事后按实际发送文本的归一化编辑距离映射 `Accepted`（`<10%`）或 `ManualEdit`（`>40%` / 丢弃）。
   - 日程/待办/标签变更：记录状态指纹，在下一轮或观察窗口回读 MCP 状态，若被用户手动改回原位则记为 `Rollback`。
   - 主动建议卡片：追踪卡片交互，点击采纳记 `Accepted`，连续滑走/关闭记 `Dismissed`。
3. **注意力预算与三级交付姿态（`DeliveryPosture`）**
   - 依据任务类目的 `SingularityStatus`（滚动 30 天 `n >= 30`、`ACR-strict` Wilson 下界 `>= 60%`、返工率 `<= 15%`）动态路由交付方式：
     - `L0 Digest`：静默归入每日/每周定时简报；
     - `L1 Staged Draft`：准备就绪的待确认草稿与一键执行卡片（默认姿态）；
     - `L2 Bounded Auto`：已跨过奇点的可逆内部动作自动执行并附带一键回滚，不可逆外部动作永久保留 `action_review` + 人工确认。
4. **三层全局个人记忆与防打扰 Shadow 调优**
   - 记忆分层为情景层（Episodic，带时间衰减）、语义画像层（Semantic）与程序性习惯层（Procedural）。
   - 隐式习惯需跨 `>= 3` 次独立任务复现且结果均被接受方可晋升，`record_user_instruction` 保持显式指令最高覆写优先级。
   - `ShadowSummary` 扩展 `trigger_precision_observed`，在 14 天基线门禁后自动上调高忽略率事件源的唤醒阈值。
5. **认知回路定点优化（承接审计清单）**
   - 动态 `system_notes` 尾置到最新 Tool Result 末尾以 100% 保护前缀 KV Cache；
   - `ToolSearch` 增加中文双字切分（CJK 2-gram）与高频意图词映射，提升多 MCP 挂载场景下的中文首轮工具召回率；
   - `Orchestrator` 规划前注入轻量只读探路（Recon Pass）。

## 2. 三阶段落地里程碑

- **Phase 1（协议与软真值底座）**：扩展 `WakePolicy`、每日配额、`ActionReceipt`、`FollowupSignal::Dismissed` 与可配置 Profile 任务分类词表。
- **Phase 2（触发网关与桌面待审阅收件箱）**：在 `wcx-app-server` 落地定时/文件/MCP 触发器与 `TriggerGate`，新增 `stage_draft` 工具及 GUI Inbox 收件箱闭环。
- **Phase 3（奇点自动分级与全局三层记忆）**：打通 `~/.watchcat/` 全局三层记忆、`SingularityStatus -> DeliveryPosture` 动态阀门及主动唤醒阈值的 Shadow 降噪闭环。
