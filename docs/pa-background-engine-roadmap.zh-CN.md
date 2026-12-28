# WatchCat 通用 PA 后台引擎演进路线图（v2.0）

> 更新时间：2026-12-28
> 基线提交：`main`（`4525257` Phase 1+2 收口 + `4540db4` GitHub Actions CI）
> 本文档定义 WatchCat（`wcx`）如何从「本地桌面异步批处理助理」演进为「**远程邮件派活、本地沙箱干完直接回邮成品、懂个人画像、具备 Terminal / Browser / Computer 三域受控手脚**」的 Local-First 个人代理（Personal Agent, PA）引擎。

---

## 1. 演进定位与核心原则

### 1.1 产品形态升级
Phase 1+2 已解决「关掉 GUI 后后台仍能巡检并暂存草稿」的问题，但用户在离开电脑后仍缺乏远程指挥与结果交付通道，同时缺少跨任务个人画像以及操作网页/桌面软件的“手脚”。v2.0 聚焦补齐四大核心能力：

1. **Agent Mail（QQ 邮箱 / IMAP+SMTP）**：用户用手机发邮件派活，家里 `wcx daemon` 干完后同线程回邮成品、证据或早/晚汇总简报，无需盯着电脑。
2. **全局个人画像与三层个人记忆**：在 `~/.watchcat/` 沉淀用户身份、语气偏好、常用工作区别名、免打扰窗口与跨任务复现习惯，远程派活无需重复交代背景。
3. **Browser Use（CDP 受控控制器）**：优先通过 Chrome DevTools Protocol + 独立浏览器 Profile 操作网页/SaaS/查资料/填表，覆盖约 80% 跨应用任务。
4. **Computer Use（Windows UI Automation + 截图）**：以系统无障碍控件树为主、截图为辅，兜底最后 20% 无 API 且不在浏览器内的本地桌面软件。

### 1.2 借鉴英伟达 NOCA 的核心设计哲学
参考英伟达 2026 年 12 月以 Apache 2.0 开源的 **NOCA（NVIDIA-Labs Open Computer Agent）**，我们完整吸收其 **“模型只负责提方案，权限与确定性校验全部留在模型外（Authority outside the model）”** 的安全框架：

- **三域控制器分层**：`Terminal`（已有原生 Rust + AppContainer）、`Browser`（CDP）、`Computer`（Windows UIA），绝不拿纯视觉截图硬点一切；
- **观察绑定（Action-Observation Binding）**：每次点击/输入强制绑定上一帧指纹，页面/窗口变化立即拒绝执行并重新观察；
- **核实而非盲目重试（Reconciliation）**：提交超时先回读状态，杜绝重复发送或重复提交；
- **证据验收（Evidence-Gated Completion）**：不轻信模型口头声称“已完成”，必须关联截图、DOM 差异、退出码或落盘文件作为硬证据；
- **凭据外置隔离**：API Key、邮箱授权码、站点密钥绝不进入模型上下文。

> **工程取舍**：不直接引入 NOCA 的 Go CLI + OpenShell + Multipass 虚拟机 + Python 重型运行时，而是以 **原生 Rust + Windows AppContainer + 隔离控制器** 轻量落地，保持 WatchCat 的冷启动、内存与本地可控优势。

---

## 2. 全景极简架构图

```mermaid
flowchart LR
    M["手机端远程通道<br/>(Agent Mail / 飞书 IM)"] -->|"白名单 · 防重放 · 零公网端口"| CTRL
    EXT["本地事件 (文件 / 邮件 / 日程)"] -->|"TriggerGate 去重 & 配额"| CTRL

    CTRL["WatchCat 常驻总控 (AppServer / daemon)<br/>默认撤防 · 人工零延迟抢占"] --> CORE
    PROF["个人画像 & 三层记忆 (~/.watchcat/)"] --> CORE

    CORE["执行内核 (AgentLoop)<br/>静态 KV 前缀 + 32/40 收敛熔断"] --> EXEC
    EXEC["三域受控手脚 (NOCA 护栏)<br/>1. Terminal (AppContainer)<br/>2. Browser Use (CDP)<br/>3. Computer Use (Win UIA)"] --> EV

    EV["证据验收 & 60 分奇点复利<br/>(ActionReceipt / 14 天 Shadow)"] -->|"L0 简报 / L2 成品汇报"| M
    EV -->|"L1 高风险草稿请示"| M
    EV -.->|"调权记忆 / 分级 L0·L1·L2"| CORE
```

---

## 3. 当前基线（Phase 1 + Phase 2 已落地清单）

以下能力已合入 `main`（commit `4525257`），作为后续 Phase 3 / Phase 4 的稳定底座：

| 模块 / Crate | 已落地能力与关键落点 |
|---|---|
| `wcx-protocol` | `GoalWakePolicy`（`Continuous` / `Schedule` / `EventWatch`）、`TriggerEvent`、`TriggerGateVerdict`、`evaluate_schedule_trigger`（窗口 / 间隔 / 5 字段 Cron，含 `dow 7` 与 `night` 跨午夜修复） |
| `wcx-app-server` | `GoalRoundDriver`（跨进程文件锁 + 版本号原子 CAS + 默认撤防 + Deferred Slot 人工零延迟抢占）、`goal_scheduler`（按规范化工作区键汇总，FIFO 消费 `.wcx/triggers/*.json`） |
| `wcx-core` | `event_connectors`（`FileWatch` / `MailPoll` / `CalendarPoll` + `ParsedEmailItem` / `ParsedCalendarEvent` + 增量水位）、`goal_tools`（`TriggerWake` 执行层硬门禁 + `stage_draft`）、`outcome`（`ActionReceipt`、编辑距离对账、`Dismissed`、`DeliveryPosture` / `recommend_delivery_posture`） |
| `wcx-core` 认知优化 | **P0-1**：`for_model_edited_with_trailing_notes` 动态提醒尾置 `<runtime_reminder>`（保护前缀 KV Cache）；**P1-3**：`tools/catalog.rs` 中文 2-gram 分词与意图词别名 |
| `wcx-cli` | `wcx daemon` 无头守护进程（`CliReqwestFeedTransport` 隔离在独立 `std::thread` 防止 Tokio Panic，`workspace_filter` 前置拦截避免误消费触发文件） |
| `rust/gui` | Tauri 2 + Svelte 5 桌面端：`InboxPanel`（一键采纳 / 改写采纳 / 原因忽略）、`PatrolPanel`（唤醒策略 / 连接器管理）、`connector_upsert` 与 `connectors_poll_now` 异步化、后台会话结束静默刷新角标 |
| CI | `.github/workflows/ci.yml`（前端与协议检查、Windows 主工作区测试、Windows Tauri 后端测试、手动 NSIS 安装包构建开关） |

---

## 4. 核心模块接口契约与安全约束（Phase 3 & Phase 4）

### 4.1 Agent Mail 远程指挥与结果交付通道（QQ 邮箱 / IMAP+SMTP）

#### 配置契约（`~/.watchcat/config.toml`）

```toml
[agent_mail]
enabled = false
preset = "qq"                        # "qq" | "163" | "gmail" | "custom"
imap_host = "imap.qq.com"
imap_port = 993
smtp_host = "smtp.qq.com"
smtp_port = 465
username = "my-watchcat@qq.com"
password_env = "WCX_MAIL_PASS"       # 仅从环境变量读取授权码，严禁写入配置文件
allowed_senders = ["owner@qq.com"]   # 强白名单：名单外邮件直接丢弃
require_spf_dkim = true              # 校验入站邮件头 SPF/DKIM 防伪造 From
poll_interval_secs = 30
digest_schedule = "workday_morning"  # L0 汇总简报定时发送策略
max_attachment_mb = 10
allow_third_party_send = false       # 默认严禁向白名单外第三方直接发信
```

#### 核心 Rust 接口抽象（规划落点：`wcx-core/src/agent_mail.rs` + `wcx-cli/src/daemon.rs`）

```rust
pub struct InboundMailMessage {
    pub uid: u64,
    pub message_id: String,
    pub in_reply_to: Option<String>,
    pub from: String,
    pub subject: String,
    pub text_body: String,
    pub attachments: Vec<MailAttachmentRef>,
    pub auth_results: Option<String>, // SPF/DKIM 原始 Authentication-Results 头
    pub auto_submitted: bool,
    pub received_at_ms: i64,
}

pub enum MailCommandKind {
    /// 新任务邮件：创建或路由到指定工作区线程执行
    NewTask { objective: String, workspace_hint: Option<String> },
    /// 续接既有邮件会话串
    ReplyToThread { thread_id: String, instruction: String },
    /// 回复 [WCX-DRAFT:<id>] 卡片进行审批结算
    DraftDecision { draft_id: String, decision: DraftDecision },
}

pub enum DraftDecision {
    Approve,
    Dismiss { reason: Option<String> },
    Revise { revised_body: String },
}

pub struct OutboundMailReport {
    pub to: String,
    pub subject: String,
    pub body_markdown: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub draft_id_tag: Option<String>, // 形如 [WCX-DRAFT:abc123] 便于回邮精确结算
    pub attachments: Vec<PathBuf>,
}

pub trait MailIngressTransport: Send + Sync {
    fn fetch_since_uid(&self, last_uid: u64) -> Result<Vec<InboundMailMessage>, String>;
}

pub trait MailEgressTransport: Send + Sync {
    fn send_report(&self, report: &OutboundMailReport) -> Result<String, String>;
}
```

#### 安全约束
1. **白名单前置硬丢弃**：发件人不在 `allowed_senders` 的邮件在传输适配层直接丢弃（仅记计数，不落正文、不进模型上下文），彻底阻断陌生人邮件 Prompt Injection。
2. **发件人防伪造**：`require_spf_dkim = true` 时校验 `Authentication-Results` 含 `spf=pass` 或 `dkim=pass`，伪造 `From:` 直接拒收。
3. **防邮件死循环**：忽略 `from == agent_mail.username` 及 `Auto-Submitted` / `Precedence: bulk` 邮件；使用 `IMAP UID` + `Message-ID` 双重持久水位去重。
4. **凭据隔离**：授权码仅在传输层读取 `password_env` 环境变量，绝不写入日志、线程记录或模型 Prompt。
5. **对外发信防失控**：`allow_third_party_send = false` 为默认强约束——Agent 只能向 `allowed_senders` 回邮汇报；任何发往第三方的邮件必须生成 `.wcx/inbox` 草稿并在汇报邮件中附 `[WCX-DRAFT:id]` 请示人工回复 `同意`。

---

### 4.2 全局个人画像与三层个人记忆（`~/.watchcat/`）

#### 存储分层边界
- `~/.watchcat/profile.toml`：**人类可直接阅读与编辑的显式个人画像**（单一真值源，最高覆盖优先级）。
- `~/.watchcat/memory_global.sqlite`：跨项目的全局情景记忆与程序性习惯索引（复用现有 SQLite + `memory_feedback` 模式）。
- `<workspace>/.watchcat/`：项目级工程记忆与验证证据，与全局个人画像严格隔离，避免单个仓库噪音污染全局画像。

#### 核心数据契约（规划落点：`wcx-core/src/personal_profile.rs`）

```rust
pub struct PersonalProfile {
    pub display_name: String,
    pub role_summary: String,
    pub preferred_language: String,        // 如 "zh-CN"
    pub reply_tone: String,                // 如 "简洁、结论先行、保留数据出处"
    pub workspace_aliases: BTreeMap<String, PathBuf>, // 如 "主项目" -> "D:/WatchCat"
    pub quiet_hours: Option<QuietHours>,   // 免打扰窗口（期间仅归集 L0，不发即时提醒）
    pub hard_boundaries: Vec<String>,      // 显式红线（如“严禁自动删除生产数据”）
}

pub enum MemoryLayer {
    /// 情景记忆：带时间衰减（如近期的会议/任务上下文）
    Episodic {
        summary: String,
        created_at_ms: i64,
        decay_half_life_days: u32,
    },
    /// 语义画像：长期稳定的身份、偏好与关系事实
    Semantic {
        key: String,
        value: String,
        source: ProfileSource, // ExplicitProfile | ExplicitInstruction | VerifiedFeedback
    },
    /// 程序性习惯：固定场景的处理套路（需跨 >= 3 次独立采纳方可晋升）
    Procedural {
        trigger_pattern: String,
        preferred_action: String,
        confirmed_occurrences: u32,
    },
}
```

#### 安全与性能约束
1. **显式优先级高于隐式推断**：`profile.toml` 与 `record_user_instruction` 永远覆盖隐式沉淀的习惯；隐式习惯必须跨 `>= 3` 次独立任务复现且结果均被接受（`Accepted`）才允许从候选晋升为生效规则。
2. **保护前缀 KV Cache**：稳定的 `Semantic` 摘要在 Turn 开始时静态注入头部系统上下文；动态检索出的 `Episodic` / `Procedural` 条目随当前查询按需尾置，不打碎多轮前缀缓存。
3. **敏感信息禁落盘**：复用脱敏过滤器，严禁将密码、Token、私钥、银行卡号或完整证件号写入全局记忆库。

---

### 4.3 Browser Use 受控控制器（CDP 优先，借鉴 NOCA Browser Controller）

#### 核心接口契约（规划落点：`wcx-core/src/browser_controller.rs`）

```rust
pub struct BrowserElementRef {
    pub ref_id: String,        // 仅在当前 observation_id 内有效
    pub role: String,
    pub label: String,
    pub tag: String,
    pub editable: bool,
}

pub struct BrowserObservation {
    pub observation_id: String,
    pub url: String,
    pub title: String,
    pub dom_fingerprint: String, // 基于关键交互节点结构与 URL 的稳定摘要
    pub elements: Vec<BrowserElementRef>,
    pub screenshot_path: Option<PathBuf>,
    pub timestamp_ms: i64,
}

pub enum BrowserAction {
    Navigate { url: String },
    ClickRef { expected_observation_id: String, ref_id: String },
    TypeRef { expected_observation_id: String, ref_id: String, text: String, press_enter: bool },
    SelectRef { expected_observation_id: String, ref_id: String, value: String },
    Scroll { expected_observation_id: String, delta_y: i32 },
    WaitFor { text_or_selector: String, timeout_ms: u64 },
}

#[async_trait(?Send)]
pub trait BrowserController {
    async fn observe(&self) -> Result<BrowserObservation, String>;
    async fn execute(&self, action: BrowserAction) -> Result<BrowserObservation, String>;
    async fn list_downloads(&self) -> Result<Vec<PathBuf>, String>;
}
```

#### 安全约束（NOCA 模型外护栏）
1. **隔离浏览器 Profile**：使用独立 `~/.watchcat/browser-profile/`（Chromium via CDP），默认不挂载用户日常浏览器中的高敏感登录态与历史 Cookie。
2. **域名策略与高危页自动接管**：支持域名白名单/黑名单配置；检测到支付收银台、网银、密码修改、OAuth 授权确认页时自动暂停，保存截图并转 `L1` 请示人工接管。
3. **Action-Observation Binding**：`execute` 执行前强制重校验当前 `url` 与 `dom_fingerprint` 仍匹配 `expected_observation_id`；若页面异步跳转或弹窗遮挡，直接拒绝动作并返回新观测，禁止盲点。
4. **Reconciliation 防重复提交**：表单提交/点击按钮超时后，必须先重新 `observe()` 核实页面状态是否已变更，严禁自动重试写操作。
5. **受控下载目录**：所有浏览器下载统一隔离至 `~/.watchcat/downloads/<task_id>/`，绝不自动执行下载的可执行文件。

---

### 4.4 Computer Use 受控控制器（Windows UI Automation + 截图，借鉴 NOCA Computer Controller）

#### 核心接口契约（规划落点：`wcx-core/src/computer_controller.rs`）

```rust
pub struct UiaElementRef {
    pub ref_id: String,            // 仅在当前 observation_id 内有效
    pub automation_id: String,
    pub control_type: String,
    pub name: String,
    pub bounds: [i32; 4],          // [left, top, right, bottom]
}

pub struct DesktopObservation {
    pub observation_id: String,
    pub foreground_hwnd: u64,
    pub process_name: String,
    pub window_title: String,
    pub uia_tree_digest: String,   // UI Automation 控件树摘要
    pub screen_hash: String,       // 画面区域指纹
    pub elements: Vec<UiaElementRef>,
    pub screenshot_path: PathBuf,
    pub timestamp_ms: i64,
}

pub enum DesktopAction {
    FocusWindow { hwnd: u64 },
    InvokeRef { expected_observation_id: String, expected_hwnd: u64, ref_id: String },
    SetTextRef { expected_observation_id: String, expected_hwnd: u64, ref_id: String, text: String },
    ClickPoint { expected_observation_id: String, expected_hwnd: u64, x: i32, y: i32, double: bool },
    Hotkey { expected_observation_id: String, expected_hwnd: u64, keys: Vec<String> },
    Scroll { expected_observation_id: String, expected_hwnd: u64, delta_y: i32 },
}

#[async_trait(?Send)]
pub trait ComputerController {
    async fn observe(&self, target_hwnd: Option<u64>) -> Result<DesktopObservation, String>;
    async fn execute(&self, action: DesktopAction) -> Result<DesktopObservation, String>;
}
```

#### 安全约束（NOCA 模型外护栏 + 物理抢占）
1. **UI Automation 优先**：优先通过 `automation_id` / `control_type` / `name` 触发原生控件，`ClickPoint` 坐标点击仅作为兜底。
2. **焦点与画面漂移硬拦截**：执行前强制校验 `foreground_hwnd == expected_hwnd` 且 `uia_tree_digest` / `screen_hash` 未发生突变；被弹窗或系统通知打断时立刻拒绝并重观测。
3. **物理输入零延迟抢占**：监听本地鼠标移动/点击与键盘按键事件——用户只要触碰物理键鼠，Computer Use 立即暂停并交还桌面控制权，绝不和人抢鼠标。
4. **受保护窗口黑名单**：默认禁止操作密码管理器、UAC 提权弹窗、Windows 安全中心/凭据管理器、未授权系统设置页及非工作区高权终端。
5. **Exact-Call Approval 绑定观测态**：人工审批绑定到具体的 `DesktopAction` 参数 + `observation_id`；若审批返回前画面指纹已变化，原审批自动失效，必须重新请示。
6. **Evidence-Gated Completion**：任何宣称完成的桌面操作必须附带执行后截图 / UIA 状态差异或生成的目标文件哈希作为硬证据。

---

### 4.5 DeliveryPosture 动态阀门、PA 任务分类与认知回路收尾

1. **接通 `SingularityStatus -> DeliveryPosture` 动态阀门**：
   - 将已在 `outcome.rs` 实现并单测的 `recommend_delivery_posture` 接入 `goal_scheduler`、`stage_draft` 与 Agent Mail：
     - `L0Digest`：静默归档并按 `digest_schedule` 合并发送早/晚汇报邮件；
     - `L1StagedDraft`：写入 `.wcx/inbox` 并在需要时发邮件附 `[WCX-DRAFT:id]` 请求确认（默认姿态）；
     - `L2BoundedAuto`：仅当滚动 30 天满足 `n >= 30`、`ACR-strict` Wilson 95% 下界 `>= 60%` 且返工率 `<= 15%` 的**可逆动作**允许自动执行并回邮成品与回滚凭证。
2. **防打扰 Shadow 降噪闭环**：在 `ShadowSummary` 跟踪不同事件源/任务类的忽略率（`Dismissed`），14 天基线门禁通过后自动上调高噪声源的唤醒阈值或降级至 `L0Digest`。
3. **PA 非代码任务分类词表**：在现有 4 类工程任务之外，支持通过配置词表扩展 `mail_triage`、`schedule_coord`、`doc_briefing`、`web_research`、`desktop_ops`，避免个人助理指标被“其他”类淹没。
4. **承接认知回路审计剩余项**（见 [cognitive-loop-audit-and-harness-comparison.zh-CN.md](cognitive-loop-audit-and-harness-comparison.zh-CN.md)）：
   - **P0-2**：`Orchestrator` 规划层增加 3–5 步只读 Recon Pass 预探路；
   - **P1-4**：历史大输出分代归档（最近 N 轮保原文，超阈值旧输出摘要化）；
   - **P2-5**：将 `turn.rs` 内嵌的特定交付物校验抽离为可插拔钩子。

### 4.6 飞书 / Lark 实时 IM 远程指挥通道（`lark-cli`）

#### 配置契约（`~/.watchcat/config.toml`）

```toml
[feishu]
enabled = false
allowed_open_ids = ["ou_xxxxxxxxxxxxxxxx"]  # 强白名单：严格区分大小写，名单外直接丢弃
allow_group_mentions = false                # 默认仅响应私聊；开启后群聊仍须 @机器人
send_screenshots = true                     # Browser / Computer 操作后自动回传截图证据
cli_bin = ""                                # 可选；留空自动使用系统 PATH 中的 lark-cli
```

#### 运行时契约与安全约束
1. **零公网端口**：通过本机 `lark-cli event consume im.message.receive_v1 --as bot` 建立出站 WebSocket 长连接实时接收消息，无需暴露任何公网 Webhook。
2. **优雅退出与抗休眠重连**：`event consume` 子进程保持 `stdin` 管道开启并在退出时以 EOF 触发优雅终止；仅在进程健康运行 `>= 15s` 后才重置重连退避（`3s → 60s`）。
3. **严格 JSON 输出契约**：消息回复与发送统一经 stdin 管道传入（`--markdown -` / `--text -`），严格按 `ok == true` 判定成功；本地 `--image` 仅传工作目录相对文件名，防止路径越界。
4. **确定性模型外护栏**：Bot/自循环消息直接丢弃；`allowed_open_ids` 精确区分大小写校验；群聊默认关闭且开启后强制校验 `@` 提及；`message_id` 持久化去重；P2P 支持多轮续接与 `/new` / `新对话` 重置；`.wcx/inbox` 草稿支持显式与私聊隐式回复结算。
5. **GUI 配置与状态可观测**：`设置 → 远程与操控` 与 `PatrolPanel` 提供 `[feishu]` 开关、白名单编辑（保留大小写）、`lark-cli auth status --json --verify` 在线探测以及收发/拦截/草稿统计面板。

---

## 5. 分阶段落地路线与验收标准

| 阶段 | 核心内容 | 状态 | 关键验收标准 |
|---|---|---|---|
| **Phase 1** | 协议与软真值底座（`WakePolicy`、每日配额、`ActionReceipt`、`Dismissed`、`DeliveryPosture`） | ✅ 已完成 (`4525257`) | 协议 v3 同步（73 方法），单测覆盖去重/配额/编辑距离对账/姿态推荐 |
| **Phase 2** | `TriggerGate`、File/Mail/Calendar 连接器、`stage_draft`、`wcx daemon`、GUI 收件箱与巡检面板 | ✅ 已完成 (`4525257`) | GUI 构建与协议校验通过；`TriggerWake` 具备 Schema + 执行层双重拦截 |
| **Phase 3A** | **Agent Mail 远程闭环**：`[agent_mail]` 配置、QQ 邮箱 IMAP 增量收信 + SPF/白名单校验 + SMTP 同线程回邮 + `[WCX-DRAFT:id]` 回邮审批 | ✅ 已完成 (`0480562`) | 手机发信可触发本地任务并收到成品回邮；名单外发件人 0 进入模型；无邮件死循环 |
| **Phase 3B** | **全局个人画像 & 三层记忆 & 动态阀门**：`~/.watchcat/profile.toml`、`memory_global.sqlite`、`DeliveryPosture` 接入运行时、PA 分类词表 | ✅ 已完成 (`a814a68` / `71a320b`) | 显式画像优先覆盖；隐式习惯 `<3` 次绝不晋升；全 11 crate CI 绿灯通过 |
| **Phase 4A** | **Browser Use（CDP）控制器**：独立 Profile、域名策略、观察绑定、防重复提交、下载隔离、证据截图 | ✅ 已完成 (`b07902b` / `551de33`) | 人工模拟页面跳转/弹窗时 100% 拒绝盲点；支付/OAuth 页自动暂停转 `L1`；`TriggerWake` 禁用 `browser_act`；CI 全绿 |
| **Phase 4B** | **Computer Use（Windows UIA）控制器 + P0-2 Recon Pass**：原生控件树操作、物理键鼠抢占、黑名单窗口拦截、Orchestrator 预探路 | ✅ 已完成 (`fd14706`) | 触发物理鼠标/键盘后毫秒级暂停；焦点切换/审批过期 100% 拒绝执行；完成后必附硬证据；`Orchestrator` 具备只读预探路 |
| **收尾增强** | **GUI 配置页 & 认知回路审计闭环**：`[agent_mail]`/`[browser]`/`[computer]` GUI 设置页（`21181d7`）、P0-1 动态尾窗（`1832dc7`）、P1-3 中文 `tool_search` 分页（`a22959a`）、P1-4 历史输出分代归档（`f747996`）、P2-5 可插拔 `DeliverableValidator`（`57d44e1`）与 `LanguageChecker`（`3940507`）钩子 | ✅ 已完成 | `protocol:check` / `typecheck` / `vite build` / Rust 单测全绿；`turn.rs` 脱离 PDF 与 Python 硬编码，支持注册/卸载自定义交付物校验器与语言检查器 |
| **实机联调与 Agent Mail CLI** | **三链路实机冒烟 & `agently_cli` OAuth 接入**：[smoke-live.py](../scripts/smoke-live.py)（隔离端口 CDP、只读 UIA、QQ IMAP/SMTP TLS、只读 `agently-cli`）、CI 上传 `wcx.exe` 产物（`03d0495`）、`preset = "agently_cli"` 传输后端（`098db5a`）与引用块 `[WCX-THREAD:id]` / `[WCX-DRAFT:id]` 多轮关联 | ✅ 已完成 | `direnjie@agent.qq.com` 实机收发闭环通过；四项本机冒烟脚本与全 3 个 CI job 绿灯，可下载含 `agently_cli` 的 `wcx.exe` |
| **飞书实时 IM 通道 & GUI 闭环** | `wcx-config`/`wcx-core`/`wcx-cli` 接入 `lark-cli` WebSocket 实时通道（`5271f13`），以及 `Settings` / `AutomationSettings` / `PatrolPanel` 飞书配置与 `feishu_status` 在线探测 | ✅ 已完成 (本轮) | `allowed_open_ids` 严格区分大小写、`ok == true` 契约、私聊多轮 + 截图回传；前端与 Rust 校验全绿 |
| **Computer Use 实机工程强化** | 窗口枚举/标题查找/`launch_app`（`8616013`）、Electron UIA 过滤与紧凑摘要（`cc56a57` / `79ca4da`）、压缩前超大输出归档兜底（`2b55cc0`）、Per-Monitor V2 DPI 与剪贴板中文输入及防自抢占（`6be44ce` / `ebdc867`）、常驻 UIA Worker 加速与 1920px 缩放（`7833d2c`）、`PrintWindow` 防遮挡截图（`381253c`） | ✅ 已完成 | 飞书指令实机操控 Teams 发消息、汇总群聊并回传无遮挡截图；全 3 个 CI job 绿灯 |
| **后台常驻抗休眠断网加固** | `agently-cli` 进程内串行互斥 + `token storage lock` 退避重试、健康 `+watch` 期间降频 `+list` 对账、Windows 子进程树清理（`taskkill /T /F`）、`agently-cli` 与 `lark-cli` 仅在健康运行时长 `>= 15s` 后重置重连退避（`d36f78a`） | ✅ 已完成 | 消除休眠/恢复期间并发 token 刷新导致的锁超时与 3s 高频重连风暴 |
| **软件自动发现 & OCR/VL 兜底** | Windows 开始菜单 `.lnk` / 注册表 `App Paths` / MSIX `Get-StartApps` 自动发现与中英文别名匹配（`computer_apps` + 智能白名单 `launch_app`，防欺骗性快捷方式），以及面向稀疏 UIA 窗口的 **免费离线 Windows WinRT OCR** 自动兜底（约 115ms，零额外 Key）+ 按需 VL 视觉读图与 HiDPI 坐标映射（`computer_inspect_screen`，`mode="auto"|"ocr"|"vl"`） | ✅ 已完成 (本轮) | `launch_app` 校验真实 `.exe`/`AppID` 白名单；无 VL Key 时自动走离线中文/英文 OCR 并映射 DPI 精确点击坐标；截图路径严格限制在证据目录/工作区内 |

---

## 6. 系统级安全不变量（红线 Checklist）

所有后续 PR 与架构演进必须无条件满足以下 6 条不变量：

1. **默认撤防（Fail-Closed）**：进程重启或新增能力后默认处于 `Disarmed` / `shadow` / `allow_third_party_send = false` 状态，绝不静默自启高权限动作。
2. **人工绝对优先**：无论处于后台 Goal、Browser Use 还是 Computer Use，人工消息或物理键鼠输入必须立即抢占控制权。
3. **凭据零入模**：API Key、邮箱授权码、站点密码/Cookie 永远停留在宿主配置或环境变量与传输层内，绝不出现在 Prompt 或记忆库中。
4. **权限在模型外强制执行**：`TriggerWake`、白名单、观察绑定、域名/窗口黑名单与只读恢复门禁必须落在 Rust 执行层（而非仅靠 System Prompt 提示或隐藏 Schema）。
5. **不可逆动作永久人工确认**：向陌生第三方发信、付款/下单、不可逆删除外部资产等动作，即便跨过 60 分奇点也永久保留 `L1` + `Exact-Call Approval`。
6. **证据先于宣称**：未附带真实工具输出、DOM/UIA 差异、截图或落盘文件指纹的“已完成”，一律不得通过验收并不得计入 `ACR-strict` 正反馈。
