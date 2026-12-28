<script lang="ts">
  import type { ProtocolGoalWakePolicy } from "../lib/app-server-client";
  import type { ConnectorController, ConnectorSpec } from "../lib/connector-controller.svelte";
  import type { GoalController } from "../lib/goal-controller.svelte";

  let {
    connectors,
    goalController,
    currentThreadId,
    openInbox,
    reloadPanel,
    closePanel,
  }: {
    connectors: ConnectorController;
    goalController: GoalController;
    currentThreadId: string;
    openInbox: () => void;
    reloadPanel: () => void;
    closePanel: () => void;
  } = $props();

  const SCHEDULE_PRESETS = [
    { label: "工作日早报", value: "workday_morning" },
    { label: "每日早间", value: "morning" },
    { label: "每 30 分钟", value: "every 30m" },
    { label: "每小时", value: "hourly" },
    { label: "晚间复盘", value: "evening" },
    { label: "周一至五 09:15", value: "15 9 * * 1-5" },
  ] as const;

  let draftObjective = $state("");
  let draftWakeMode = $state<"eventWatch" | "schedule" | "continuous">("eventWatch");
  let draftSchedule = $state("workday_morning");
  let draftEventSource = $state("email");
  let draftEventFilter = $state("");
  let draftMaxRounds = $state(24);
  let draftMaxPerDay = $state<number | null>(6);
  let syncedGoalKey = "";
  let testBoxOpen = $state(false);

  $effect(() => {
    const view = goalController.view;
    const key = view ? `${view.goal.id}@${view.goal.revision}` : `empty:${currentThreadId}`;
    if (key === syncedGoalKey) return;
    syncedGoalKey = key;
    if (view) {
      draftObjective = view.goal.objective;
      draftMaxRounds = Math.max(view.goal.maxGoalRounds, view.goal.roundsStarted + 1);
      draftMaxPerDay = view.goal.maxRoundsPerDay ?? null;
      const wp = view.goal.wakePolicy;
      if (wp?.mode === "schedule") {
        draftWakeMode = "schedule";
        draftSchedule = wp.cronOrWindow;
      } else if (wp?.mode === "eventWatch") {
        draftWakeMode = "eventWatch";
        draftEventSource = wp.source;
        draftEventFilter = wp.filter ?? "";
      } else {
        draftWakeMode = "continuous";
      }
    } else {
      draftObjective =
        "当捕获匹配的新事件或到达定时窗口时，结合项目记忆分析上下文并使用 stage_draft 起草待办/回复草稿放入收件箱。";
      draftWakeMode = "eventWatch";
      draftEventSource = "email";
      draftEventFilter = "";
      draftMaxRounds = 24;
      draftMaxPerDay = 6;
    }
  });

  function buildWakePolicy(): ProtocolGoalWakePolicy {
    if (draftWakeMode === "schedule") {
      return { mode: "schedule", cronOrWindow: draftSchedule.trim() || "morning" };
    }
    if (draftWakeMode === "eventWatch") {
      const filter = draftEventFilter.trim();
      return {
        mode: "eventWatch",
        source: draftEventSource.trim() || "*",
        ...(filter ? { filter } : {}),
      };
    }
    return { mode: "continuous" };
  }

  async function submitPatrolGoal(armImmediately: boolean): Promise<void> {
    const rawPerDay =
      draftMaxPerDay === null || String(draftMaxPerDay).trim() === ""
        ? null
        : Number(draftMaxPerDay);
    const parsedPerDay =
      rawPerDay !== null && Number.isFinite(rawPerDay) && rawPerDay > 0
        ? Math.floor(rawPerDay)
        : null;
    await goalController.savePatrolGoal({
      objective: draftObjective,
      maxGoalRounds: Number(draftMaxRounds) || 24,
      wakePolicy: buildWakePolicy(),
      maxRoundsPerDay: parsedPerDay,
      armImmediately,
    });
  }

  function bindConnectorToGoalDraft(spec: ConnectorSpec): void {
    draftWakeMode = "eventWatch";
    draftEventSource = spec.source;
    connectors.testSource = spec.source;
    if (!draftObjective.trim()) {
      draftObjective = `监听事件源 ${spec.source} 的增量变更，自动归纳要点并通过 stage_draft 暂存处理草稿到收件箱。`;
    }
  }

  function connectorKindLabel(kind: ConnectorSpec["kind"]): string {
    if (kind === "file_watch") return "目录";
    if (kind === "mail_poll") return "邮件";
    return "日程";
  }

  function connectorTargetSummary(spec: ConnectorSpec): string {
    if (spec.kind === "file_watch") {
      return `${spec.path}${spec.includeFilter ? ` (${spec.includeFilter})` : ""}`;
    }
    if (spec.kind === "mail_poll") {
      return [spec.mailboxPath, spec.endpointUrl].filter(Boolean).join(" + ") || "未指定";
    }
    return [spec.icsPath, spec.icsUrl].filter(Boolean).join(" + ") || "未指定";
  }

  function mailStateLabel(state: string): string {
    switch (state) {
      case "ready":
        return "已就绪";
      case "needs_auth":
        return "待授权";
      case "missing_config":
        return "待配置";
      case "error":
        return "异常";
      default:
        return "未启用";
    }
  }

  function mailStateTone(state: string): string {
    switch (state) {
      case "ready":
        return "ok";
      case "needs_auth":
      case "missing_config":
        return "warn";
      case "error":
        return "error";
      default:
        return "muted";
    }
  }
</script>

<aside class="rightpanel patrol-panel">
  <div class="rp-head">
    <span class="rp-title">自动巡检与连接器</span>
    <span class="rp-actions">
      <button class="plain" onclick={openInbox}>收件箱</button>
      <button class="plain rp-refresh" onclick={reloadPanel} disabled={connectors.busy}>刷新</button>
      <button class="rp-close" onclick={closePanel} aria-label="关闭">×</button>
    </span>
  </div>

  <div class="rp-body">
    <section class="patrol-card patrol-mail-card" aria-label="Agent Mail 连接状态与收发摘要">
      <div class="patrol-card-head">
        <div>
          <strong>Agent Mail 远程邮箱与收发摘要</strong>
          <small>
            {#if connectors.mailStatus}
              {connectors.mailStatus.username || "未填写代理邮箱"} ·
              {connectors.mailStatus.transportMode === "agently_cli_watch" ? "agently-cli +watch 实时" : "IMAP/SMTP TLS"}
              {#if connectors.mailStatus.cliDailyQuota}
                · 日配额 {connectors.mailStatus.cliDailyQuota}
              {/if}
            {:else}
              正在读取 Agent Mail 状态…
            {/if}
          </small>
        </div>
        <div class="patrol-mail-badges">
          {#if connectors.mailStatus}
            <span class={`inbox-status st-${mailStateTone(connectors.mailStatus.connectionState)}`}>
              {mailStateLabel(connectors.mailStatus.connectionState)}
            </span>
          {/if}
          <button
            class="plain"
            onclick={() => void connectors.refreshMailStatus()}
            disabled={connectors.mailStatusLoading}
          >
            {connectors.mailStatusLoading ? "检测中…" : "检测连接"}
          </button>
        </div>
      </div>

      {#if connectors.mailStatus}
        {@const ms = connectors.mailStatus}
        <p class="patrol-mail-detail">{ms.connectionDetail}</p>
        {#if ms.allowedSendersCount > 0}
          <div class="patrol-mail-recent">
            <span>白名单 {ms.allowedSendersCount} 个：<code>{ms.allowedSendersPreview.join(", ")}</code></span>
            <span>{ms.allowThirdPartySend ? "允许第三方发信" : "仅允许回邮白名单"}</span>
          </div>
        {/if}
        <div class="patrol-mail-stats" role="group" aria-label="Agent Mail 收发统计">
          <div class="patrol-mail-stat">
            <span>已接入指令</span>
            <strong>{ms.totalAdmitted}</strong>
            <small>已去重 {ms.seenMessagesCount}</small>
          </div>
          <div class="patrol-mail-stat">
            <span>已回邮汇报</span>
            <strong>{ms.totalReportsSent}</strong>
            <small>关联会话 {ms.trackedThreadsCount}</small>
          </div>
          <div class="patrol-mail-stat">
            <span>安全拦截</span>
            <strong>{ms.totalRejectedSecurity}</strong>
            <small>白名单/鉴权拒收</small>
          </div>
          <button
            type="button"
            class="patrol-mail-stat patrol-mail-stat-btn"
            onclick={openInbox}
            disabled={ms.pendingInboxDraftsCount === 0}
          >
            <span>待审草稿</span>
            <strong>{ms.pendingInboxDraftsCount}</strong>
            <small>已结算 {ms.totalDraftsResolved}</small>
          </button>
        </div>
        <div class="patrol-mail-recent">
          <span>最近巡检：{connectors.formatTime(ms.lastPolledMs)}</span>
          {#if ms.lastSender || ms.lastSubject}
            <span>
              最近来信：<code>{ms.lastSender || "未知"}</code>
              {#if ms.lastSubject} · {ms.lastSubject}{/if}
            </span>
          {/if}
        </div>
        {#if ms.lastError}
          <div class="patrol-conn-error">最近异常：{ms.lastError}</div>
        {/if}
      {/if}
    </section>

    <section class="patrol-card patrol-mail-card" aria-label="飞书通道连接状态与收发摘要">
      <div class="patrol-card-head">
        <div>
          <strong>飞书实时 IM 通道与收发摘要</strong>
          <small>
            {#if connectors.feishuStatus}
              {connectors.feishuStatus.botAppName || connectors.feishuStatus.appId || "lark-cli WebSocket 实时长连接"} ·
              {connectors.feishuStatus.allowGroupMentions ? "允许群聊@" : "仅限私聊"} ·
              {connectors.feishuStatus.sendScreenshots ? "自动附图" : "纯文本回复"}
            {:else}
              正在读取飞书通道状态…
            {/if}
          </small>
        </div>
        <div class="patrol-mail-badges">
          {#if connectors.feishuStatus}
            <span class={`inbox-status st-${mailStateTone(connectors.feishuStatus.connectionState)}`}>
              {mailStateLabel(connectors.feishuStatus.connectionState)}
            </span>
          {/if}
          <button
            class="plain"
            onclick={() => void connectors.refreshFeishuStatus()}
            disabled={connectors.feishuStatusLoading}
          >
            {connectors.feishuStatusLoading ? "检测中…" : "检测连接"}
          </button>
        </div>
      </div>

      {#if connectors.feishuStatus}
        {@const fs = connectors.feishuStatus}
        <p class="patrol-mail-detail">{fs.connectionDetail}</p>
        {#if fs.allowedOpenIdsCount > 0}
          <div class="patrol-mail-recent">
            <span>白名单 {fs.allowedOpenIdsCount} 个：<code>{fs.allowedOpenIdsPreview.join(", ")}</code></span>
            {#if fs.brand}<span>环境：{fs.brand}</span>{/if}
          </div>
        {/if}
        <div class="patrol-mail-stats" role="group" aria-label="飞书通道收发统计">
          <div class="patrol-mail-stat">
            <span>已接入指令</span>
            <strong>{fs.totalAdmitted}</strong>
            <small>已去重 {fs.seenMessagesCount}</small>
          </div>
          <div class="patrol-mail-stat">
            <span>已回复消息</span>
            <strong>{fs.totalRepliesSent}</strong>
            <small>关联会话 {fs.trackedChatsCount}</small>
          </div>
          <div class="patrol-mail-stat">
            <span>安全拦截</span>
            <strong>{fs.totalRejectedSecurity}</strong>
            <small>白名单/群聊门禁</small>
          </div>
          <button
            type="button"
            class="patrol-mail-stat patrol-mail-stat-btn"
            onclick={openInbox}
            disabled={fs.pendingInboxDraftsCount === 0}
          >
            <span>待审草稿</span>
            <strong>{fs.pendingInboxDraftsCount}</strong>
            <small>已结算 {fs.totalDraftsResolved}</small>
          </button>
        </div>
        <div class="patrol-mail-recent">
          <span>最近活动：{connectors.formatTime(fs.lastActivityMs)}</span>
          {#if fs.lastSender || fs.lastTextPreview}
            <span>
              最近消息：<code>{fs.lastSender || "未知"}</code>
              {#if fs.lastTextPreview} · {fs.lastTextPreview}{/if}
            </span>
          {/if}
        </div>
        {#if fs.lastError}
          <div class="patrol-conn-error">最近异常：{fs.lastError}</div>
        {/if}
      {/if}
    </section>

    <section class="patrol-card" aria-label="当前会话唤醒策略配置">
      <div class="patrol-card-head">
        <div>
          <strong>1. 当前会话唤醒策略（GoalWakePolicy）</strong>
          <small>
            {#if goalController.view}
              {goalController.statusLabel} · {goalController.view.activation === "armed" ? "已布防 ●" : "未布防 ○"}
              {#if goalController.view.goal.maxRoundsPerDay}
                · 今日 {goalController.view.goal.roundsStartedToday ?? 0}/{goalController.view.goal.maxRoundsPerDay} 轮
              {/if}
            {:else}
              当前会话尚未绑定后台巡检目标
            {/if}
          </small>
        </div>
        {#if goalController.view}
          <div class="patrol-goal-quick">
            {#if goalController.view.activation === "armed" && goalController.view.goal.phase === "active"}
              <button class="deny" onclick={goalController.pause} disabled={goalController.loading}>暂停</button>
            {:else if goalController.view.goal.phase !== "complete" && goalController.remainingRounds > 0}
              <button class="restore" onclick={goalController.resume} disabled={goalController.loading}>布防</button>
            {/if}
            <button class="plain" onclick={goalController.clearGoal} disabled={goalController.loading} title="清除当前会话目标">清除</button>
          </div>
        {/if}
      </div>

      <label class="patrol-field">
        <span>巡检指令（Objective）</span>
        <textarea
          bind:value={draftObjective}
          rows="3"
          placeholder="描述唤醒后要做的巡检与起草动作（无人值守模式下将自动使用只读工具 + stage_draft）…"
          disabled={goalController.loading}
        ></textarea>
      </label>

      <div class="patrol-mode-tabs" role="tablist" aria-label="唤醒模式">
        <button
          class="patrol-mode-tab"
          class:active={draftWakeMode === "eventWatch"}
          onclick={() => (draftWakeMode = "eventWatch")}
        >
          ⚡ 事件监听 (EventWatch)
        </button>
        <button
          class="patrol-mode-tab"
          class:active={draftWakeMode === "schedule"}
          onclick={() => (draftWakeMode = "schedule")}
        >
          ⏰ 定时巡检 (Schedule)
        </button>
        <button
          class="patrol-mode-tab"
          class:active={draftWakeMode === "continuous"}
          onclick={() => (draftWakeMode = "continuous")}
        >
          ↻ 连续续轮
        </button>
      </div>

      {#if draftWakeMode === "eventWatch"}
        <div class="patrol-grid-2">
          <label class="patrol-field">
            <span>事件源标签（source）</span>
            <input bind:value={draftEventSource} placeholder="email / calendar / file_watch / *" />
          </label>
          <label class="patrol-field">
            <span>关键词过滤（可选，| 分隔）</span>
            <input bind:value={draftEventFilter} placeholder="报价|合同|urgent" />
          </label>
        </div>
        <div class="patrol-chips">
          <span>快捷选择源：</span>
          {#each connectors.availableSources as src}
            <button
              class="plain patrol-chip"
              class:active={draftEventSource === src}
              onclick={() => (draftEventSource = src)}
            >
              {src}
            </button>
          {/each}
        </div>
      {:else if draftWakeMode === "schedule"}
        <label class="patrol-field">
          <span>时间窗口 / 间隔 / 5 段 Cron（UTC）</span>
          <input bind:value={draftSchedule} placeholder="workday_morning / every 30m / 15 9 * * 1-5" />
        </label>
        <div class="patrol-chips">
          <span>常用预设：</span>
          {#each SCHEDULE_PRESETS as preset}
            <button
              class="plain patrol-chip"
              class:active={draftSchedule === preset.value}
              onclick={() => (draftSchedule = preset.value)}
            >
              {preset.label}
            </button>
          {/each}
        </div>
      {/if}

      <div class="patrol-grid-2">
        <label class="patrol-field">
          <span>每日唤醒上限（轮/天，防账单失控）</span>
          <input type="number" min="1" max="200" bind:value={draftMaxPerDay} placeholder="留空表示不限" />
        </label>
        <label class="patrol-field">
          <span>总轮次上限（maxGoalRounds）</span>
          <input type="number" min="1" max="500" bind:value={draftMaxRounds} />
        </label>
      </div>

      <div class="patrol-submit-row">
        <button
          class="inbox-accept-copy"
          onclick={() => void submitPatrolGoal(true)}
          disabled={goalController.loading || !currentThreadId}
        >
          {goalController.view ? "保存策略并布防" : "创建巡检目标并布防"}
        </button>
        <button
          class="plain"
          onclick={() => void submitPatrolGoal(false)}
          disabled={goalController.loading || !currentThreadId}
        >
          仅保存不布防
        </button>
      </div>
    </section>

    <section class="patrol-card" aria-label="外部事件连接器配置">
      <div class="patrol-card-head">
        <div>
          <strong>2. 外部事件连接器（.wcx/connectors.json）</strong>
          <small>已启用 {connectors.enabledCount}/{connectors.items.length} 个 · 增量变更自动推入 TriggerGate</small>
        </div>
        <button class="restore" onclick={connectors.pollNow} disabled={connectors.busy || connectors.items.length === 0}>
          立即轮询
        </button>
      </div>

      <div class="patrol-mode-tabs" role="tablist" aria-label="新建连接器类型">
        <button
          class="patrol-mode-tab"
          class:active={connectors.formKind === "file_watch"}
          onclick={() => connectors.selectKind("file_watch")}
        >
          📁 目录监听
        </button>
        <button
          class="patrol-mode-tab"
          class:active={connectors.formKind === "mail_poll"}
          onclick={() => connectors.selectKind("mail_poll")}
        >
          ✉️ 邮件轮询
        </button>
        <button
          class="patrol-mode-tab"
          class:active={connectors.formKind === "calendar_poll"}
          onclick={() => connectors.selectKind("calendar_poll")}
        >
          📅 日程监听
        </button>
      </div>

      <div class="patrol-grid-2">
        <label class="patrol-field">
          <span>连接器 ID</span>
          <input bind:value={connectors.formId} disabled={Boolean(connectors.editingId)} placeholder="留空按路径自动生成" />
        </label>
        <label class="patrol-field">
          <span>产出事件源标签（source）</span>
          <input bind:value={connectors.formSource} placeholder="file_watch / email / calendar" />
        </label>
      </div>

      {#if connectors.formKind === "file_watch"}
        <label class="patrol-field">
          <span>监听目录路径（自动排除 .wcx / .git / node_modules）</span>
          <div class="patrol-path-row">
            <input bind:value={connectors.formPath} placeholder="相对工作区子目录或本地绝对路径…" />
            <button class="plain" onclick={connectors.pickDirectory} disabled={connectors.busy}>浏览…</button>
          </div>
        </label>
        <div class="patrol-grid-2">
          <label class="patrol-field">
            <span>文件名/扩展名过滤（| 分隔）</span>
            <input bind:value={connectors.formIncludeFilter} placeholder=".pdf|.md|.docx|合同" />
          </label>
          <label class="patrol-field">
            <span>扫描间隔（秒，≥5）</span>
            <input type="number" min="5" bind:value={connectors.formPollSecs} />
          </label>
        </div>
      {:else if connectors.formKind === "mail_poll"}
        <label class="patrol-field">
          <span>本地 Maildir / .eml 目录（可选）</span>
          <div class="patrol-path-row">
            <input bind:value={connectors.formPath} placeholder="例如 maildir 或含 .eml/.json 的目录…" />
            <button class="plain" onclick={connectors.pickDirectory} disabled={connectors.busy}>浏览…</button>
          </div>
        </label>
        <label class="patrol-field">
          <span>远程 Atom / JSON 邮件订阅地址（可选，认证源需 HTTPS）</span>
          <input bind:value={connectors.formUrl} placeholder="输入远程 Atom XML 或 JSON 邮件流地址…" />
        </label>
        <div class="patrol-grid-2">
          <label class="patrol-field">
            <span>Bearer 令牌环境变量名（不落盘明文密钥）</span>
            <input bind:value={connectors.formAuthEnv} placeholder="例如 WCX_MAIL_TOKEN" />
          </label>
          <label class="patrol-field">
            <span>轮询间隔（秒，≥10）</span>
            <input type="number" min="10" bind:value={connectors.formPollSecs} />
          </label>
        </div>
      {:else}
        <label class="patrol-field">
          <span>本地 .ics 日历文件或目录（可选）</span>
          <div class="patrol-path-row">
            <input bind:value={connectors.formPath} placeholder="例如 schedule.ics 或日历目录…" />
            <button class="plain" onclick={connectors.pickCalendarFile} disabled={connectors.busy}>选文件…</button>
          </div>
        </label>
        <label class="patrol-field">
          <span>远程 iCalendar (.ics) / JSON 订阅地址（可选，认证源需 HTTPS）</span>
          <input bind:value={connectors.formUrl} placeholder="输入远程 WebCal / ICS 订阅地址…" />
        </label>
        <div class="patrol-grid-2">
          <label class="patrol-field">
            <span>Bearer 令牌环境变量名（可选）</span>
            <input bind:value={connectors.formAuthEnv} placeholder="例如 WCX_CALENDAR_TOKEN" />
          </label>
          <label class="patrol-field">
            <span>轮询间隔（秒，≥15）</span>
            <input type="number" min="15" bind:value={connectors.formPollSecs} />
          </label>
        </div>
      {/if}

      <div class="patrol-submit-row">
        <button
          class="restore"
          onclick={async () => {
            const saved = await connectors.saveForm();
            if (saved) bindConnectorToGoalDraft(saved.spec);
          }}
          disabled={connectors.busy}
        >
          {connectors.editingId ? `更新连接器 (${connectors.editingId})` : "添加连接器并填入上方监听源"}
        </button>
        {#if connectors.editingId}
          <button class="plain" onclick={connectors.clearForm}>取消编辑</button>
        {/if}
      </div>

      <div class="patrol-conn-list">
        {#if connectors.items.length === 0}
          <p class="emptyline">当前工作区尚未配置外部连接器。</p>
        {:else}
          {#each connectors.items as item (item.spec.id)}
            <div class="patrol-conn-item" class:disabled={!item.spec.enabled}>
              <div class="patrol-conn-top">
                <span class={`inbox-channel ch-${item.spec.kind === "mail_poll" ? "email" : item.spec.kind === "calendar_poll" ? "calendar" : "document"}`}>
                  {connectorKindLabel(item.spec.kind)}
                </span>
                <strong>{item.spec.id}</strong>
                <code>source={item.spec.source}</code>
                <span class="patrol-conn-spacer"></span>
                <span class={`inbox-status ${item.spec.enabled ? "st-ok" : "st-muted"}`}>
                  {item.spec.enabled ? "运行中" : "已停用"}
                </span>
              </div>
              <div class="patrol-conn-target">
                <code>{connectorTargetSummary(item.spec)}</code>
              </div>
              <div class="inbox-card-meta">
                <span>已追踪 {item.trackedItems} 项</span>
                <span>累计触发 {item.emittedTotal} 次</span>
                <span>每 {item.spec.pollIntervalSecs}s</span>
                <span>最近检查：{connectors.formatTime(item.lastPolledMs)}</span>
              </div>
              {#if item.lastError}
                <div class="patrol-conn-error">最近异常：{item.lastError}</div>
              {/if}
              <div class="session-actions">
                <button class="plain" onclick={() => bindConnectorToGoalDraft(item.spec)}>设为目标监听源</button>
                <button class="plain" onclick={() => connectors.editConnector(item)} disabled={connectors.busy}>编辑</button>
                <button class="plain" onclick={() => connectors.toggleEnabled(item)} disabled={connectors.busy}>
                  {item.spec.enabled ? "停用" : "启用"}
                </button>
                <button class="deny" onclick={() => connectors.remove(item.spec.id)} disabled={connectors.busy}>删除</button>
              </div>
            </div>
          {/each}
        {/if}
      </div>
    </section>

    <section class="patrol-card" aria-label="模拟事件联调测试">
      <div class="patrol-card-head">
        <strong>3. 模拟外部事件自测（TriggerGate 联调）</strong>
        <button class="plain" onclick={() => (testBoxOpen = !testBoxOpen)}>
          {testBoxOpen ? "收起" : "展开"}
        </button>
      </div>
      {#if testBoxOpen}
        <div class="patrol-grid-2">
          <label class="patrol-field">
            <span>模拟 source</span>
            <input bind:value={connectors.testSource} placeholder="email / calendar / file_watch" />
          </label>
          <label class="patrol-field">
            <span>事件摘要（summary）</span>
            <input bind:value={connectors.testSummary} placeholder="例如：王总来信询问 Q4 企业版报价单" />
          </label>
        </div>
        <div class="patrol-submit-row">
          <button
            class="restore"
            onclick={() => connectors.fireTestTrigger(currentThreadId)}
            disabled={connectors.busy || !connectors.testSummary.trim()}
          >
            向当前会话发送模拟事件
          </button>
          <button
            class="plain"
            onclick={() => connectors.fireTestTrigger()}
            disabled={connectors.busy || !connectors.testSummary.trim()}
          >
            广播至全部已布防会话
          </button>
        </div>
      {/if}
    </section>
  </div>
</aside>
