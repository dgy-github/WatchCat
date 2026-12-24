<script lang="ts">
  import type { InboxController, InboxDraftItem } from "../lib/inbox-controller.svelte";

  let {
    inbox,
    openConnectors,
    reloadPanel,
    closePanel,
  }: {
    inbox: InboxController;
    openConnectors?: () => void;
    reloadPanel: () => void;
    closePanel: () => void;
  } = $props();

  const DISMISS_PRESETS = [
    { label: "无需处理", reason: "no_action_needed" },
    { label: "时机不对", reason: "wrong_timing" },
    { label: "内容失真", reason: "inaccurate_draft" },
  ] as const;

  function channelLabel(channel: string): string {
    switch (channel) {
      case "email":
        return "邮件";
      case "message":
        return "消息";
      case "calendar":
        return "日程";
      case "document":
        return "文档";
      case "note":
        return "笔记";
      default:
        return channel || "卡片";
    }
  }

  function statusLabel(item: InboxDraftItem): string {
    switch (item.status) {
      case "pending_review":
        return "待确认";
      case "accepted":
        return "一键采纳";
      case "edited_accepted":
        return "改写采纳";
      case "dismissed":
        return "已忽略";
      default:
        return item.status;
    }
  }

  function statusTone(status: string): string {
    switch (status) {
      case "accepted":
        return "ok";
      case "edited_accepted":
        return "warn";
      case "dismissed":
        return "muted";
      default:
        return "pending";
    }
  }
</script>

<aside class="rightpanel inbox-panel">
  <div class="rp-head">
    <span class="rp-title">草稿收件箱</span>
    <span class="rp-actions">
      <button class="plain rp-refresh" onclick={reloadPanel} disabled={inbox.busy}>刷新</button>
      <button class="rp-close" onclick={closePanel} aria-label="关闭">×</button>
    </span>
  </div>

  <div class="rp-body">
    <div class="inbox-filter-bar" role="tablist" aria-label="草稿状态筛选">
      <button
        class="inbox-filter-tab"
        class:active={inbox.filter === "pending"}
        onclick={() => inbox.setFilter("pending")}
      >
        待确认
        <span class="inbox-filter-count">{inbox.pendingCount}</span>
      </button>
      <button
        class="inbox-filter-tab"
        class:active={inbox.filter === "resolved"}
        onclick={() => inbox.setFilter("resolved")}
      >
        已处理
        <span class="inbox-filter-count">{inbox.resolvedCount}</span>
      </button>
      <button
        class="inbox-filter-tab"
        class:active={inbox.filter === "all"}
        onclick={() => inbox.setFilter("all")}
      >
        全部
        <span class="inbox-filter-count">{inbox.allItems.length}</span>
      </button>
    </div>

    {#if inbox.items.length === 0}
      <div class="inbox-empty">
        <p class="emptyline">
          {#if inbox.filter === "pending"}
            当前没有待确认的 PA 草稿卡片（<code>.wcx/inbox</code>）。
          {:else}
            当前筛选条件下暂无草稿记录。
          {/if}
        </p>
        <p class="inbox-empty-sub">
          当 WatchCat 后台巡检或会话调用 <code>stage_draft</code> 暂存邮件、消息回复、日程提议或笔记时，草稿会在此排队等待一键确认，不会擅自外发。
        </p>
        {#if openConnectors}
          <button class="restore inbox-empty-cta" onclick={openConnectors}>配置自动巡检与外部连接器 →</button>
        {/if}
      </div>
    {:else}
      <div class="inbox-card-list" role="listbox" aria-label="草稿列表">
        {#each inbox.items as item (item.draftId)}
          <button
            class="inbox-card"
            class:selected={inbox.selectedId === item.draftId}
            onclick={() => inbox.select(item.draftId)}
          >
            <div class="inbox-card-top">
              <span class={`inbox-channel ch-${item.channel}`}>{channelLabel(item.channel)}</span>
              <strong class="inbox-card-title">{item.title}</strong>
              <span class={`inbox-status st-${statusTone(item.status)}`}>{statusLabel(item)}</span>
            </div>
            <div class="inbox-card-meta">
              {#if item.targetRef}
                <code class="inbox-target" title="目标对象">{item.targetRef}</code>
              {/if}
              <span>{inbox.formatTimestamp(item.createdAtMs)}</span>
              <span>{item.charLen} 字</span>
              {#if item.editDistance !== null && item.editDistance !== undefined}
                <span>改写 {(item.editDistance * 100).toFixed(1)}%</span>
              {/if}
            </div>
          </button>
        {/each}
      </div>

      {#if inbox.selectedItem}
        {@const selected = inbox.selectedItem}
        {@const distPct = (inbox.liveEditDistance * 100).toFixed(1)}
        <section class="inbox-workbench" aria-label="草稿审阅与对比工作台">
          <div class="inbox-wb-head">
            <div>
              <strong>{selected.title}</strong>
              <div class="inbox-wb-sub">
                <span>ID: <code>{selected.draftId}</code></span>
                {#if selected.linkedTaskId}
                  <span>关联任务: <code>{selected.linkedTaskId}</code></span>
                {/if}
              </div>
            </div>
            <div class="inbox-wb-tools">
              <button
                class="plain"
                class:active={inbox.compareOpen}
                onclick={() => (inbox.compareOpen = !inbox.compareOpen)}
              >
                {inbox.compareOpen ? "收起对比" : "对比原稿"}
              </button>
              {#if inbox.isModifiedFromOriginal}
                <button class="plain" onclick={inbox.restoreOriginal} disabled={inbox.busy}>
                  还原初稿
                </button>
              {/if}
            </div>
          </div>

          <div
            class="inbox-oracle-meter"
            class:manual={inbox.projectedFollowupKind === "manual_edit"}
          >
            <div class="inbox-oracle-row">
              <span class="inbox-oracle-label">
                {#if inbox.liveEditDistance === 0}
                  原稿一致（0.0%）→ 采纳后记为 <strong>Accepted</strong>
                {:else if inbox.projectedFollowupKind === "accepted"}
                  轻微润色（{distPct}% ≤ 10%）→ 采纳后记为 <strong>Accepted</strong>
                {:else}
                  大幅改写（{distPct}% &gt; 10%）→ 采纳后记为 <strong>ManualEdit</strong>
                {/if}
              </span>
              <code class="inbox-oracle-threshold">阈值 10%</code>
            </div>
            <div class="inbox-oracle-track" aria-hidden="true">
              <div
                class="inbox-oracle-fill"
                style={`width: ${Math.min(100, Math.round(inbox.liveEditDistance * 100))}%`}
              ></div>
              <span class="inbox-oracle-tick" style="left: 10%" title="10% 软神谕阈值"></span>
            </div>
          </div>

          <textarea
            class="inbox-editor"
            bind:value={inbox.editorBody}
            rows="8"
            placeholder="审阅或直接修改草稿正文…"
            disabled={inbox.busy}
          ></textarea>

          {#if inbox.compareOpen}
            <div class="inbox-diff-box">
              <div class="inbox-diff-head">
                <span>与 Agent 初稿逐行对比</span>
                {#if !inbox.isModifiedFromOriginal}
                  <small>当前未作修改</small>
                {/if}
              </div>
              <pre class="wt-diff inbox-diff-pre">{#each inbox.diffLines as line}<span class={`dl ${line.kind === "add" ? "dl-add" : line.kind === "del" ? "dl-del" : ""}`}>{line.kind === "add" ? `+ ${line.text}` : line.kind === "del" ? `- ${line.text}` : `  ${line.text}`}</span>{/each}</pre>
            </div>
          {/if}

          <div class="inbox-actions-primary">
            <button
              class="inbox-accept-copy"
              onclick={() => inbox.acceptSelected(true)}
              disabled={inbox.busy || !inbox.editorBody.trim()}
            >
              {selected.status === "pending_review" ? "采纳并复制" : "更新采纳并复制"}
            </button>
            <button
              class="restore"
              onclick={() => inbox.acceptSelected(false)}
              disabled={inbox.busy || !inbox.editorBody.trim()}
            >
              仅确认采纳
            </button>
            <button
              class="plain"
              onclick={() => void inbox.copyEditorText()}
              disabled={!inbox.editorBody}
            >
              仅复制全文
            </button>
          </div>

          <div class="inbox-dismiss-bar">
            <input
              bind:value={inbox.dismissReason}
              placeholder="忽略原因（可选，用于反打扰降级统计）…"
              disabled={inbox.busy}
            />
            <button
              class="deny"
              onclick={() => inbox.dismissSelected()}
              disabled={inbox.busy}
              title="忽略该卡片并向关联任务回写 Dismissed 反打扰信号"
            >
              忽略 (Dismiss)
            </button>
          </div>
          <div class="inbox-dismiss-presets">
            <span>快捷忽略：</span>
            {#each DISMISS_PRESETS as preset}
              <button
                class="plain inbox-preset-chip"
                onclick={() => inbox.dismissSelected(preset.reason)}
                disabled={inbox.busy}
              >
                {preset.label}
              </button>
            {/each}
          </div>
        </section>
      {/if}
    {/if}
  </div>
</aside>
