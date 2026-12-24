<script lang="ts">
  import { hoverDepth } from "../lib/hover-depth";
  import { watchcatAsset } from "../lib/watchcat-assets";
  let {
    sidebarOpen, sessionTitle, busy, rightPanel, toggleSidebar,
    activeView = $bindable(), openInbox, inboxPendingCount = 0, openConnectors, connectorActiveCount = 0, openFiles, openDiff, openBranches, openHermes, openCheckpoints,
    themeMode, cycleTheme,
  }: {
    sidebarOpen: boolean; sessionTitle: string; busy: boolean; rightPanel: string; activeView: "chat" | "trajectory";
    toggleSidebar: () => void; openInbox: () => void; inboxPendingCount?: number; openConnectors: () => void; connectorActiveCount?: number; openFiles: () => void; openDiff: () => void;
    openBranches: () => void; openHermes: () => void; openCheckpoints: () => void;
    themeMode: "system" | "light" | "dark"; cycleTheme: () => void;
  } = $props();
</script>

<header class="topbar" use:hoverDepth={".tbtn"}>
  {#if sidebarOpen}<button class="collapse mobile-sidebar-toggle" onclick={toggleSidebar} aria-label="收起侧边栏">☰</button>{/if}
  {#if !sidebarOpen}<button class="collapse" onclick={toggleSidebar} title="展开侧边栏" aria-label="展开侧边栏"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="4" width="17" height="16" rx="3"/><path d="M9 4v16"/><path d="m12.5 9 3 3-3 3"/></svg></button>{/if}
  <span class="title">{sessionTitle}</span>
  {#if busy}<img class="status-cat" src={watchcatAsset("processing", 24)} alt="处理中" title="处理中…" />{/if}
  <nav class="conversation-tabs" aria-label="会话视图">
    <button class="conversation-tab" class:active={activeView === "chat"} onclick={() => (activeView = "chat")}>对话</button>
    <button class="conversation-tab" class:active={activeView === "trajectory"} onclick={() => (activeView = "trajectory")}>轨迹</button>
  </nav>
  <span class="topbar-actions" aria-label="工作区工具">
    <button class="tbtn theme-quick" onclick={cycleTheme} title={`外观：${themeMode === "system" ? "跟随系统" : themeMode === "light" ? "浅色" : "深色"}`} aria-label="切换外观主题">{themeMode === "system" ? "◐" : themeMode === "light" ? "☀" : "☾"}</button>
    <button class="tbtn inbox" class:on={rightPanel === "inbox"} class:has-pending={inboxPendingCount > 0} onclick={openInbox} title={inboxPendingCount > 0 ? `草稿收件箱（${inboxPendingCount} 条待确认）` : "打开 PA 草稿收件箱"} aria-label="打开 PA 草稿收件箱" aria-pressed={rightPanel === "inbox"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M4.75 4h14.5A2.75 2.75 0 0 1 22 6.75v10.5A2.75 2.75 0 0 1 19.25 20H4.75A2.75 2.75 0 0 1 2 17.25V6.75A2.75 2.75 0 0 1 4.75 4Z"/><path class="icon-main" d="M3.5 13h4.38a1 1 0 0 1 .89.55l.62 1.23a1.5 1.5 0 0 0 1.34.83h2.54a1.5 1.5 0 0 0 1.34-.83l.62-1.23a1 1 0 0 1 .89-.55h4.38v4.25c0 .69-.56 1.25-1.25 1.25H4.75c-.69 0-1.25-.56-1.25-1.25V13Zm3.25-5.25a.75.75 0 0 1 .75-.75h9a.75.75 0 0 1 0 1.5h-9a.75.75 0 0 1-.75-.75Zm0 3a.75.75 0 0 1 .75-.75h6a.75.75 0 0 1 0 1.5h-6a.75.75 0 0 1-.75-.75Z"/></svg>{#if inboxPendingCount > 0}<span class="tbtn-badge">{inboxPendingCount > 99 ? "99+" : inboxPendingCount}</span>{/if}</button>
    <button class="tbtn connectors" class:on={rightPanel === "connectors"} onclick={openConnectors} title={connectorActiveCount > 0 ? `自动巡检与连接器（已启用 ${connectorActiveCount} 个）` : "配置自动巡检与外部连接器"} aria-label="配置自动巡检与外部连接器" aria-pressed={rightPanel === "connectors"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M12 3a9 9 0 1 0 9 9 9 9 0 0 0-9-9Z"/><path class="icon-main" d="M12 7a5 5 0 0 1 4.33 2.5.75.75 0 1 1-1.3.75A3.5 3.5 0 1 0 15.5 12a.75.75 0 0 1 1.5 0A5 5 0 1 1 12 7Zm0 3.25a1.75 1.75 0 1 1 0 3.5 1.75 1.75 0 0 1 0-3.5Zm5.78-4.03a.75.75 0 0 1 1.06 0A9.25 9.25 0 0 1 21.5 12a.75.75 0 0 1-1.5 0 7.75 7.75 0 0 0-2.22-5.72.75.75 0 0 1 0-1.06Z"/></svg>{#if connectorActiveCount > 0}<span class="tbtn-dot" aria-hidden="true"></span>{/if}</button>
    <button class="tbtn files" class:on={rightPanel === "files"} onclick={openFiles} title="浏览工作区文件" aria-label="浏览工作区文件" aria-pressed={rightPanel === "files"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M2.75 7.25A2.75 2.75 0 0 1 5.5 4.5h3.12c.54 0 1.05.22 1.43.6l1.4 1.4h7.05a2.75 2.75 0 0 1 2.75 2.75v1H2.75z"/><path class="icon-main" d="M3.5 9h17a1.5 1.5 0 0 1 1.45 1.88l-1.7 6.5a2.75 2.75 0 0 1-2.66 2.05H5.42a2.75 2.75 0 0 1-2.67-2.08L1.98 14.3A4.4 4.4 0 0 1 3.5 9Z"/></svg></button>
    <button class="tbtn diff" class:on={rightPanel === "diff"} onclick={openDiff} title="查看工作区改动" aria-label="查看工作区改动" aria-pressed={rightPanel === "diff"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M5 3.25h6.25A2.75 2.75 0 0 1 14 6v12A2.75 2.75 0 0 1 11.25 20.75H5A2.75 2.75 0 0 1 2.25 18V6A2.75 2.75 0 0 1 5 3.25Z"/><path class="icon-main" d="M17.75 4.25a1 1 0 0 1 1 1V7.5H21a1 1 0 1 1 0 2h-2.25v2.25a1 1 0 1 1-2 0V9.5H14.5a1 1 0 1 1 0-2h2.25V5.25a1 1 0 0 1 1-1ZM15 16h6a1 1 0 1 1 0 2h-6a1 1 0 1 1 0-2Z"/></svg></button>
    <button class="tbtn branches" class:on={rightPanel === "branches"} onclick={openBranches} title="管理 Git 分支" aria-label="管理 Git 分支" aria-pressed={rightPanel === "branches"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M6.25 7.5a2.25 2.25 0 1 0 0-4.5 2.25 2.25 0 0 0 0 4.5Zm0 13.5a2.25 2.25 0 1 0 0-4.5 2.25 2.25 0 0 0 0 4.5ZM18 10.25a2.25 2.25 0 1 0 0-4.5 2.25 2.25 0 0 0 0 4.5Z"/><path class="icon-main" d="M6.25 6.5a1 1 0 0 1 1 1v5.1c3.9-.43 6.84-2.08 8.1-4.55a1 1 0 1 1 1.78.9c-1.66 3.28-5.27 5.25-9.88 5.69v1.86a1 1 0 1 1-2 0v-9a1 1 0 0 1 1-1Z"/></svg></button>
    <button class="tbtn memory" class:on={rightPanel === "memory"} onclick={openHermes} title="打开项目记忆" aria-label="打开项目记忆" aria-pressed={rightPanel === "memory"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M6 3h11.25A2.75 2.75 0 0 1 20 5.75V19a2 2 0 0 1-2 2H6a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3Z"/><path class="icon-main" d="M7 3h2.25v18H7V3Zm6.5 4h3a1 1 0 1 1 0 2h-3a1 1 0 1 1 0-2Zm0 4h3a1 1 0 1 1 0 2h-3a1 1 0 1 1 0-2Z"/></svg></button>
    <button class="tbtn checkpoints" class:on={rightPanel === "checkpoints"} onclick={openCheckpoints} title="查看与恢复检查点" aria-label="查看与恢复检查点" aria-pressed={rightPanel === "checkpoints"}><svg class="ni" viewBox="0 0 24 24" aria-hidden="true"><path class="icon-soft" d="M12 2.5a9.5 9.5 0 1 1-8.93 6.25 1 1 0 0 1 1.88.68A7.5 7.5 0 1 0 7 6.32V8.5a1 1 0 0 1-2 0V4a1 1 0 0 1 1-1h4.5a1 1 0 0 1 0 2H8.47A9.45 9.45 0 0 1 12 2.5Z"/><path class="icon-main" d="M12 6.5a1 1 0 0 1 1 1v4l2.75 1.65a1 1 0 1 1-1.03 1.7l-3.24-1.94A1 1 0 0 1 11 12V7.5a1 1 0 0 1 1-1Z"/></svg></button>
  </span>
</header>
