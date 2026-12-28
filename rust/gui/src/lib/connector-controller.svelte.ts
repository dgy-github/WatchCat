import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";

export type ConnectorKind = "file_watch" | "mail_poll" | "calendar_poll";

export type ConnectorSpec =
  | {
      kind: "file_watch";
      id: string;
      enabled: boolean;
      source: string;
      path: string;
      includeFilter?: string | null;
      maxDepth: number;
      pollIntervalSecs: number;
    }
  | {
      kind: "mail_poll";
      id: string;
      enabled: boolean;
      source: string;
      mailboxPath?: string | null;
      endpointUrl?: string | null;
      authEnv?: string | null;
      pollIntervalSecs: number;
    }
  | {
      kind: "calendar_poll";
      id: string;
      enabled: boolean;
      source: string;
      icsPath?: string | null;
      icsUrl?: string | null;
      authEnv?: string | null;
      pollIntervalSecs: number;
    };

export type ConnectorStatusView = {
  spec: ConnectorSpec;
  initialized: boolean;
  lastPolledMs: number;
  lastEventAtMs: number | null;
  emittedTotal: number;
  trackedItems: number;
  lastError: string | null;
};

export type ConnectorPollReport = {
  polledConnectors: number;
  emittedEvents: {
    source: string;
    eventDigest: string;
    summary: string;
    dayUtc: string;
  }[];
  errors: string[];
};

export type GoalTriggerDispatchSummary = {
  eventDigest: string;
  admittedThreads: string[];
  suppressedCount: number;
};

export type AgentMailStatusView = {
  enabled: boolean;
  preset: string;
  transportMode: "agently_cli_watch" | "imap_smtp_tls" | string;
  username: string;
  allowedSendersCount: number;
  allowedSendersPreview: string[];
  pollIntervalSecs: number;
  allowThirdPartySend: boolean;
  connectionState: "disabled" | "ready" | "needs_auth" | "missing_config" | "error" | string;
  connectionDetail: string;
  cliInstalled: boolean;
  cliAuthorizedEmail: string | null;
  cliDailyQuota: number | null;
  passwordEnvSet: boolean;
  lastPolledMs: number;
  lastActivityMs: number;
  seenMessagesCount: number;
  trackedThreadsCount: number;
  trackedDraftsCount: number;
  pendingInboxDraftsCount: number;
  totalAdmitted: number;
  totalRejectedSecurity: number;
  totalReportsSent: number;
  totalDraftsResolved: number;
  lastSender: string | null;
  lastSubject: string | null;
  lastError: string | null;
};

export type FeishuStatusView = {
  enabled: boolean;
  cliBin: string;
  allowedOpenIdsCount: number;
  allowedOpenIdsPreview: string[];
  allowGroupMentions: boolean;
  sendScreenshots: boolean;
  connectionState: "disabled" | "ready" | "needs_auth" | "missing_config" | "error" | string;
  connectionDetail: string;
  cliInstalled: boolean;
  brand: string | null;
  appId: string | null;
  botAppName: string | null;
  botReady: boolean;
  userName: string | null;
  userOpenId: string | null;
  lastActivityMs: number;
  seenMessagesCount: number;
  trackedChatsCount: number;
  trackedDraftsCount: number;
  pendingInboxDraftsCount: number;
  totalAdmitted: number;
  totalRejectedSecurity: number;
  totalRepliesSent: number;
  totalDraftsResolved: number;
  lastSender: string | null;
  lastTextPreview: string | null;
  lastError: string | null;
};

export class ConnectorController {
  items = $state<ConnectorStatusView[]>([]);
  mailStatus = $state<AgentMailStatusView | null>(null);
  mailStatusLoading = $state(false);
  feishuStatus = $state<FeishuStatusView | null>(null);
  feishuStatusLoading = $state(false);
  busy = $state(false);

  formKind = $state<ConnectorKind>("file_watch");
  formId = $state("");
  formSource = $state("file_watch");
  formPath = $state("");
  formUrl = $state("");
  formAuthEnv = $state("");
  formIncludeFilter = $state(".pdf|.md|.docx");
  formPollSecs = $state(15);
  editingId = $state("");

  testSource = $state("email");
  testSummary = $state("");

  private loadGeneration = 0;
  private nextBusyOp = 0;
  private readonly activeBusyOps = new Set<number>();

  readonly enabledCount = $derived(
    this.items.filter((item) => item.spec.enabled).length,
  );

  readonly availableSources = $derived.by(() => {
    const set = new Set<string>(["email", "calendar", "file_watch", "*"]);
    for (const item of this.items) {
      if (item.spec.source.trim()) set.add(item.spec.source.trim());
    }
    return [...set];
  });

  constructor(
    private readonly notify: (message: string) => void,
    private readonly workspace: () => string,
  ) {}

  reset = (): void => {
    this.loadGeneration += 1;
    this.activeBusyOps.clear();
    this.busy = false;
    this.items = [];
    this.mailStatus = null;
    this.mailStatusLoading = false;
    this.feishuStatus = null;
    this.feishuStatusLoading = false;
    this.editingId = "";
  };

  load = async (): Promise<void> => {
    const generation = ++this.loadGeneration;
    const workspace = this.workspace();
    if (!workspace) {
      this.items = [];
      this.mailStatus = null;
      this.feishuStatus = null;
      return;
    }
    const list = await invoke<ConnectorStatusView[]>("connectors_list", {
      expectedWorkspace: workspace,
    });
    if (generation === this.loadGeneration) {
      this.items = list;
    }
    try {
      const status = await invoke<AgentMailStatusView>("agent_mail_status", {
        expectedWorkspace: workspace,
        probeCli: false,
      });
      if (generation === this.loadGeneration) {
        this.mailStatus = status;
      }
    } catch {
      /* keep connector list usable even if mail status probe fails */
    }
    try {
      const status = await invoke<FeishuStatusView>("feishu_status", {
        expectedWorkspace: workspace,
        probeCli: false,
      });
      if (generation === this.loadGeneration) {
        this.feishuStatus = status;
      }
    } catch {
      /* keep connector list usable even if feishu status probe fails */
    }
  };

  refreshFeishuStatus = async (): Promise<void> => {
    const workspace = this.workspace();
    if (!workspace || this.feishuStatusLoading) return;
    const generation = this.loadGeneration;
    this.feishuStatusLoading = true;
    try {
      const status = await invoke<FeishuStatusView>("feishu_status", {
        expectedWorkspace: workspace,
        probeCli: true,
      });
      if (generation === this.loadGeneration) {
        this.feishuStatus = status;
      }
    } catch (error) {
      this.notify(`检测飞书通道连接失败：${error}`);
    } finally {
      this.feishuStatusLoading = false;
    }
  };

  refreshMailStatus = async (): Promise<void> => {
    const workspace = this.workspace();
    if (!workspace || this.mailStatusLoading) return;
    const generation = this.loadGeneration;
    this.mailStatusLoading = true;
    try {
      const status = await invoke<AgentMailStatusView>("agent_mail_status", {
        expectedWorkspace: workspace,
        probeCli: true,
      });
      if (generation === this.loadGeneration) {
        this.mailStatus = status;
      }
    } catch (error) {
      this.notify(`检测 Agent Mail 连接失败：${error}`);
    } finally {
      this.mailStatusLoading = false;
    }
  };

  refresh = async (): Promise<void> => {
    const op = this.beginBusy();
    try {
      await this.load();
    } catch (error) {
      if (this.isBusy(op)) this.notify(`加载事件连接器失败：${error}`);
    } finally {
      this.endBusy(op);
    }
  };

  refreshQuiet = async (): Promise<void> => {
    if (!this.workspace()) return;
    try {
      await this.load();
    } catch {
      /* background refresh stays silent */
    }
  };

  selectKind = (kind: ConnectorKind): void => {
    this.formKind = kind;
    this.editingId = "";
    if (kind === "file_watch") {
      this.formSource = "file_watch";
      this.formPollSecs = 15;
    } else if (kind === "mail_poll") {
      this.formSource = "email";
      this.formPollSecs = 60;
    } else {
      this.formSource = "calendar";
      this.formPollSecs = 60;
    }
  };

  editConnector = (view: ConnectorStatusView): void => {
    const spec = view.spec;
    this.editingId = spec.id;
    this.formKind = spec.kind;
    this.formId = spec.id;
    this.formSource = spec.source;
    this.formPollSecs = spec.pollIntervalSecs;
    if (spec.kind === "file_watch") {
      this.formPath = spec.path;
      this.formIncludeFilter = spec.includeFilter ?? "";
      this.formUrl = "";
      this.formAuthEnv = "";
    } else if (spec.kind === "mail_poll") {
      this.formPath = spec.mailboxPath ?? "";
      this.formUrl = spec.endpointUrl ?? "";
      this.formAuthEnv = spec.authEnv ?? "";
    } else {
      this.formPath = spec.icsPath ?? "";
      this.formUrl = spec.icsUrl ?? "";
      this.formAuthEnv = spec.authEnv ?? "";
    }
  };

  clearForm = (): void => {
    this.editingId = "";
    this.formId = "";
    this.formPath = "";
    this.formUrl = "";
    this.formAuthEnv = "";
  };

  pickDirectory = async (): Promise<void> => {
    try {
      const selected = await open({
        directory: true,
        multiple: false,
        defaultPath: this.workspace() || undefined,
      });
      if (typeof selected === "string" && selected.trim()) {
        this.formPath = selected;
        if (!this.formId.trim()) {
          const base = selected.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? "watch";
          this.formId = this.sanitizeId(`${this.formKind === "mail_poll" ? "mail" : "dir"}-${base}`);
        }
      }
    } catch (error) {
      this.notify(`打开目录选择器失败：${error}`);
    }
  };

  pickCalendarFile = async (): Promise<void> => {
    try {
      const selected = await open({
        directory: false,
        multiple: false,
        defaultPath: this.workspace() || undefined,
        filters: [{ name: "iCalendar / JSON", extensions: ["ics", "json"] }],
      });
      if (typeof selected === "string" && selected.trim()) {
        this.formPath = selected;
        if (!this.formId.trim()) {
          const base = selected.split(/[\\/]/).pop()?.replace(/\.[^.]+$/, "") ?? "cal";
          this.formId = this.sanitizeId(`cal-${base}`);
        }
      }
    } catch (error) {
      this.notify(`打开日历文件选择器失败：${error}`);
    }
  };

  saveForm = async (): Promise<ConnectorStatusView | null> => {
    const workspace = this.workspace();
    if (!workspace) {
      this.notify("请先选择项目工作区后再添加连接器。");
      return null;
    }
    const cleanId = this.sanitizeId(this.formId || `${this.formKind}-${this.items.length + 1}`);
    const existing = this.items.find((item) => item.spec.id === cleanId)?.spec;
    const cleanSource = this.formSource.trim() || this.defaultSourceFor(this.formKind);
    const pollSecs = Math.max(5, Number(this.formPollSecs) || 30);

    let spec: ConnectorSpec;
    if (this.formKind === "file_watch") {
      if (!this.formPath.trim()) {
        this.notify("请填写或选择要监听的本地目录路径。");
        return null;
      }
      spec = {
        kind: "file_watch",
        id: cleanId,
        enabled: existing?.enabled ?? true,
        source: cleanSource,
        path: this.formPath.trim(),
        includeFilter: this.formIncludeFilter.trim() || null,
        maxDepth: existing?.kind === "file_watch" ? existing.maxDepth : 4,
        pollIntervalSecs: pollSecs,
      };
    } else if (this.formKind === "mail_poll") {
      if (!this.formPath.trim() && !this.formUrl.trim()) {
        this.notify("邮件连接器需至少填写本地 Maildir/.eml 目录或远程订阅源地址。");
        return null;
      }
      spec = {
        kind: "mail_poll",
        id: cleanId,
        enabled: existing?.enabled ?? true,
        source: cleanSource,
        mailboxPath: this.formPath.trim() || null,
        endpointUrl: this.formUrl.trim() || null,
        authEnv: this.formAuthEnv.trim() || null,
        pollIntervalSecs: Math.max(10, pollSecs),
      };
    } else {
      if (!this.formPath.trim() && !this.formUrl.trim()) {
        this.notify("日程连接器需至少填写本地 .ics 路径或远程日历订阅地址。");
        return null;
      }
      spec = {
        kind: "calendar_poll",
        id: cleanId,
        enabled: existing?.enabled ?? true,
        source: cleanSource,
        icsPath: this.formPath.trim() || null,
        icsUrl: this.formUrl.trim() || null,
        authEnv: this.formAuthEnv.trim() || null,
        pollIntervalSecs: Math.max(15, pollSecs),
      };
    }

    const op = this.beginBusy();
    try {
      const saved = await invoke<ConnectorStatusView>("connector_upsert", {
        spec,
        expectedWorkspace: workspace,
      });
      if (!this.isBusy(op)) return null;
      this.notify(
        `已保存连接器「${saved.spec.id}」（事件源 ${saved.spec.source}，基线已追踪 ${saved.trackedItems} 项）`,
      );
      this.clearForm();
      await this.load();
      return saved;
    } catch (error) {
      if (this.isBusy(op)) this.notify(`保存连接器失败：${error}`);
      return null;
    } finally {
      this.endBusy(op);
    }
  };

  toggleEnabled = async (view: ConnectorStatusView): Promise<void> => {
    const workspace = this.workspace();
    if (!workspace) return;
    const op = this.beginBusy();
    try {
      const nextSpec: ConnectorSpec = { ...view.spec, enabled: !view.spec.enabled };
      await invoke<ConnectorStatusView>("connector_upsert", {
        spec: nextSpec,
        expectedWorkspace: workspace,
      });
      if (!this.isBusy(op)) return;
      await this.load();
    } catch (error) {
      if (this.isBusy(op)) this.notify(`切换连接器状态失败：${error}`);
    } finally {
      this.endBusy(op);
    }
  };

  remove = async (connectorId: string): Promise<void> => {
    const workspace = this.workspace();
    if (!workspace) return;
    const op = this.beginBusy();
    try {
      await invoke<boolean>("connector_remove", {
        connectorId,
        expectedWorkspace: workspace,
      });
      if (!this.isBusy(op)) return;
      if (this.editingId === connectorId) this.clearForm();
      this.notify(`已移除连接器「${connectorId}」`);
      await this.load();
    } catch (error) {
      if (this.isBusy(op)) this.notify(`移除连接器失败：${error}`);
    } finally {
      this.endBusy(op);
    }
  };

  pollNow = async (): Promise<void> => {
    const workspace = this.workspace();
    if (!workspace) return;
    const op = this.beginBusy();
    try {
      const report = await invoke<ConnectorPollReport>("connectors_poll_now", {
        expectedWorkspace: workspace,
      });
      if (!this.isBusy(op)) return;
      const errNote = report.errors.length ? `；异常：${report.errors.join("; ")}` : "";
      this.notify(
        `已立即轮询 ${report.polledConnectors} 个连接器，捕获 ${report.emittedEvents.length} 条增量事件${errNote}`,
      );
      await this.load();
    } catch (error) {
      if (this.isBusy(op)) this.notify(`立即轮询失败：${error}`);
    } finally {
      this.endBusy(op);
    }
  };

  fireTestTrigger = async (targetThreadId?: string): Promise<void> => {
    const source = this.testSource.trim();
    const summary = this.testSummary.trim();
    if (!source || !summary) {
      this.notify("请填写模拟事件的来源标签（source）与事件摘要。");
      return;
    }
    const op = this.beginBusy();
    try {
      const res = await invoke<GoalTriggerDispatchSummary>("dispatch_goal_trigger", {
        source,
        summary,
        eventDigest: null,
        threadId: targetThreadId?.trim() || null,
      });
      if (!this.isBusy(op)) return;
      this.notify(
        res.admittedThreads.length > 0
          ? `模拟事件已触发 ${res.admittedThreads.length} 个布防会话（digest=${res.eventDigest}，过闸拦截 ${res.suppressedCount} 个）`
          : `模拟事件已投递，但当前无匹配的已布防 EventWatch 目标（过闸拦截 ${res.suppressedCount} 个）`,
      );
      this.testSummary = "";
    } catch (error) {
      if (this.isBusy(op)) this.notify(`发送模拟触发事件失败：${error}`);
    } finally {
      this.endBusy(op);
    }
  };

  formatTime = (epochMs: number | null): string => {
    if (!epochMs) return "尚未轮询";
    return new Date(epochMs).toLocaleTimeString("zh-CN", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  };

  private sanitizeId(raw: string): string {
    const cleaned = raw
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48);
    return cleaned || `conn-${Date.now().toString(36)}`;
  }

  private defaultSourceFor(kind: ConnectorKind): string {
    if (kind === "file_watch") return "file_watch";
    if (kind === "mail_poll") return "email";
    return "calendar";
  }

  private beginBusy(): number {
    const op = ++this.nextBusyOp;
    this.activeBusyOps.add(op);
    this.busy = true;
    return op;
  }

  private isBusy(op: number): boolean {
    return this.activeBusyOps.has(op);
  }

  private endBusy(op: number): void {
    this.activeBusyOps.delete(op);
    this.busy = this.activeBusyOps.size > 0;
  }
}
