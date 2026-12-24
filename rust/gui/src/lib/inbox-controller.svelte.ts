import { invoke } from "@tauri-apps/api/core";

export type InboxStatusFilter = "pending" | "resolved" | "all";

export type InboxDraftItem = {
  draftId: string;
  channel: string;
  title: string;
  targetRef: string | null;
  body: string;
  draftHash: string;
  charLen: number;
  createdAtMs: number;
  status: "pending_review" | "accepted" | "edited_accepted" | "dismissed" | string;
  finalBody: string | null;
  editDistance: number | null;
  resolvedAtMs: number | null;
  followupKind: "accepted" | "manual_edit" | "dismissed" | string | null;
  dismissReason: string | null;
  linkedTaskId: string | null;
};

export type InboxResolveResponse = {
  item: InboxDraftItem;
  followupRecorded: boolean;
  linkedTaskId: string | null;
  followupKind: string;
  editDistance: number | null;
  summary: string;
};

export type InboxDiffLine = {
  kind: "same" | "add" | "del";
  text: string;
};

/**
 * Character-level normalized Levenshtein edit distance in [0, 1],
 * matching `wcx_core::normalized_edit_distance` (4,096-codepoint cap).
 */
export function computeNormalizedEditDistance(staged: string, current: string): number {
  const MAX_CHARS = 4096;
  const a = [...staged.trim()].slice(0, MAX_CHARS);
  const b = [...current.trim()].slice(0, MAX_CHARS);
  const maxLen = Math.max(a.length, b.length);
  if (maxLen === 0) return 0;
  if (a.length === b.length && a.every((ch, idx) => ch === b[idx])) return 0;

  let prev = new Uint32Array(b.length + 1);
  let curr = new Uint32Array(b.length + 1);
  for (let j = 0; j <= b.length; j += 1) prev[j] = j;

  for (let i = 0; i < a.length; i += 1) {
    curr[0] = i + 1;
    const ca = a[i];
    for (let j = 0; j < b.length; j += 1) {
      const cost = ca === b[j] ? 0 : 1;
      const del = prev[j + 1] + 1;
      const ins = curr[j] + 1;
      const sub = prev[j] + cost;
      curr[j + 1] = del < ins ? (del < sub ? del : sub) : (ins < sub ? ins : sub);
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return Math.min(1, Math.max(0, prev[b.length] / maxLen));
}

/**
 * Bounded LCS line diff between original staged body and current edited text.
 */
export function computeLineDiff(original: string, edited: string): InboxDiffLine[] {
  const MAX_LINES = 220;
  const a = original.replace(/\r\n/g, "\n").split("\n");
  const b = edited.replace(/\r\n/g, "\n").split("\n");
  if (a.length > MAX_LINES || b.length > MAX_LINES) {
    const out: InboxDiffLine[] = [];
    const len = Math.max(a.length, b.length);
    for (let idx = 0; idx < len; idx += 1) {
      const left = a[idx];
      const right = b[idx];
      if (left === right && left !== undefined) {
        out.push({ kind: "same", text: left });
      } else {
        if (left !== undefined) out.push({ kind: "del", text: left });
        if (right !== undefined) out.push({ kind: "add", text: right });
      }
    }
    return out;
  }

  const rows = a.length;
  const cols = b.length;
  const dp: Uint16Array[] = Array.from({ length: rows + 1 }, () => new Uint16Array(cols + 1));
  for (let i = rows - 1; i >= 0; i -= 1) {
    for (let j = cols - 1; j >= 0; j -= 1) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const result: InboxDiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < rows && j < cols) {
    if (a[i] === b[j]) {
      result.push({ kind: "same", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      result.push({ kind: "del", text: a[i] });
      i += 1;
    } else {
      result.push({ kind: "add", text: b[j] });
      j += 1;
    }
  }
  while (i < rows) {
    result.push({ kind: "del", text: a[i] });
    i += 1;
  }
  while (j < cols) {
    result.push({ kind: "add", text: b[j] });
    j += 1;
  }
  return result;
}

export class InboxController {
  allItems = $state<InboxDraftItem[]>([]);
  filter = $state<InboxStatusFilter>("pending");
  selectedId = $state("");
  editorBody = $state("");
  dismissReason = $state("");
  compareOpen = $state(false);
  busy = $state(false);

  private loadGeneration = 0;
  private nextBusyOperation = 0;
  private readonly activeBusyOperations = new Set<number>();

  readonly items = $derived(
    this.filter === "pending"
      ? this.allItems.filter((item) => item.status === "pending_review")
      : this.filter === "resolved"
        ? this.allItems.filter((item) => item.status !== "pending_review")
        : this.allItems,
  );

  readonly pendingCount = $derived(
    this.allItems.filter((item) => item.status === "pending_review").length,
  );

  readonly resolvedCount = $derived(
    this.allItems.filter((item) => item.status !== "pending_review").length,
  );

  readonly selectedItem = $derived(
    this.items.find((item) => item.draftId === this.selectedId) ?? null,
  );

  readonly liveEditDistance = $derived(
    this.selectedItem
      ? computeNormalizedEditDistance(this.selectedItem.body, this.editorBody)
      : 0,
  );

  readonly projectedFollowupKind = $derived<"accepted" | "manual_edit">(
    this.liveEditDistance <= 0.1 ? "accepted" : "manual_edit",
  );

  readonly isModifiedFromOriginal = $derived(
    this.selectedItem ? this.editorBody !== this.selectedItem.body : false,
  );

  readonly diffLines = $derived(
    this.selectedItem && this.compareOpen
      ? computeLineDiff(this.selectedItem.body, this.editorBody)
      : [],
  );

  constructor(
    private readonly notify: (message: string) => void,
    private readonly workspace: () => string,
    private readonly onFollowupRecorded?: () => void,
  ) {}

  reset = (): void => {
    this.loadGeneration += 1;
    this.activeBusyOperations.clear();
    this.busy = false;
    this.allItems = [];
    this.selectedId = "";
    this.editorBody = "";
    this.dismissReason = "";
    this.compareOpen = false;
  };

  load = async (preserveDirtyEditor = false): Promise<void> => {
    const generation = ++this.loadGeneration;
    const workspace = this.workspace();
    if (!workspace) {
      this.allItems = [];
      this.selectedId = "";
      this.editorBody = "";
      return;
    }
    const previousSelected = this.selectedItem;
    const prevSelectedId = previousSelected?.draftId ?? "";
    const prevBaseBody = previousSelected ? (previousSelected.finalBody ?? previousSelected.body) : "";
    const prevBaseDismiss = previousSelected?.dismissReason ?? "";

    const fetched = await invoke<InboxDraftItem[]>("inbox_list", {
      statusFilter: "all",
      expectedWorkspace: workspace,
    });
    if (generation !== this.loadGeneration) return;
    const keepBody =
      preserveDirtyEditor &&
      prevSelectedId !== "" &&
      this.selectedId === prevSelectedId &&
      this.editorBody !== prevBaseBody;
    const keepDismiss =
      preserveDirtyEditor &&
      prevSelectedId !== "" &&
      this.selectedId === prevSelectedId &&
      this.dismissReason !== prevBaseDismiss;
    this.allItems = fetched;
    this.syncSelection(keepBody, keepDismiss);
  };

  refresh = async (): Promise<void> => {
    const operation = this.beginBusy();
    try {
      await this.load(false);
    } catch (error) {
      if (this.isBusyOperation(operation)) {
        this.notify(`草稿收件箱加载失败：${error}`);
      }
    } finally {
      this.endBusy(operation);
    }
  };

  refreshQuiet = async (): Promise<void> => {
    if (!this.workspace()) return;
    try {
      await this.load(true);
    } catch {
      /* background polling stays silent */
    }
  };

  setFilter = (next: InboxStatusFilter): void => {
    this.filter = next;
    this.syncSelection(false);
  };

  select = (draftId: string): void => {
    const target = this.allItems.find((item) => item.draftId === draftId);
    if (!target) return;
    this.selectedId = target.draftId;
    this.editorBody = target.finalBody ?? target.body;
    this.dismissReason = target.dismissReason ?? "";
    this.compareOpen = false;
  };

  restoreOriginal = (): void => {
    if (!this.selectedItem) return;
    this.editorBody = this.selectedItem.body;
  };

  copyEditorText = async (): Promise<boolean> => {
    const text = this.editorBody;
    if (!text) return false;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {
      /* ignore clipboard denial in restricted webview contexts */
    }
    return false;
  };

  acceptSelected = async (copyToClipboard = true): Promise<void> => {
    const current = this.selectedItem;
    if (!current) return;
    const operation = this.beginBusy();
    try {
      const workspace = this.workspace();
      const bodyToSave = this.editorBody;
      const response = await invoke<InboxResolveResponse>("inbox_resolve", {
        draftId: current.draftId,
        action: "accept",
        editedBody: bodyToSave,
        reason: null,
        expectedWorkspace: workspace || null,
      });
      if (!this.isBusyOperation(operation)) return;
      const copied = copyToClipboard ? await this.copyEditorText() : false;
      this.notify(copied ? `${response.summary}（已复制到剪贴板）` : response.summary);
      await this.load(false);
      this.onFollowupRecorded?.();
    } catch (error) {
      if (this.isBusyOperation(operation)) {
        this.notify(`采纳草稿失败：${error}`);
      }
    } finally {
      this.endBusy(operation);
    }
  };

  dismissSelected = async (presetReason?: string): Promise<void> => {
    const current = this.selectedItem;
    if (!current) return;
    const operation = this.beginBusy();
    try {
      const workspace = this.workspace();
      const reason = (presetReason ?? this.dismissReason).trim() || null;
      const response = await invoke<InboxResolveResponse>("inbox_resolve", {
        draftId: current.draftId,
        action: "dismiss",
        editedBody: null,
        reason,
        expectedWorkspace: workspace || null,
      });
      if (!this.isBusyOperation(operation)) return;
      this.notify(response.summary);
      await this.load(false);
      this.onFollowupRecorded?.();
    } catch (error) {
      if (this.isBusyOperation(operation)) {
        this.notify(`忽略草稿失败：${error}`);
      }
    } finally {
      this.endBusy(operation);
    }
  };

  formatTimestamp = (epochMs: number): string => {
    if (!epochMs) return "";
    return new Date(epochMs).toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  };

  private syncSelection(keepCurrentEditorText: boolean, keepCurrentDismissReason = false): void {
    const visible = this.items;
    if (visible.length === 0) {
      this.selectedId = "";
      this.editorBody = "";
      this.dismissReason = "";
      this.compareOpen = false;
      return;
    }
    const existing = visible.find((item) => item.draftId === this.selectedId);
    const chosen = existing ?? visible[0];
    const switched = chosen.draftId !== this.selectedId;
    this.selectedId = chosen.draftId;
    if (switched || !keepCurrentEditorText) {
      this.editorBody = chosen.finalBody ?? chosen.body;
    }
    if (switched || !keepCurrentDismissReason) {
      this.dismissReason = chosen.dismissReason ?? "";
    }
    if (switched) this.compareOpen = false;
  }

  private beginBusy(): number {
    const operation = ++this.nextBusyOperation;
    this.activeBusyOperations.add(operation);
    this.busy = true;
    return operation;
  }

  private isBusyOperation(operation: number): boolean {
    return this.activeBusyOperations.has(operation);
  }

  private endBusy(operation: number): void {
    this.activeBusyOperations.delete(operation);
    this.busy = this.activeBusyOperations.size > 0;
  }
}
