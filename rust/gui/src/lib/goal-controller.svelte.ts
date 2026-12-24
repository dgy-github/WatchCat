import {
  appServerRequest,
  type ProtocolGoalView,
  type ProtocolGoalWakePolicy,
} from "./app-server-client";
import type { ThreadController } from "./thread-controller.svelte";

export type PatrolGoalDraftInput = {
  objective: string;
  maxGoalRounds: number;
  wakePolicy: ProtocolGoalWakePolicy;
  maxRoundsPerDay: number | null;
  armImmediately: boolean;
};

export class GoalController {
  view = $state<ProtocolGoalView | null>(null);
  menuOpen = $state(false);
  loading = $state(false);
  private generation = 0;

  constructor(private readonly thread: ThreadController) {}

  get remainingRounds(): number {
    return this.view ? Math.max(0, this.view.goal.maxGoalRounds - this.view.goal.roundsStarted) : 0;
  }

  get statusLabel(): string {
    if (!this.view) return "";
    const phase = { active: "进行中", paused: "已暂停", blocked: "已阻塞", complete: "已完成" }[this.view.goal.phase];
    const wake = this.view.goal.wakePolicy;
    const wakeTag =
      wake?.mode === "schedule"
        ? ` · 定时(${wake.cronOrWindow})`
        : wake?.mode === "eventWatch"
          ? ` · 监听(${wake.source})`
          : "";
    return `${phase}${wakeTag} · ${this.view.goal.roundsStarted}/${this.view.goal.maxGoalRounds}`;
  }

  clear = (): void => {
    this.generation += 1;
    this.view = null;
    this.menuOpen = false;
    this.loading = false;
  };

  private readWithNewThreadRetry = async (threadId: string): Promise<ProtocolGoalView | null> => {
    try {
      return await appServerRequest<ProtocolGoalView | null>({ method: "goalRead", params: { threadId } });
    } catch (error) {
      // A newly-created thread can become visible to Svelte one microtask before
      // the durable app-server snapshot is readable. Retry that narrow race once;
      // unrelated Goal/store failures must still reach the visible error path.
      if (!String(error).includes(`${threadId} was not found`)) throw error;
      await new Promise((resolve) => window.setTimeout(resolve, 120));
      return appServerRequest<ProtocolGoalView | null>({ method: "goalRead", params: { threadId } });
    }
  };

  refresh = async (threadId = this.thread.currentId): Promise<void> => {
    if (!threadId) { this.clear(); return; }
    const generation = ++this.generation;
    this.loading = true;
    try {
      const view = await this.readWithNewThreadRetry(threadId);
      if (generation === this.generation && threadId === this.thread.currentId) this.view = view;
    } catch (error) {
      if (generation === this.generation && threadId === this.thread.currentId) {
        this.thread.messages.push({ role: "note", text: `读取长期目标失败：${error}` });
      }
    } finally {
      if (generation === this.generation) this.loading = false;
    }
  };

  pause = async (): Promise<void> => this.transition("goalPause", false);

  resume = async (): Promise<void> => {
    if (!this.view) return;
    const wake = this.view.goal.wakePolicy;
    const isBackground = wake?.mode === "schedule" || wake?.mode === "eventWatch";
    const promptText = isBackground
      ? `布防后台巡检目标将允许按唤醒策略自动执行无人值守巡检（剩余总配额 ${this.remainingRounds} 轮${this.view.goal.maxRoundsPerDay ? `，每日上限 ${this.view.goal.maxRoundsPerDay} 轮` : ""}），可能产生模型费用，产出的草稿会进入收件箱待您确认。是否继续？`
      : `继续长期目标将允许在当前模型商上自动执行后续轮次，最多还可执行 ${this.remainingRounds} 轮，可能产生模型费用。是否继续？`;
    const confirmed = window.confirm(promptText);
    if (!confirmed) return;
    await this.transition("goalResume", true);
  };

  configureWake = async (
    wakePolicy: ProtocolGoalWakePolicy,
    maxRoundsPerDay: number | null,
  ): Promise<boolean> => {
    const current = this.view;
    const threadId = this.thread.currentId;
    if (!current || !threadId || this.loading) return false;
    this.loading = true;
    try {
      const updated = await appServerRequest<ProtocolGoalView>({
        method: "goalConfigureWake",
        params: {
          threadId,
          goal: { id: current.goal.id, revision: current.goal.revision },
          wakePolicy,
          maxRoundsPerDay: maxRoundsPerDay && maxRoundsPerDay > 0 ? maxRoundsPerDay : null,
        },
      });
      if (threadId === this.thread.currentId) {
        this.view = updated;
        this.thread.messages.push({
          role: "note",
          text: "已更新目标唤醒策略与配额（版本已递增，点击“布防 / 继续”后生效）。",
        });
      }
      return true;
    } catch (error) {
      if (threadId === this.thread.currentId) {
        this.thread.messages.push({ role: "note", text: `配置唤醒策略失败：${error}` });
        await this.refresh(threadId);
      }
      return false;
    } finally {
      this.loading = false;
    }
  };

  savePatrolGoal = async (draft: PatrolGoalDraftInput): Promise<boolean> => {
    const threadId = this.thread.currentId;
    if (!threadId) {
      this.thread.messages.push({
        role: "note",
        text: "请先创建或打开一个会话，再配置当前会话的后台巡检目标。",
      });
      return false;
    }
    const cleanObjective = draft.objective.trim();
    if (!cleanObjective) {
      this.thread.messages.push({ role: "note", text: "巡检目标描述不能为空。" });
      return false;
    }
    if (this.loading) return false;

    const maxRounds = Math.max(1, Math.floor(draft.maxGoalRounds || 20));
    const maxPerDay =
      draft.maxRoundsPerDay && draft.maxRoundsPerDay > 0
        ? Math.floor(draft.maxRoundsPerDay)
        : null;

    this.loading = true;
    try {
      let baseView = this.view;
      if (!baseView || baseView.goal.phase === "complete") {
        baseView = await appServerRequest<ProtocolGoalView>({
          method: "goalCreate",
          params: {
            threadId,
            objective: cleanObjective,
            maxGoalRounds: maxRounds,
          },
        });
      } else if (
        baseView.goal.objective !== cleanObjective ||
        baseView.goal.maxGoalRounds !== maxRounds
      ) {
        baseView = await appServerRequest<ProtocolGoalView>({
          method: "goalEdit",
          params: {
            threadId,
            goal: { id: baseView.goal.id, revision: baseView.goal.revision },
            objective: cleanObjective,
            maxGoalRounds: maxRounds,
          },
        });
      }

      const configured = await appServerRequest<ProtocolGoalView>({
        method: "goalConfigureWake",
        params: {
          threadId,
          goal: { id: baseView.goal.id, revision: baseView.goal.revision },
          wakePolicy: draft.wakePolicy,
          maxRoundsPerDay: maxPerDay,
        },
      });
      if (threadId === this.thread.currentId) {
        this.view = configured;
      }
    } catch (error) {
      if (threadId === this.thread.currentId) {
        this.thread.messages.push({ role: "note", text: `保存巡检目标失败：${error}` });
        await this.refresh(threadId);
      }
      return false;
    } finally {
      this.loading = false;
    }

    if (draft.armImmediately && threadId === this.thread.currentId) {
      await this.resume();
    } else if (threadId === this.thread.currentId) {
      this.thread.messages.push({
        role: "note",
        text: "巡检目标与唤醒策略已保存（当前处于未布防状态，点击“布防并启动”即可开启自动唤醒）。",
      });
    }
    return true;
  };

  clearGoal = async (): Promise<void> => {
    const current = this.view;
    const threadId = this.thread.currentId;
    if (!current || !threadId || this.loading) return;
    this.loading = true;
    try {
      await appServerRequest<ProtocolGoalView | null>({
        method: "goalClear",
        params: {
          threadId,
          goal: { id: current.goal.id, revision: current.goal.revision },
        },
      });
      if (threadId === this.thread.currentId) {
        this.view = null;
        this.thread.messages.push({ role: "note", text: "已清除当前会话的长期目标。" });
      }
    } catch (error) {
      if (threadId === this.thread.currentId) {
        this.thread.messages.push({ role: "note", text: `清除长期目标失败：${error}` });
        await this.refresh(threadId);
      }
    } finally {
      this.loading = false;
    }
  };

  private transition = async (method: "goalPause" | "goalResume", arm: boolean): Promise<void> => {
    const current = this.view;
    const threadId = this.thread.currentId;
    if (!current || !threadId || this.loading) return;
    this.loading = true;
    this.menuOpen = false;
    try {
      const next = await appServerRequest<ProtocolGoalView>({
        method,
        params: {
          threadId,
          goal: { id: current.goal.id, revision: current.goal.revision },
        },
      });
      if (threadId === this.thread.currentId) {
        this.view = next;
        const isBackground =
          next.goal.wakePolicy?.mode === "schedule" || next.goal.wakePolicy?.mode === "eventWatch";
        this.thread.messages.push({
          role: "note",
          text: arm
            ? isBackground
              ? "后台巡检目标已布防；到达定时窗口或匹配外部事件时将自动执行单轮巡检，草稿将暂存至收件箱。"
              : "长期目标已继续；自动续轮仍受轮数、取消、权限和费用边界限制。"
            : "长期目标已暂停，不会继续自动执行。",
        });
      }
    } catch (error) {
      if (threadId === this.thread.currentId) {
        this.thread.messages.push({ role: "note", text: `更新长期目标失败：${error}` });
        await this.refresh(threadId);
      }
    } finally {
      this.loading = false;
    }
  };
}
