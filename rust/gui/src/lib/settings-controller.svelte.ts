import { invoke } from "@tauri-apps/api/core";
import { appServerRequest } from "./app-server-client";
import type { PluginController } from "./plugin-controller.svelte";

const MODEL_REFRESH_INTERVAL_MS = 60 * 60 * 1000;
const MODEL_REFRESH_STALE_MS = 10 * 60 * 1000;

export type AgentMailSettings = {
  enabled: boolean;
  preset: "qq" | "163" | "gmail" | "agently_cli" | "custom";
  imap_host: string;
  imap_port: number;
  smtp_host: string;
  smtp_port: number;
  username: string;
  password_env: string;
  allowed_senders: string[];
  require_spf_dkim: boolean;
  poll_interval_secs: number;
  digest_schedule: string;
  max_attachment_mb: number;
  allow_third_party_send: boolean;
};

export type BrowserSettings = {
  enabled: boolean;
  cdp_url: string;
  profile_dir: string | null;
  downloads_dir: string | null;
  allowed_domains: string[];
  denied_domains: string[];
  sensitive_url_patterns: string[];
  action_timeout_ms: number;
};

export type ComputerSettings = {
  enabled: boolean;
  evidence_dir: string | null;
  allowed_processes: string[];
  blocked_processes: string[];
  blocked_title_patterns: string[];
  physical_preempt_ms: number;
  action_timeout_ms: number;
  require_approval: boolean;
};

export type FeishuSettings = {
  enabled: boolean;
  allowed_open_ids: string[];
  allow_group_mentions: boolean;
  send_screenshots: boolean;
  cli_bin: string;
};

export type Settings = {
  model: string; base_url: string; vl_model: string; vl_base_url: string; sandbox_mode: string;
  approval_policy: string; reasoning_effort: string; max_iterations: number; max_tool_calls: number;
  orchestrator_workers: number; orchestrator_high_workers: number; orchestrator_verify_retries: number;
  orchestrator_max_depth: number; orchestrator_max_subtasks: number;
  feedback_memory: "off" | "shadow" | "on"; feedback_routing: "off" | "shadow" | "on";
  jev_mode: "off" | "shadow" | "enforce";
  context_edit_enabled: boolean; context_edit_max_chars: number; context_edit_keep_recent_messages: number;
  context_edit_max_tool_result_chars: number; price_in: number; price_out: number; price_currency: "CNY" | "USD";
  alibaba_attachment_parser_enabled: boolean;
  api_key_masked: string; has_api_key: boolean; vl_api_key_masked: string; has_vl_api_key: boolean;
  deepseek_api_key_masked: string; has_deepseek_api_key: boolean;
  yunmo_api_key_masked: string; has_yunmo_api_key: boolean;
  dashscope_token_plan_key_masked: string; has_dashscope_token_plan_key: boolean;
  dashscope_workspace_key_masked: string; has_dashscope_workspace_key: boolean;
  available_models: string[]; sandbox_modes: string[]; approval_policies: string[];
  agent_mail: AgentMailSettings;
  browser: BrowserSettings;
  computer: ComputerSettings;
  feishu: FeishuSettings;
};
export type ConfigLocation = { config_path: string; config_dir: string };
export type CatalogModel = {
  provider_id: string; model_id: string; display_name: string; base_url: string; price_in: number; price_out: number;
  price_currency: "CNY" | "USD"; price_source: "official_direct" | "aggregator"; pricing_note: string | null;
  source_url: string; updated_at: string; context_length?: number | null; direct_available: boolean;
};
export type CatalogProvider = { id: string; name: string; models: CatalogModel[] };
export type ModelCatalogResponse = { providers: CatalogProvider[]; stale: boolean };

export class SettingsController {
  settings = $state<Settings | null>(null);
  configLocation = $state<ConfigLocation | null>(null);
  apiKeyInput = $state("");
  deepseekApiKeyInput = $state("");
  yunmoApiKeyInput = $state("");
  vlApiKeyInput = $state("");
  dashscopeTokenPlanKeyInput = $state("");
  dashscopeWorkspaceKeyInput = $state("");
  saving = $state(false);
  catalog = $state<ModelCatalogResponse | null>(null);
  catalogRefreshing = $state(false);
  yunmoRefreshing = $state(false);
  presetSaving = $state("");

  constructor(
    private readonly plugins: PluginController,
    private readonly notify: (message: string) => void,
    private readonly modelApplied: (model: string, models: string[]) => void,
    private readonly priceApplied: (priceIn: number, priceOut: number, currency: "CNY" | "USD") => void,
  ) {}

  get officialProviders(): CatalogProvider[] {
    return this.catalog?.providers.filter((provider) => !["openrouter", "yunmo"].includes(provider.id)) ?? [];
  }

  get openRouterProvider(): CatalogProvider | null {
    return this.catalog?.providers.find((provider) => provider.id === "openrouter") ?? null;
  }

  get yunmoProvider(): CatalogProvider | null {
    return this.catalog?.providers.find((provider) => provider.id === "yunmo") ?? null;
  }

  open = async (): Promise<void> => {
    try {
      const settings = await appServerRequest<Settings>({ method: "settingsRead" });
      this.settings = settings;
      this.apiKeyInput = "";
      this.deepseekApiKeyInput = "";
      this.yunmoApiKeyInput = "";
      this.vlApiKeyInput = "";
      this.dashscopeTokenPlanKeyInput = "";
      this.dashscopeWorkspaceKeyInput = "";
      const [locationResult, catalogResult, pluginResult] = await Promise.allSettled([
        invoke<ConfigLocation>("get_config_location"),
        appServerRequest<ModelCatalogResponse>({ method: "modelCatalogRead" }),
        this.plugins.load(),
      ]);
      this.configLocation = locationResult.status === "fulfilled" ? locationResult.value : null;
      this.catalog = catalogResult.status === "fulfilled" ? catalogResult.value : null;
      const unavailable: string[] = [];
      if (locationResult.status === "rejected") unavailable.push("配置路径");
      if (catalogResult.status === "rejected") unavailable.push("模型目录");
      if (pluginResult.status === "rejected") unavailable.push("插件信息");
      if (unavailable.length) this.notify(`${unavailable.join("、")}暂时不可用，其他设置仍可正常修改`);
      if (settings.has_yunmo_api_key) await this.refreshYunmo(false);
      await this.refreshOfficial(false);
    } catch (error) { this.notify(`设置加载失败：${error}`); }
  };

  refreshOpenRouter = async (): Promise<void> => {
    this.catalogRefreshing = true;
    try { this.catalog = await invoke<ModelCatalogResponse>("refresh_openrouter_models"); }
    catch (error) { this.notify(`OpenRouter 模型目录刷新失败：${error}`); }
    finally { this.catalogRefreshing = false; }
  };

  refreshOfficial = async (notifyError = true): Promise<void> => {
    try {
      this.catalog = await invoke<ModelCatalogResponse>("refresh_official_models");
      const settings = this.settings ?? await appServerRequest<Settings>({ method: "settingsRead" });
      this.settings = settings;
      if (settings.available_models.length > 0) this.modelApplied(settings.model, settings.available_models);
    } catch (error) {
      if (notifyError) this.notify(`官方模型目录刷新失败：${error}`);
    }
  };

  refreshYunmo = async (notifyError = true): Promise<void> => {
    this.yunmoRefreshing = true;
    try {
      const catalog = await invoke<ModelCatalogResponse>("refresh_yunmo_models");
      this.catalog = catalog;
      const models = catalog.providers.find((provider) => provider.id === "yunmo")?.models.map((model) => model.model_id) ?? [];
      if (this.settings?.base_url.includes("api.yunmo-ai.com") && models.length > 0) {
        this.settings.available_models = models;
        this.modelApplied(this.settings.model, models);
      }
    }
    catch (error) { if (notifyError) this.notify(`云末模型目录刷新失败：${error}`); }
    finally { this.yunmoRefreshing = false; }
  };

  private lastModelRefresh = 0;
  private modelRefreshArmed = false;

  /** Keep the runtime model list in step with the providers' `/models`:
   *  hourly, and when the window regains focus with a stale list. */
  private armModelRefresh(): void {
    if (this.modelRefreshArmed || typeof window === "undefined") return;
    this.modelRefreshArmed = true;
    setInterval(() => void this.refreshRuntimeModels(), MODEL_REFRESH_INTERVAL_MS);
    window.addEventListener("focus", () => {
      if (Date.now() - this.lastModelRefresh > MODEL_REFRESH_STALE_MS) void this.refreshRuntimeModels();
    });
  }

  refreshRuntimeModels = async (): Promise<void> => {
    this.armModelRefresh();
    this.lastModelRefresh = Date.now();
    try {
      await this.refreshOfficial(false);
      const settings = await appServerRequest<Settings>({ method: "settingsRead" });
      if (settings.has_yunmo_api_key && settings.base_url.includes("api.yunmo-ai.com")) {
        const catalog = await invoke<ModelCatalogResponse>("refresh_yunmo_models");
        const models = catalog.providers.find((provider) => provider.id === "yunmo")?.models.map((model) => model.model_id) ?? [];
        if (models.length > 0) this.modelApplied(settings.model, models);
        return;
      }
      if (settings.available_models.length > 0) this.modelApplied(settings.model, settings.available_models);
    } catch { /* Startup keeps the persisted list when the remote catalog is unavailable. */ }
  };

  applyPreset = async (provider: CatalogProvider, model: CatalogModel): Promise<void> => {
    if (!this.settings) return;
    this.presetSaving = `${provider.id}/${model.model_id}`;
    try {
      const selected = await appServerRequest<CatalogModel>({ method: "modelPresetApply", params: { providerId: provider.id, modelId: model.model_id } });
      this.settings.model = selected.model_id;
      this.settings.base_url = selected.base_url;
      this.settings.price_in = selected.price_in;
      this.settings.price_out = selected.price_out;
      this.settings.price_currency = selected.price_currency;
      const refreshed = await appServerRequest<Settings>({ method: "settingsRead" });
      this.settings.available_models = refreshed.available_models;
      this.modelApplied(selected.model_id, this.settings.available_models);
      this.priceApplied(selected.price_in, selected.price_out, selected.price_currency);
    } catch (error) { this.notify(`应用模型预设失败：${error}`); }
    finally { this.presetSaving = ""; }
  };

  currentPriceSourceName = (): string => {
    if (!this.settings) return "";
    const current = this.catalog?.providers.flatMap((provider) => provider.models)
      .find((model) => model.model_id === this.settings?.model && model.base_url === this.settings?.base_url);
    return current ? (current.price_source === "official_direct" ? "厂商官方直连价" : "OpenRouter 聚合渠道价") : "手动设置的价格，程序无法验证其是否为厂商官方价";
  };

  openPriceSource = (url: string): void => {
    invoke("open_url", { url }).catch((error) => this.notify(`打开价格来源失败：${error}`));
  };

  openConfigFile = async (): Promise<void> => this.openConfig("open_config_file", "打开配置失败");
  openConfigDir = async (): Promise<void> => this.openConfig("open_config_dir", "打开配置文件夹失败");

  save = async (): Promise<void> => {
    if (!this.settings) return;
    this.saving = true;
    const settings = this.settings;
    const updates: Record<string, string> = {
      model: settings.model, base_url: settings.base_url, vl_model: settings.vl_model, vl_base_url: settings.vl_base_url,
      sandbox_mode: settings.sandbox_mode, approval_policy: settings.approval_policy, reasoning_effort: settings.reasoning_effort,
      max_iterations: String(settings.max_iterations), max_tool_calls: String(settings.max_tool_calls),
      orchestrator_workers: String(settings.orchestrator_workers), orchestrator_high_workers: String(settings.orchestrator_high_workers),
      orchestrator_verify_retries: String(settings.orchestrator_verify_retries), orchestrator_max_depth: String(settings.orchestrator_max_depth),
      orchestrator_max_subtasks: String(settings.orchestrator_max_subtasks),
      feedback_memory: settings.feedback_memory || "shadow",
      feedback_routing: settings.feedback_routing || "shadow",
      jev_mode: settings.jev_mode || "off",
      context_edit_enabled: String(settings.context_edit_enabled), context_edit_max_chars: String(settings.context_edit_max_chars),
      context_edit_keep_recent_messages: String(settings.context_edit_keep_recent_messages),
      context_edit_max_tool_result_chars: String(settings.context_edit_max_tool_result_chars),
      alibaba_attachment_parser_enabled: String(settings.alibaba_attachment_parser_enabled),
      price_in: String(settings.price_in), price_out: String(settings.price_out), price_currency: settings.price_currency,
    };
    const joinCsv = (items: string[] | undefined): string =>
      (items ?? []).map((item) => item.trim()).filter(Boolean).join(", ");
    const mail = settings.agent_mail;
    if (mail) {
      updates["agent_mail.enabled"] = String(Boolean(mail.enabled));
      updates["agent_mail.preset"] = (mail.preset || "qq").trim();
      updates["agent_mail.imap_host"] = (mail.imap_host || "").trim();
      updates["agent_mail.imap_port"] = String(Number(mail.imap_port) || 993);
      updates["agent_mail.smtp_host"] = (mail.smtp_host || "").trim();
      updates["agent_mail.smtp_port"] = String(Number(mail.smtp_port) || 465);
      updates["agent_mail.username"] = (mail.username || "").trim();
      updates["agent_mail.password_env"] = (mail.password_env || "WCX_MAIL_PASS").trim();
      updates["agent_mail.allowed_senders"] = joinCsv(mail.allowed_senders);
      updates["agent_mail.require_spf_dkim"] = String(Boolean(mail.require_spf_dkim));
      updates["agent_mail.poll_interval_secs"] = String(Number(mail.poll_interval_secs) || 30);
      updates["agent_mail.digest_schedule"] = (mail.digest_schedule || "workday_morning").trim();
      updates["agent_mail.max_attachment_mb"] = String(Number(mail.max_attachment_mb) || 10);
      updates["agent_mail.allow_third_party_send"] = String(Boolean(mail.allow_third_party_send));
    }
    const browser = settings.browser;
    if (browser) {
      updates["browser.enabled"] = String(Boolean(browser.enabled));
      updates["browser.cdp_url"] = (browser.cdp_url || "http://127.0.0.1:9222").trim();
      updates["browser.profile_dir"] = (browser.profile_dir ?? "").trim();
      updates["browser.downloads_dir"] = (browser.downloads_dir ?? "").trim();
      updates["browser.allowed_domains"] = joinCsv(browser.allowed_domains);
      updates["browser.denied_domains"] = joinCsv(browser.denied_domains);
      updates["browser.sensitive_url_patterns"] = joinCsv(browser.sensitive_url_patterns);
      updates["browser.action_timeout_ms"] = String(Number(browser.action_timeout_ms) || 15000);
    }
    const computer = settings.computer;
    if (computer) {
      updates["computer.enabled"] = String(Boolean(computer.enabled));
      updates["computer.evidence_dir"] = (computer.evidence_dir ?? "").trim();
      updates["computer.allowed_processes"] = joinCsv(computer.allowed_processes);
      updates["computer.blocked_processes"] = joinCsv(computer.blocked_processes);
      updates["computer.blocked_title_patterns"] = joinCsv(computer.blocked_title_patterns);
      updates["computer.physical_preempt_ms"] = String(Number(computer.physical_preempt_ms) || 2000);
      updates["computer.action_timeout_ms"] = String(Number(computer.action_timeout_ms) || 15000);
      updates["computer.require_approval"] = String(Boolean(computer.require_approval));
    }
    const feishu = settings.feishu;
    if (feishu) {
      updates["feishu.enabled"] = String(Boolean(feishu.enabled));
      updates["feishu.allowed_open_ids"] = joinCsv(feishu.allowed_open_ids);
      updates["feishu.allow_group_mentions"] = String(Boolean(feishu.allow_group_mentions));
      updates["feishu.send_screenshots"] = String(Boolean(feishu.send_screenshots));
      updates["feishu.cli_bin"] = (feishu.cli_bin ?? "").trim();
    }
    if (this.apiKeyInput.trim()) updates.api_key = this.apiKeyInput.trim();
    if (this.deepseekApiKeyInput.trim()) updates.deepseek_api_key = this.deepseekApiKeyInput.trim();
    if (this.yunmoApiKeyInput.trim()) updates.yunmo_api_key = this.yunmoApiKeyInput.trim();
    if (this.vlApiKeyInput.trim()) updates.vl_api_key = this.vlApiKeyInput.trim();
    if (this.dashscopeTokenPlanKeyInput.trim()) updates.dashscope_token_plan_key = this.dashscopeTokenPlanKeyInput.trim();
    if (this.dashscopeWorkspaceKeyInput.trim()) updates.dashscope_workspace_key = this.dashscopeWorkspaceKeyInput.trim();
    try {
      await appServerRequest({ method: "settingsUpdate", params: { updates } });
      this.priceApplied(Number(settings.price_in), Number(settings.price_out), settings.price_currency);
      this.settings = null;
      this.apiKeyInput = "";
      this.deepseekApiKeyInput = "";
      this.yunmoApiKeyInput = "";
      this.vlApiKeyInput = "";
      this.dashscopeTokenPlanKeyInput = "";
      this.dashscopeWorkspaceKeyInput = "";
    } catch (error) { this.notify(`保存设置失败：${error}`); }
    finally { this.saving = false; }
  };

  private openConfig = async (command: string, errorLabel: string): Promise<void> => {
    try { await invoke(command); this.configLocation = await invoke<ConfigLocation>("get_config_location"); }
    catch (error) { this.notify(`${errorLabel}：${error}`); }
  };
}
