<script lang="ts">
  import type {
    AgentMailSettings,
    BrowserSettings,
    ComputerSettings,
    FeishuSettings,
  } from "../lib/settings-controller.svelte";

  let {
    agentMail = $bindable(),
    browser = $bindable(),
    computer = $bindable(),
    feishu = $bindable(),
  }: {
    agentMail: AgentMailSettings;
    browser: BrowserSettings;
    computer: ComputerSettings;
    feishu: FeishuSettings;
  } = $props();

  const PRESET_ENDPOINTS: Record<
    Exclude<AgentMailSettings["preset"], "custom" | "agently_cli">,
    { imap_host: string; imap_port: number; smtp_host: string; smtp_port: number }
  > = {
    qq: { imap_host: "imap.qq.com", imap_port: 993, smtp_host: "smtp.qq.com", smtp_port: 465 },
    "163": { imap_host: "imap.163.com", imap_port: 993, smtp_host: "smtp.163.com", smtp_port: 465 },
    gmail: { imap_host: "imap.gmail.com", imap_port: 993, smtp_host: "smtp.gmail.com", smtp_port: 465 },
  };

  const isAgentlyCli = $derived(agentMail.preset === "agently_cli");

  const toCsv = (items: string[]): string => items.join(", ");
  const fromCsv = (raw: string): string[] =>
    raw
      .split(/[,\n\r]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  let touched = $state<Record<string, boolean>>({});
  const markTouched = (field: string) => {
    touched = { ...touched, [field]: true };
  };
  const clearTouched = (field: string) => {
    if (touched[field]) {
      const next = { ...touched };
      delete next[field];
      touched = next;
    }
  };

  const isLoopbackHttpUrl = (raw: string): boolean => {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) return false;
    try {
      const host = new URL(trimmed).hostname.replace(/^\[|\]$/g, "").toLowerCase();
      return host === "127.0.0.1" || host === "localhost" || host === "::1";
    } catch {
      return false;
    }
  };

  const mailSendersError = $derived(
    touched.allowed_senders && agentMail.enabled && agentMail.allowed_senders.length === 0
      ? "启用 Agent Mail 时至少需要填写一个发件人邮箱。"
      : "",
  );
  const mailUserError = $derived(
    touched.mail_username && agentMail.enabled && !agentMail.username.trim()
      ? "启用 Agent Mail 时必须填写代理邮箱地址。"
      : "",
  );
  const feishuOpenIdsError = $derived(
    touched.feishu_open_ids && feishu.enabled && feishu.allowed_open_ids.length === 0
      ? "启用飞书通道时至少需要填写一个允许的用户 open_id。"
      : "",
  );
  const cdpUrlError = $derived(
    touched.cdp_url && (browser.enabled || browser.cdp_url.trim()) && !isLoopbackHttpUrl(browser.cdp_url)
      ? "CDP 地址仅限本机回环地址（http://127.0.0.1、localhost 或 [::1]）。"
      : "",
  );

  const handlePresetChange = (value: AgentMailSettings["preset"]) => {
    agentMail.preset = value;
    if (value !== "custom" && value !== "agently_cli") {
      const ep = PRESET_ENDPOINTS[value];
      agentMail.imap_host = ep.imap_host;
      agentMail.imap_port = ep.imap_port;
      agentMail.smtp_host = ep.smtp_host;
      agentMail.smtp_port = ep.smtp_port;
    }
  };
</script>

<section class="settings-page" aria-labelledby="automation-heading">
  <div class="settings-page-head">
    <h3 id="automation-heading">远程与操控</h3>
    <p>配置 Agent Mail 远程邮箱、飞书实时 IM 通道、受控浏览器（CDP）与桌面操控（Windows UIA）。默认均处于关闭状态。</p>
  </div>

  <!-- 1. Agent Mail -->
  <fieldset class="settings-card settings-fieldset">
    <legend class="settings-card-title">
      <strong>Agent Mail 远程邮箱指令</strong>
      <small>通过邮箱白名单与 SPF/DKIM 校验接收手机远程指令，授权码仅从环境变量读取</small>
    </legend>

    <div class="settings-row settings-switch-row">
      <label for="mail-enabled">
        <strong>启用 Agent Mail</strong>
        <small>需配置授权码环境变量及至少一个发件人白名单</small>
      </label>
      <input id="mail-enabled" name="agent_mail_enabled" type="checkbox" bind:checked={agentMail.enabled} />
    </div>

    <div class="settings-row">
      <label for="mail-preset">
        <strong>邮箱预设</strong>
        <small>选择常用服务商将自动填入 TLS 端口</small>
      </label>
      <select
        id="mail-preset"
        name="agent_mail_preset"
        value={agentMail.preset}
        onchange={(e) => handlePresetChange(e.currentTarget.value as AgentMailSettings["preset"])}
      >
        <option value="qq">QQ 邮箱 (imap.qq.com)</option>
        <option value="163">163 邮箱 (imap.163.com)</option>
        <option value="gmail">Gmail (imap.gmail.com)</option>
        <option value="agently_cli">QQ Agent Mail CLI (agently-cli OAuth)</option>
        <option value="custom">自定义</option>
      </select>
    </div>

    {#if isAgentlyCli}
      <div class="settings-row">
        <p class="field-hint">
          已选择 Agently CLI：通过本机 <code>agently-cli auth login</code> OAuth 鉴权收发，无需配置 IMAP/SMTP 主机或授权码环境变量。
        </p>
      </div>
    {/if}

    <div class="settings-row">
      <label for="mail-username">
        <strong>代理邮箱地址</strong>
        <small id="mail-username-hint">用于接收指令和发送汇报的专属邮箱</small>
      </label>
      <div class="field-stack">
        <input
          id="mail-username"
          name="agent_mail_username"
          type="email"
          autocomplete="username"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby={mailUserError ? "mail-username-hint mail-username-error" : "mail-username-hint"}
          aria-invalid={mailUserError ? "true" : undefined}
          placeholder={isAgentlyCli ? "direnjie@agent.qq.com" : "my-watchcat@qq.com"}
          bind:value={agentMail.username}
          oninput={() => clearTouched("mail_username")}
          onblur={() => markTouched("mail_username")}
        />
        {#if mailUserError}<span id="mail-username-error" class="field-error" role="alert">{mailUserError}</span>{/if}
      </div>
    </div>

    {#if !isAgentlyCli}
      <div class="settings-row">
        <label for="mail-pass-env">
          <strong>授权码环境变量名</strong>
          <small id="mail-pass-env-hint">配置文件不保存明文授权码</small>
        </label>
        <input
          id="mail-pass-env"
          name="agent_mail_password_env"
          type="text"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby="mail-pass-env-hint"
          placeholder="WCX_MAIL_PASS"
          bind:value={agentMail.password_env}
        />
      </div>
    {/if}

    <div class="settings-row">
      <label for="mail-senders">
        <strong>允许的发件人白名单</strong>
        <small id="mail-senders-hint">多个邮箱用逗号或换行分隔；名单外直接丢弃</small>
      </label>
      <div class="field-stack">
        <textarea
          id="mail-senders"
          name="agent_mail_allowed_senders"
          rows="2"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby={mailSendersError ? "mail-senders-hint mail-senders-error" : "mail-senders-hint"}
          aria-invalid={mailSendersError ? "true" : undefined}
          placeholder="owner@qq.com"
          value={toCsv(agentMail.allowed_senders)}
          oninput={(e) => {
            agentMail.allowed_senders = fromCsv(e.currentTarget.value);
            clearTouched("allowed_senders");
          }}
          onblur={() => markTouched("allowed_senders")}
        ></textarea>
        {#if mailSendersError}<span id="mail-senders-error" class="field-error" role="alert">{mailSendersError}</span>{/if}
      </div>
    </div>

    {#if !isAgentlyCli}
      <div class="settings-row">
        <label for="mail-imap-host">
          <strong>IMAP 主机 / 端口</strong>
          <small>收信 TLS 服务器与端口（默认 993）</small>
        </label>
        <div class="pair-inputs">
          <input id="mail-imap-host" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" bind:value={agentMail.imap_host} aria-label="IMAP 主机" />
          <input id="mail-imap-port" type="number" min="1" max="65535" inputmode="numeric" bind:value={agentMail.imap_port} aria-label="IMAP 端口" />
        </div>
      </div>

      <div class="settings-row">
        <label for="mail-smtp-host">
          <strong>SMTP 主机 / 端口</strong>
          <small>回邮 TLS 服务器与端口（默认 465）</small>
        </label>
        <div class="pair-inputs">
          <input id="mail-smtp-host" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" bind:value={agentMail.smtp_host} aria-label="SMTP 主机" />
          <input id="mail-smtp-port" type="number" min="1" max="65535" inputmode="numeric" bind:value={agentMail.smtp_port} aria-label="SMTP 端口" />
        </div>
      </div>
    {/if}

    <div class="settings-row">
      <label for="mail-poll">
        <strong>轮询间隔（秒）</strong>
        <small>5–86400 秒，默认 30 秒</small>
      </label>
      <input id="mail-poll" type="number" min="5" max="86400" inputmode="numeric" bind:value={agentMail.poll_interval_secs} />
    </div>

    {#if !isAgentlyCli}
      <div class="settings-row settings-switch-row">
        <label for="mail-spf">
          <strong>强制校验 SPF / DKIM</strong>
          <small>拒绝伪造发件人的邮件（建议保持开启）</small>
        </label>
        <input id="mail-spf" type="checkbox" bind:checked={agentMail.require_spf_dkim} />
      </div>
    {/if}

    <div class="settings-row settings-switch-row">
      <label for="mail-third-party">
        <strong>允许向第三方直接发信</strong>
        <small>默认关闭：仅允许向白名单主人回邮，外部发信转草稿审批</small>
      </label>
      <input id="mail-third-party" type="checkbox" bind:checked={agentMail.allow_third_party_send} />
    </div>
  </fieldset>

  <!-- 2. Feishu Real-Time IM -->
  <fieldset class="settings-card settings-fieldset">
    <legend class="settings-card-title">
      <strong>Feishu 飞书实时 IM 通道（lark-cli）</strong>
      <small>通过本地 lark-cli WebSocket 长连接实时收发指令，零公网端口，严格校验 open_id 白名单（区分大小写）</small>
    </legend>

    <div class="settings-row settings-switch-row">
      <label for="feishu-enabled">
        <strong>启用飞书实时通道</strong>
        <small>启用前需完成 lark-cli 应用配置并填写至少一个允许的用户 open_id</small>
      </label>
      <input id="feishu-enabled" name="feishu_enabled" type="checkbox" bind:checked={feishu.enabled} />
    </div>

    <div class="settings-row">
      <label for="feishu-open-ids">
        <strong>允许的用户 open_id 白名单</strong>
        <small id="feishu-open-ids-hint">多个 open_id 用逗号或换行分隔；区分大小写，名单外直接丢弃</small>
      </label>
      <div class="field-stack">
        <textarea
          id="feishu-open-ids"
          name="feishu_allowed_open_ids"
          rows="2"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby={feishuOpenIdsError ? "feishu-open-ids-hint feishu-open-ids-error" : "feishu-open-ids-hint"}
          aria-invalid={feishuOpenIdsError ? "true" : undefined}
          placeholder="ou_xxxxxxxxxxxxxxxx"
          value={toCsv(feishu.allowed_open_ids)}
          oninput={(e) => {
            feishu.allowed_open_ids = fromCsv(e.currentTarget.value);
            clearTouched("feishu_open_ids");
          }}
          onblur={() => markTouched("feishu_open_ids")}
        ></textarea>
        {#if feishuOpenIdsError}<span id="feishu-open-ids-error" class="field-error" role="alert">{feishuOpenIdsError}</span>{/if}
      </div>
    </div>

    <div class="settings-row settings-switch-row">
      <label for="feishu-group-mentions">
        <strong>允许群聊 @机器人 唤醒</strong>
        <small>默认关闭：仅响应白名单用户的私聊消息；开启后群聊仍须 @机器人</small>
      </label>
      <input id="feishu-group-mentions" name="feishu_allow_group_mentions" type="checkbox" bind:checked={feishu.allow_group_mentions} />
    </div>

    <div class="settings-row settings-switch-row">
      <label for="feishu-screenshots">
        <strong>自动回传截图证据</strong>
        <small>执行 Browser / Computer 操作后自动附带截图结果消息</small>
      </label>
      <input id="feishu-screenshots" name="feishu_send_screenshots" type="checkbox" bind:checked={feishu.send_screenshots} />
    </div>

    <div class="settings-row">
      <label for="feishu-cli-bin">
        <strong>lark-cli 路径（可选）</strong>
        <small>留空自动使用系统 PATH 中的 lark-cli</small>
      </label>
      <input
        id="feishu-cli-bin"
        name="feishu_cli_bin"
        type="text"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        placeholder="留空自动使用系统 PATH 中的 lark-cli"
        bind:value={feishu.cli_bin}
      />
    </div>
  </fieldset>

  <!-- 3. Browser Use -->
  <fieldset class="settings-card settings-fieldset">
    <legend class="settings-card-title">
      <strong>Browser Use 受控浏览器（CDP）</strong>
      <small>仅允许本机回环 CDP 接口；执行前强制重观测防漂移，支付与 OAuth 页自动转人工</small>
    </legend>

    <div class="settings-row settings-switch-row">
      <label for="browser-enabled">
        <strong>启用 Browser Use</strong>
        <small>默认关闭（fail-closed）；启用后暴露 browser_observe / act / downloads</small>
      </label>
      <input id="browser-enabled" type="checkbox" bind:checked={browser.enabled} />
    </div>

    <div class="settings-row">
      <label for="browser-cdp">
        <strong>CDP 调试地址</strong>
        <small id="browser-cdp-hint">仅限 http(s)://127.0.0.1、localhost 或 [::1]</small>
      </label>
      <div class="field-stack">
        <input
          id="browser-cdp"
          type="url"
          autocorrect="off"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby={cdpUrlError ? "browser-cdp-hint browser-cdp-error" : "browser-cdp-hint"}
          aria-invalid={cdpUrlError ? "true" : undefined}
          placeholder="http://127.0.0.1:9222"
          bind:value={browser.cdp_url}
          oninput={() => clearTouched("cdp_url")}
          onblur={() => markTouched("cdp_url")}
        />
        {#if cdpUrlError}<span id="browser-cdp-error" class="field-error" role="alert">{cdpUrlError}</span>{/if}
      </div>
    </div>

    <div class="settings-row">
      <label for="browser-allow">
        <strong>域名白名单</strong>
        <small>留空表示允许除黑名单外的所有 http/https 域名；逗号分隔</small>
      </label>
      <textarea
        id="browser-allow"
        rows="2"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        placeholder="example.com, docs.rs"
        value={toCsv(browser.allowed_domains)}
        oninput={(e) => (browser.allowed_domains = fromCsv(e.currentTarget.value))}
      ></textarea>
    </div>

    <div class="settings-row">
      <label for="browser-deny">
        <strong>域名黑名单</strong>
        <small>始终优先于白名单；逗号分隔</small>
      </label>
      <textarea
        id="browser-deny"
        rows="2"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        placeholder="pay.example.com"
        value={toCsv(browser.denied_domains)}
        oninput={(e) => (browser.denied_domains = fromCsv(e.currentTarget.value))}
      ></textarea>
    </div>

    <div class="settings-row">
      <label for="browser-sensitive">
        <strong>额外敏感 URL 模式</strong>
        <small>命中后自动暂停并写入收件箱请求 L1 接管</small>
      </label>
      <input
        id="browser-sensitive"
        type="text"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        placeholder="internal-admin, billing"
        value={toCsv(browser.sensitive_url_patterns)}
        oninput={(e) => (browser.sensitive_url_patterns = fromCsv(e.currentTarget.value))}
      />
    </div>

    <div class="settings-row">
      <label for="browser-timeout">
        <strong>动作超时（毫秒）</strong>
        <small>500–120000 ms；超时后禁止自动重试写操作</small>
      </label>
      <input id="browser-timeout" type="number" min="500" max="120000" inputmode="numeric" bind:value={browser.action_timeout_ms} />
    </div>
  </fieldset>

  <!-- 4. Computer Use -->
  <fieldset class="settings-card settings-fieldset">
    <legend class="settings-card-title">
      <strong>Computer Use 桌面操控（Windows UIA）</strong>
      <small>内置密码管理器、UAC、安全中心与高权终端黑名单；触碰键鼠立即抢占控制权</small>
    </legend>

    <div class="settings-row settings-switch-row">
      <label for="computer-enabled">
        <strong>启用 Computer Use</strong>
        <small>默认关闭（fail-closed）；启用后暴露 computer_observe / act</small>
      </label>
      <input id="computer-enabled" type="checkbox" bind:checked={computer.enabled} />
    </div>

    <div class="settings-row settings-switch-row">
      <label for="computer-approval">
        <strong>强制精确审批（Exact-Call Approval）</strong>
        <small>每次桌面操作绑定当前画面快照，画面变化则审批自动失效</small>
      </label>
      <input id="computer-approval" type="checkbox" bind:checked={computer.require_approval} />
    </div>

    <div class="settings-row">
      <label for="computer-preempt">
        <strong>物理键鼠抢占窗口（毫秒）</strong>
        <small>200–60000 ms；窗口内检测到人工键鼠立即暂停</small>
      </label>
      <input id="computer-preempt" type="number" min="200" max="60000" inputmode="numeric" bind:value={computer.physical_preempt_ms} />
    </div>

    <div class="settings-row">
      <label for="computer-timeout">
        <strong>动作超时（毫秒）</strong>
        <small>500–120000 ms</small>
      </label>
      <input id="computer-timeout" type="number" min="500" max="120000" inputmode="numeric" bind:value={computer.action_timeout_ms} />
    </div>

    <div class="settings-row">
      <label for="computer-allow">
        <strong>进程白名单</strong>
        <small>留空表示允许非受保护进程；逗号分隔（如 notepad.exe）</small>
      </label>
      <textarea
        id="computer-allow"
        rows="2"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        placeholder="notepad.exe"
        value={toCsv(computer.allowed_processes)}
        oninput={(e) => (computer.allowed_processes = fromCsv(e.currentTarget.value))}
      ></textarea>
    </div>

    <div class="settings-row">
      <label for="computer-deny">
        <strong>额外进程黑名单</strong>
        <small>与内置黑名单合并生效；逗号分隔</small>
      </label>
      <input
        id="computer-deny"
        type="text"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        placeholder="customvault.exe"
        value={toCsv(computer.blocked_processes)}
        oninput={(e) => (computer.blocked_processes = fromCsv(e.currentTarget.value))}
      />
    </div>

    <div class="settings-row">
      <label for="computer-titles">
        <strong>额外受保护标题关键字</strong>
        <small>标题命中后拒绝一切桌面输入；逗号分隔</small>
      </label>
      <input
        id="computer-titles"
        type="text"
        placeholder="机密控制台, 财务系统"
        value={toCsv(computer.blocked_title_patterns)}
        oninput={(e) => (computer.blocked_title_patterns = fromCsv(e.currentTarget.value))}
      />
    </div>
  </fieldset>

  <div class="settings-callout">
    保存后写入 <code>~/.watchcat/config.toml</code>（保留原有 <code>[profiles]</code>、<code>[[hooks]]</code> 等配置段）。
    邮箱授权码、API Key 与站内密码不会写入此表单或配置文件。
  </div>
</section>

<style>
  .settings-fieldset {
    padding: 0;
    margin-inline: 0;
  }
  .settings-fieldset > legend.settings-card-title {
    width: 100%;
    box-sizing: border-box;
    padding: 0.8rem 1rem;
    border-bottom: 1px solid var(--line);
  }
  .settings-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(12rem, 46%);
    align-items: center;
    gap: 1rem;
    min-height: 4rem;
    padding: 0.65rem 1rem;
    border-bottom: 1px solid var(--line);
  }
  .settings-row:last-child {
    border-bottom: 0;
  }
  .settings-row > label {
    display: block;
    color: var(--ink);
    font-size: var(--fs-sm);
    cursor: pointer;
  }
  .settings-row > label strong,
  .settings-row > label small {
    display: block;
  }
  .settings-row > label small {
    margin-top: 0.15rem;
    color: var(--ink-3);
    font-size: 0.7rem;
    font-weight: 400;
  }
  .settings-row textarea {
    width: 100%;
    min-height: 3.1rem;
    padding: 0.45rem 0.65rem;
    border: 1px solid var(--line-strong);
    border-radius: 9px;
    background: var(--surface);
    color: var(--ink);
    font: inherit;
    resize: vertical;
  }
  .settings-row textarea:focus {
    border-color: var(--accent);
    outline: 0;
    box-shadow: var(--ring);
  }
  .settings-row input[aria-invalid="true"],
  .settings-row textarea[aria-invalid="true"] {
    border-color: var(--danger, #c62828);
  }
  .field-stack {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
  }
  .field-error {
    color: var(--danger, #c62828);
    font-size: 0.72rem;
    line-height: 1.3;
  }
  .pair-inputs {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 5.5rem;
    gap: 0.45rem;
  }
  @media (max-width: 720px) {
    .settings-row {
      grid-template-columns: 1fr;
      gap: 0.45rem;
    }
  }
</style>
