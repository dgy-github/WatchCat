//! TOML writer for `~/.watchcat/config.toml` — Rust port of the writer
//! functions at the bottom of `watchcat/config.py`.
//!
//! `tomllib` (stdlib) only *reads* TOML; watchcat avoids heavy deps so we ship
//! a tiny purpose-built writer for the flat scalar shape this file uses.

use std::collections::HashMap;
use std::path::Path;

// Keys the GUI Settings dialog may write, in on-disk order.
pub const WRITABLE_KEYS: &[&str] = &[
    "api_key",
    "deepseek_api_key",
    "yunmo_api_key",
    "base_url",
    "provider_protocol",
    "active_provider_id",
    "model",
    "fast_model",
    "sandbox_mode",
    "approval_policy",
    "permission_mode",
    "reasoning_effort",
    "vl_base_url",
    "vl_api_key",
    "vl_model",
    "alibaba_attachment_parser_enabled",
    "dashscope_token_plan_key",
    "dashscope_workspace_key",
    "ark_api_key",
    "max_iterations",
    "max_tool_calls",
    "max_parallel_tool_calls",
    "orchestrator_workers",
    "orchestrator_high_workers",
    "orchestrator_verify_retries",
    "orchestrator_max_depth",
    "orchestrator_max_subtasks",
    "context_edit_enabled",
    "context_edit_max_chars",
    "context_edit_keep_recent_messages",
    "context_edit_max_tool_result_chars",
    "price_in",
    "price_out",
    "price_currency",
    "available_models",
    "feedback_memory",
    "feedback_routing",
    "jev_mode",
    "os_sandbox",
];

/// Escape a string for a TOML basic (double-quoted) string value.
fn esc_toml(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

/// Serialize known settings to `~/.watchcat/config.toml` text (pure function).
///
/// Only keys in [`WRITABLE_KEYS`] are emitted, in a fixed order, so the output
/// round-trips through a standard TOML parser.  Empty / `None` values are
/// skipped; unknown keys are ignored.
pub fn dump_watchcat_toml(values: &HashMap<&str, &str>) -> String {
    let header = concat!(
        "# watchcat settings. Managed by the GUI Settings dialog, but also\n",
        "# safe to edit by hand. These values win over ~/.deepseek/config.toml\n",
        "# and ~/.codex/config.toml, but environment variables and CLI flags\n",
        "# still override them. The API key is never logged or printed.\n",
    );
    let mut lines: Vec<String> = Vec::new();
    for key in WRITABLE_KEYS {
        if let Some(val) = values.get(key) {
            if !val.is_empty() {
                lines.push(format!("{key} = \"{}\"", esc_toml(val)));
            }
        }
    }
    if lines.is_empty() {
        format!("{header}\n")
    } else {
        format!("{header}\n{}\n", lines.join("\n"))
    }
}

/// Merge *updates* into the file at *path* and write it back.
///
/// Existing scalar values and structured TOML tables (`[feedback]`, `[profiles]`,
/// `[[hooks]]`, `[agent_mail]`, `[browser]`, `[computer]`, `[feishu]`, etc.) are preserved.
/// Scalar keys in [`WRITABLE_KEYS`] and dotted keys under `agent_mail.*`,
/// `browser.*`, `computer.*`, and `feishu.*` are updated; unknown keys are ignored.
pub fn write_watchcat_config(
    updates: &HashMap<&str, &str>,
    path: &Path,
) -> Result<(), std::io::Error> {
    // Read current content (empty if file absent).
    let current_text = std::fs::read_to_string(path).unwrap_or_default();
    let current: toml::Table = match current_text.parse::<toml::Value>() {
        Ok(toml::Value::Table(t)) => t,
        _ => toml::Table::new(),
    };

    // Merge: start from existing writable scalar keys, apply updates on top.
    let mut merged: HashMap<&str, String> = HashMap::new();
    for key in WRITABLE_KEYS {
        if let Some(v) = current
            .get(*key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            merged.insert(key, v.to_string());
        }
    }
    for (key, val) in updates {
        if WRITABLE_KEYS.contains(key) && !val.is_empty() {
            merged.insert(key, val.to_string());
        }
    }

    // Preserve existing structured tables/arrays (e.g. [profiles], [[hooks]],
    // [feedback], [agent_mail], [browser], [computer]).
    let mut extra_tables = toml::Table::new();
    for (key, val) in &current {
        if !WRITABLE_KEYS.contains(&key.as_str())
            && matches!(val, toml::Value::Table(_) | toml::Value::Array(_))
        {
            extra_tables.insert(key.clone(), val.clone());
        }
    }
    apply_structured_section_updates(&mut extra_tables, updates);

    // Serialize via dump_watchcat_toml (borrows &str) and append tables cleanly.
    let str_map: HashMap<&str, &str> = merged.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut text = dump_watchcat_toml(&str_map);
    if !extra_tables.is_empty() {
        let tables_text = toml::to_string_pretty(&toml::Value::Table(extra_tables))
            .map_err(|err| std::io::Error::other(format!("failed to serialize TOML tables: {err}")))?;
        if !tables_text.trim().is_empty() {
            text.push('\n');
            text.push_str(&tables_text);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, text)
}

fn parse_csv_list(raw: &str, lowercase_ascii: bool) -> Vec<toml::Value> {
    raw.split([',', '\n', '\r'])
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if lowercase_ascii {
                toml::Value::String(s.to_ascii_lowercase())
            } else {
                toml::Value::String(s.to_lowercase())
            }
        })
        .collect()
}

fn apply_structured_section_updates(
    extra_tables: &mut toml::Table,
    updates: &HashMap<&str, &str>,
) {
    fn ensure_table<'a>(tables: &'a mut toml::Table, section: &str) -> &'a mut toml::Table {
        let entry = tables
            .entry(section.to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !entry.is_table() {
            *entry = toml::Value::Table(toml::Table::new());
        }
        entry.as_table_mut().expect("ensured TOML table")
    }

    for (key, raw_val) in updates {
        let Some((section, field)) = key.split_once('.') else {
            continue;
        };
        let val = raw_val.trim();
        match (section, field) {
            ("agent_mail", "enabled" | "require_spf_dkim" | "allow_third_party_send")
            | ("browser", "enabled")
            | ("computer", "enabled" | "require_approval")
            | ("feishu", "enabled" | "allow_group_mentions" | "send_screenshots") => {
                if let Ok(b) = val.parse::<bool>() {
                    ensure_table(extra_tables, section)
                        .insert(field.to_string(), toml::Value::Boolean(b));
                }
            }
            ("agent_mail", "imap_port" | "smtp_port" | "poll_interval_secs" | "max_attachment_mb")
            | ("browser", "action_timeout_ms")
            | ("computer", "physical_preempt_ms" | "action_timeout_ms") => {
                if let Ok(n) = val.parse::<i64>() {
                    ensure_table(extra_tables, section)
                        .insert(field.to_string(), toml::Value::Integer(n));
                }
            }
            (
                "agent_mail",
                "preset" | "imap_host" | "smtp_host" | "username" | "password_env"
                | "digest_schedule",
            )
            | ("browser", "cdp_url") => {
                if !val.is_empty() {
                    let stored = if field == "preset" {
                        val.to_ascii_lowercase()
                    } else {
                        val.to_string()
                    };
                    ensure_table(extra_tables, section)
                        .insert(field.to_string(), toml::Value::String(stored));
                }
            }
            ("browser", "profile_dir" | "downloads_dir")
            | ("computer", "evidence_dir")
            | ("feishu", "cli_bin") => {
                let table = ensure_table(extra_tables, section);
                if val.is_empty() {
                    table.remove(field);
                } else {
                    table.insert(field.to_string(), toml::Value::String(val.to_string()));
                }
            }
            ("feishu", "allowed_open_ids") => {
                let items: Vec<toml::Value> = val
                    .split([',', '\n', '\r'])
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| toml::Value::String(s.to_string()))
                    .collect();
                ensure_table(extra_tables, section).insert(field.to_string(), toml::Value::Array(items));
            }
            ("agent_mail", "allowed_senders")
            | (
                "browser",
                "allowed_domains" | "denied_domains" | "sensitive_url_patterns",
            )
            | ("computer", "allowed_processes" | "blocked_processes") => {
                ensure_table(extra_tables, section).insert(
                    field.to_string(),
                    toml::Value::Array(parse_csv_list(val, true)),
                );
            }
            ("computer", "blocked_title_patterns") => {
                ensure_table(extra_tables, section).insert(
                    field.to_string(),
                    toml::Value::Array(parse_csv_list(val, false)),
                );
            }
            _ => {}
        }
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::unique_temp_dir;

    fn map<'a>(pairs: &[(&'a str, &'a str)]) -> HashMap<&'a str, &'a str> {
        pairs.iter().copied().collect()
    }

    #[test]
    fn dump_round_trips_quoted_value() {
        let text = dump_watchcat_toml(&map(&[
            ("api_key", r#"sk-with"quote"#),
            ("base_url", "https://api.deepseek.com/beta"),
            ("model", "deepseek-v4-pro"),
            ("fast_model", "deepseek-chat"),
        ]));
        let parsed = text.parse::<toml::Value>().unwrap();
        assert_eq!(parsed["api_key"].as_str().unwrap(), r#"sk-with"quote"#);
        assert_eq!(
            parsed["base_url"].as_str().unwrap(),
            "https://api.deepseek.com/beta"
        );
        assert_eq!(parsed["model"].as_str().unwrap(), "deepseek-v4-pro");
        assert_eq!(parsed["fast_model"].as_str().unwrap(), "deepseek-chat");
    }

    #[test]
    fn writer_persists_currency_and_available_models() {
        let tmp = unique_temp_dir("wcx_writer_test_price_currency");
        let target = tmp.join("config.toml");

        write_watchcat_config(
            &map(&[
                ("price_currency", "USD"),
                ("available_models", "gpt-5,gpt-5-mini"),
            ]),
            &target,
        )
        .unwrap();

        let parsed: toml::Value = std::fs::read_to_string(target).unwrap().parse().unwrap();
        assert_eq!(parsed["price_currency"].as_str(), Some("USD"));
        assert_eq!(
            parsed["available_models"].as_str(),
            Some("gpt-5,gpt-5-mini")
        );
    }

    #[test]
    fn dump_skips_empty_and_unknown() {
        let text = dump_watchcat_toml(&map(&[("api_key", ""), ("model", "m"), ("bogus", "x")]));
        let parsed = text.parse::<toml::Value>().unwrap();
        assert!(
            !parsed.as_table().unwrap().contains_key("api_key"),
            "empty should be skipped"
        );
        let t = parsed.as_table().unwrap();
        assert!(!t.contains_key("bogus"), "unknown key should be skipped");
        assert_eq!(t["model"].as_str().unwrap(), "m");
    }

    #[test]
    fn write_creates_and_merges() {
        let tmp = unique_temp_dir("wcx_writer_test");
        let target = tmp.join("config.toml");

        write_watchcat_config(&map(&[("api_key", "sk-1")]), &target).unwrap();
        assert!(target.is_file());

        write_watchcat_config(
            &map(&[
                ("model", "deepseek-v4-pro"),
                ("fast_model", "deepseek-chat"),
            ]),
            &target,
        )
        .unwrap();

        let parsed = std::fs::read_to_string(&target)
            .unwrap()
            .parse::<toml::Value>()
            .unwrap();
        assert_eq!(parsed["api_key"].as_str().unwrap(), "sk-1");
        assert_eq!(parsed["model"].as_str().unwrap(), "deepseek-v4-pro");
        assert_eq!(parsed["fast_model"].as_str().unwrap(), "deepseek-chat");
    }

    #[test]
    fn write_ignores_unknown_keys() {
        let tmp = unique_temp_dir("wcx_writer_test_unknown");
        let target = tmp.join("config.toml");

        write_watchcat_config(&map(&[("api_key", "sk-1"), ("bogus", "nope")]), &target).unwrap();
        let parsed = std::fs::read_to_string(&target)
            .unwrap()
            .parse::<toml::Value>()
            .unwrap();
        assert!(!parsed.as_table().unwrap().contains_key("bogus"));
    }

    #[test]
    fn write_persists_runtime_control_keys() {
        let text = dump_watchcat_toml(&map(&[
            ("max_iterations", "12"),
            ("max_tool_calls", "34"),
            ("max_parallel_tool_calls", "6"),
            ("orchestrator_workers", "3"),
            ("orchestrator_high_workers", "5"),
            ("orchestrator_verify_retries", "2"),
            ("orchestrator_max_depth", "2"),
            ("orchestrator_max_subtasks", "9"),
            ("context_edit_enabled", "false"),
            ("context_edit_max_chars", "9000"),
            ("context_edit_keep_recent_messages", "8"),
            ("context_edit_max_tool_result_chars", "600"),
        ]));
        let parsed = text.parse::<toml::Value>().unwrap();
        assert_eq!(parsed["max_iterations"].as_str().unwrap(), "12");
        assert_eq!(parsed["max_tool_calls"].as_str().unwrap(), "34");
        assert_eq!(parsed["max_parallel_tool_calls"].as_str().unwrap(), "6");
        assert_eq!(parsed["orchestrator_workers"].as_str().unwrap(), "3");
        assert_eq!(parsed["orchestrator_high_workers"].as_str().unwrap(), "5");
        assert_eq!(parsed["orchestrator_verify_retries"].as_str().unwrap(), "2");
        assert_eq!(parsed["orchestrator_max_depth"].as_str().unwrap(), "2");
        assert_eq!(parsed["orchestrator_max_subtasks"].as_str().unwrap(), "9");
        assert_eq!(parsed["context_edit_enabled"].as_str().unwrap(), "false");
        assert_eq!(parsed["context_edit_max_chars"].as_str().unwrap(), "9000");
        assert_eq!(
            parsed["context_edit_keep_recent_messages"]
                .as_str()
                .unwrap(),
            "8"
        );
        assert_eq!(
            parsed["context_edit_max_tool_result_chars"]
                .as_str()
                .unwrap(),
            "600"
        );
    }

    #[test]
    fn write_preserves_existing_tables_like_profiles_and_hooks() {
        let tmp = unique_temp_dir("wcx_writer_test_preserve_tables");
        let target = tmp.join("config.toml");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            &target,
            r#"
api_key = "sk-keep"

[profiles.fast]
model = "fast-m"

[[hooks]]
event = "pre_tool"
command = "echo ok"
"#,
        )
        .unwrap();

        write_watchcat_config(&map(&[("model", "new-model")]), &target).unwrap();
        let parsed: toml::Value = std::fs::read_to_string(&target).unwrap().parse().unwrap();
        assert_eq!(parsed["api_key"].as_str(), Some("sk-keep"));
        assert_eq!(parsed["model"].as_str(), Some("new-model"));
        assert_eq!(parsed["profiles"]["fast"]["model"].as_str(), Some("fast-m"));
        assert_eq!(parsed["hooks"][0]["event"].as_str(), Some("pre_tool"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_round_trips_agent_mail_browser_and_computer_sections() {
        let tmp = unique_temp_dir("wcx_writer_test_automation_sections");
        let target = tmp.join("config.toml");
        write_watchcat_config(
            &map(&[
                ("api_key", "sk-test"),
                ("agent_mail.enabled", "true"),
                ("agent_mail.preset", "qq"),
                ("agent_mail.imap_host", "imap.qq.com"),
                ("agent_mail.imap_port", "993"),
                ("agent_mail.smtp_host", "smtp.qq.com"),
                ("agent_mail.smtp_port", "465"),
                ("agent_mail.username", "agent@qq.com"),
                ("agent_mail.password_env", "WCX_MAIL_PASS"),
                ("agent_mail.allowed_senders", "Owner@QQ.com, backup@163.com"),
                ("agent_mail.require_spf_dkim", "true"),
                ("agent_mail.poll_interval_secs", "45"),
                ("agent_mail.digest_schedule", "workday_morning"),
                ("agent_mail.max_attachment_mb", "12"),
                ("agent_mail.allow_third_party_send", "false"),
                ("browser.enabled", "true"),
                ("browser.cdp_url", "http://127.0.0.1:9222"),
                ("browser.allowed_domains", "Example.COM, docs.rs"),
                ("browser.denied_domains", "pay.example.com"),
                ("browser.sensitive_url_patterns", "internal-admin"),
                ("browser.action_timeout_ms", "20000"),
                ("computer.enabled", "true"),
                ("computer.allowed_processes", "Notepad.exe"),
                ("computer.blocked_processes", "SecretVault.exe"),
                ("computer.blocked_title_patterns", "机密控制台"),
                ("computer.physical_preempt_ms", "2500"),
                ("computer.action_timeout_ms", "18000"),
                ("computer.require_approval", "true"),
            ]),
            &target,
        )
        .unwrap();

        let paths = crate::ConfigPaths {
            deepseek: tmp.join("nope-ds.toml"),
            codex: tmp.join("nope-cx.toml"),
            watchcat: target,
        };
        let cfg = crate::loader::load_config_impl(
            crate::Overrides {
                workspace: Some(tmp.clone()),
                ..Default::default()
            },
            &paths,
            &HashMap::new(),
        )
        .unwrap();
        cfg.validate().unwrap();
        assert!(cfg.agent_mail.enabled);
        assert_eq!(cfg.agent_mail.username, "agent@qq.com");
        assert_eq!(
            cfg.agent_mail.allowed_senders,
            vec!["owner@qq.com", "backup@163.com"]
        );
        assert_eq!(cfg.agent_mail.poll_interval_secs, 45);
        assert!(cfg.browser.enabled);
        assert_eq!(cfg.browser.allowed_domains, vec!["example.com", "docs.rs"]);
        assert_eq!(cfg.browser.action_timeout_ms, 20_000);
        assert!(cfg.computer.enabled);
        assert_eq!(cfg.computer.allowed_processes, vec!["notepad.exe"]);
        assert_eq!(cfg.computer.blocked_title_patterns, vec!["机密控制台"]);
        assert_eq!(cfg.computer.physical_preempt_ms, 2_500);
        assert!(cfg.computer.require_approval);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_round_trips_feishu_section_preserving_open_id_case() {
        let tmp = unique_temp_dir("wcx_writer_test_feishu_section");
        let target = tmp.join("config.toml");
        write_watchcat_config(
            &map(&[
                ("api_key", "sk-test"),
                ("feishu.enabled", "true"),
                ("feishu.allowed_open_ids", "ou_AbC123, ou_452617ab23fd3bf8dd77fc36f9ca801a"),
                ("feishu.allow_group_mentions", "true"),
                ("feishu.send_screenshots", "false"),
                ("feishu.cli_bin", "C:\\tools\\lark-cli.cmd"),
            ]),
            &target,
        )
        .unwrap();

        let paths = crate::ConfigPaths {
            deepseek: tmp.join("nope-ds.toml"),
            codex: tmp.join("nope-cx.toml"),
            watchcat: target.clone(),
        };
        let cfg = crate::loader::load_config_impl(
            crate::Overrides {
                workspace: Some(tmp.clone()),
                ..Default::default()
            },
            &paths,
            &HashMap::new(),
        )
        .unwrap();
        cfg.validate().unwrap();
        assert!(cfg.feishu.enabled);
        assert_eq!(
            cfg.feishu.allowed_open_ids,
            vec!["ou_AbC123", "ou_452617ab23fd3bf8dd77fc36f9ca801a"]
        );
        assert!(cfg.feishu.allow_group_mentions);
        assert!(!cfg.feishu.send_screenshots);
        assert_eq!(cfg.feishu.cli_bin, "C:\\tools\\lark-cli.cmd");

        // Clearing cli_bin removes the key.
        write_watchcat_config(&map(&[("feishu.cli_bin", "")]), &target).unwrap();
        let cfg2 = crate::loader::load_config_impl(
            crate::Overrides {
                workspace: Some(tmp.clone()),
                ..Default::default()
            },
            &paths,
            &HashMap::new(),
        )
        .unwrap();
        assert!(cfg2.feishu.cli_bin.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
