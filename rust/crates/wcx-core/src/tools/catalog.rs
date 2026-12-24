/// large to expose every schema every turn. Read-only.
pub struct ToolSearchTool;

#[async_trait(?Send)]
impl Tool for ToolSearchTool {
    fn name(&self) -> &str {
        "tool_search"
    }
    fn description(&self) -> &str {
        "Search available tools by keyword when you need a capability that is not currently visible. Returns matching tool names and makes them available next turn."
    }
    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Capability or tool keywords to search for."},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["query"],
        })
    }
    fn read_only(&self) -> bool {
        true
    }
    async fn execute(&self, ctx: &ToolContext, args: &Value) -> String {
        let Some(query) = args.get("query").and_then(|v| v.as_str()) else {
            return "Error: 'query' is required and must be a string.".into();
        };
        let max = args
            .get("max_results")
            .and_then(|v| v.as_u64())
            .unwrap_or(8)
            .clamp(1, 20) as usize;
        let q = tool_words(query);
        let catalog = ctx.tool_catalog.borrow();
        let mut scored: Vec<(i64, &ToolCatalogEntry)> = catalog
            .iter()
            .map(|e| (catalog_score(e, &q), e))
            .filter(|(s, _)| *s > 0)
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        let mut hints = ctx.tool_hints.borrow_mut();
        hints.clear();
        if scored.is_empty() {
            return format!("No tools matched '{query}'.");
        }
        let mut out = format!("Tools matching '{query}':");
        for (_, entry) in scored.into_iter().take(max) {
            hints.push(entry.name.clone());
            let capabilities = entry
                .capabilities
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "\n- {}{} [{}]: {}",
                entry.name,
                if entry.read_only { " (read-only)" } else { "" },
                capabilities,
                entry.description
            ));
        }
        out
    }
}

fn is_cjk_char(c: char) -> bool {
    matches!(
        c as u32,
        0x4E00..=0x9FFF
            | 0x3400..=0x4DBF
            | 0x3040..=0x30FF
            | 0xAC00..=0xD7AF
    )
}

fn push_unique_word(out: &mut Vec<String>, token: &str) {
    if token.len() >= 2 && !out.iter().any(|x| x == token) {
        out.push(token.to_string());
    }
}

fn tool_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = s.to_lowercase();
    for raw in lower.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let w = raw.trim_matches('_');
        if w.is_empty() {
            continue;
        }
        if !w.chars().any(is_cjk_char) {
            push_unique_word(&mut out, w);
            continue;
        }
        // Split mixed ASCII + CJK segments cleanly and emit CJK 2-grams so
        // unspaced Chinese/Japanese prompts recall tools on Turn 1.
        let mut ascii_buf = String::new();
        let mut cjk_run: Vec<char> = Vec::new();
        let flush_ascii = |buf: &mut String, acc: &mut Vec<String>| {
            let trimmed = buf.trim_matches('_');
            if trimmed.len() >= 2 {
                push_unique_word(acc, trimmed);
            }
            buf.clear();
        };
        let flush_cjk = |run: &mut Vec<char>, acc: &mut Vec<String>| {
            if run.len() == 1 {
                let single: String = run.iter().collect();
                push_unique_word(acc, &single);
            } else if run.len() >= 2 {
                for win in run.windows(2) {
                    let bigram: String = win.iter().collect();
                    push_unique_word(acc, &bigram);
                }
            }
            run.clear();
        };
        for ch in w.chars() {
            if is_cjk_char(ch) {
                flush_ascii(&mut ascii_buf, &mut out);
                cjk_run.push(ch);
            } else {
                flush_cjk(&mut cjk_run, &mut out);
                ascii_buf.push(ch);
            }
        }
        flush_ascii(&mut ascii_buf, &mut out);
        flush_cjk(&mut cjk_run, &mut out);
    }

    const CJK_INTENT_ALIASES: &[(&[&str], &[&str])] = &[
        (&["邮件", "发信", "回信", "收件箱", "メール"], &["email", "mail", "inbox", "draft"]),
        (&["草稿", "起草", "拟定", "下書き"], &["draft", "stage_draft"]),
        (&["日程", "日历", "会议", "排期", "予定"], &["calendar", "schedule", "event", "meeting"]),
        (&["待办", "提醒", "任务"], &["task", "todo", "reminder", "goal"]),
        (&["搜索", "查找", "检索", "查询"], &["search", "grep", "find"]),
        (&["网页", "浏览器", "联网", "抓取"], &["web", "fetch", "browser"]),
        (&["修改", "编辑", "补丁", "写入"], &["edit", "patch", "write"]),
        (&["文件", "目录", "读取"], &["file", "directory", "read"]),
        (&["记忆", "偏好", "记住"], &["memory", "remember"]),
        (
            &["监听", "监控", "连接器", "轮询", "订阅"],
            &["connector", "manage_event_connectors", "watch", "poll"],
        ),
    ];
    for (cues, aliases) in CJK_INTENT_ALIASES {
        if cues.iter().any(|cue| lower.contains(cue)) {
            for alias in *aliases {
                push_unique_word(&mut out, alias);
            }
        }
    }
    out
}

fn catalog_score(entry: &ToolCatalogEntry, query_words: &[String]) -> i64 {
    if query_words.is_empty() {
        return 0;
    }
    let capability_text = entry
        .capabilities
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let hay = format!(
        "{} {} {}",
        entry.name.to_lowercase(),
        entry.description.to_lowercase(),
        capability_text
    );
    let mut score = 0;
    for q in query_words {
        if entry.name.eq_ignore_ascii_case(q) {
            score += 100;
        } else if entry.name.to_lowercase().contains(q) {
            score += 50;
        } else if hay.contains(q) {
            score += 20;
        }
    }
    score
}
