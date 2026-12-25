use super::*;
use crate::session::estimate_tokens;

impl AgentLoop {
    /// Reserve 1/8 of the active model's window for output and tool growth.
    /// Missing metadata uses a conservative fallback, never the old character cap.
    pub(super) fn compaction_budget(&self) -> i64 {
        let window = self
            .resolved_context_window
            .unwrap_or(self.context_window.clamp(1, 32_768));
        (window - window / 8).max(1)
    }

    pub(super) async fn resolve_context_window(&mut self) {
        let resolved = self
            .active_provider()
            .context_window()
            .await
            .filter(|n| *n > 0);
        if self.resolved_context_window != resolved {
            self.context_usage.set(None);
        }
        self.resolved_context_window = resolved;
    }

    pub(super) fn should_compact(&self, notes: &[String], query: &str) -> bool {
        if !self.context_edit.enabled {
            return false;
        }
        if let Some((count, tokens)) = self.context_usage.get() {
            if count <= self.session.messages.len() {
                return tokens + estimate_tokens(&self.session.messages[count..])
                    > self.compaction_budget();
            }
        }
        let mut messages = self.session.for_model();
        messages.extend(
            notes
                .iter()
                .map(|note| json!({"role":"system", "content":note})),
        );
        let schemas = self.tools.schemas_for_query(query);
        messages.push(json!({"content": serde_json::to_string(&schemas).unwrap_or_default()}));
        estimate_tokens(&messages) > self.compaction_budget()
    }

    pub async fn compact_context(
        &mut self,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<(ContextEditStats, std::collections::BTreeMap<String, i64>), String> {
        self.resolve_context_window().await;
        let overhead = estimate_tokens(&[
            json!({"content":self.session.system}),
            json!({"content":serde_json::to_string(&self.tools.schemas_for_query("")).unwrap_or_default()}),
        ]);
        let available = self.compaction_budget().saturating_sub(overhead);
        if available <= 0 {
            return Err("系统提示与工具定义已占满上下文预算，请增大预算或减少工具。".into());
        }
        let mut archived_bonus = 0usize;
        let mut archived_saved_chars = 0usize;
        let plan = match self
            .session
            .prepare_compaction(available, &self.tools.ctx.workspace)
        {
            Ok(plan) => plan,
            Err(initial_err) => {
                if !self.session.unresolved_tool_calls().is_empty() {
                    return Err(initial_err);
                }
                let Some(arch) = self
                    .session
                    .archive_oversized_tool_outputs_for_compaction(
                        self.context_edit.max_tool_result_chars,
                    )
                else {
                    return Err(initial_err);
                };
                self.context_usage.set(None);
                let target_tokens = (available * 3 / 4).max(1);
                if estimate_tokens(&self.session.messages) <= target_tokens {
                    return Ok((
                        ContextEditStats {
                            original_chars: arch.chars_before,
                            edited_chars: arch.chars_after,
                            compressed_tool_results: arch.archived_messages,
                            dropped_messages: 0,
                        },
                        std::collections::BTreeMap::new(),
                    ));
                }
                archived_bonus = arch.archived_messages;
                archived_saved_chars = arch.chars_before.saturating_sub(arch.chars_after);
                self.session
                    .prepare_compaction(available, &self.tools.ctx.workspace)?
            }
        };
        // A large history is summarized incrementally: each chunk is its own
        // bounded request, and the running checkpoint is carried forward. Only
        // the last response is committed, so a failure part-way through leaves
        // the live history untouched.
        let mut running = String::new();
        let mut usage = std::collections::BTreeMap::new();
        let mut last: Option<wcx_provider::ModelResponse> = None;
        for index in 0..plan.chunk_count() {
            let request = plan.chunk_request(index, &running);
            let response = self.summarize_chunk(&request, cancel).await?;
            for (key, value) in &response.usage {
                *usage.entry(key.clone()).or_insert(0) += value;
            }
            if response.finish_reason != "stop" || response.content.trim().is_empty() {
                return Err(format!(
                    "第 {}/{} 段摘要不完整（finish_reason={}），原始上下文已保留。",
                    index + 1,
                    plan.chunk_count(),
                    response.finish_reason
                ));
            }
            running = response.content.trim().to_string();
            last = Some(response);
        }
        let Some(response) = last else {
            return Err("没有可摘要的历史，原始上下文已保留。".into());
        };
        let mut stats = self
            .session
            .commit_compaction(plan, &response, &self.tools.ctx.workspace)?;
        stats.compressed_tool_results += archived_bonus;
        stats.original_chars = stats.original_chars.saturating_add(archived_saved_chars);
        self.context_usage.set(None);
        Ok((stats, usage))
    }

    async fn summarize_chunk(
        &self,
        request: &[Value],
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<wcx_provider::ModelResponse, String> {
        let call = self.active_provider().chat(request, &[], None);
        tokio::pin!(call);
        let timeout = tokio::time::sleep(std::time::Duration::from_secs(90));
        tokio::pin!(timeout);
        loop {
            if cancel.is_some_and(|cancel| cancel()) {
                return Err("压缩已取消，原始上下文已保留。".into());
            }
            tokio::select! {
                response = &mut call => return Ok(response),
                _ = &mut timeout => return Err("压缩摘要超时，原始上下文已保留。".into()),
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::ToolContext;
    use async_trait::async_trait;
    use wcx_sandbox::{SandboxPolicy, WORKSPACE_WRITE};

    struct NoopCompactionProvider;

    #[async_trait(?Send)]
    impl Provider for NoopCompactionProvider {
        fn model(&self) -> &str {
            "noop-compact"
        }

        async fn chat(&self, _m: &[Value], _t: &[Value], _r: Option<&str>) -> ModelResponse {
            ModelResponse {
                content: "unused summary".into(),
                finish_reason: "stop".into(),
                ..Default::default()
            }
        }
    }

    #[tokio::test]
    async fn compact_context_recovers_turn_one_oversized_tool_output() {
        let tmp = tempfile::tempdir().unwrap();
        let tools = ToolRegistry::empty(ToolContext::new(
            tmp.path().to_path_buf(),
            SandboxPolicy::new(WORKSPACE_WRITE, tmp.path()),
        ));
        let mut session = Session::new("sys");
        session.add_user_text("看下 Teams 最新消息");
        session.messages.push(json!({
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "id": "call-big",
                "type": "function",
                "function": {"name": "computer_observe", "arguments": "{}"}
            }]
        }));
        let big = format!("START\n{}\nEND_LATEST", "0123456789abcdef".repeat(5_000));
        session.add_tool_result("call-big", "computer_observe", &big);

        let mut agent = AgentLoop::new(Box::new(NoopCompactionProvider), tools, session);
        agent.context_window = 16_000;
        agent.context_edit.max_tool_result_chars = 4_000;

        let (stats, usage) = agent.compact_context(None).await.expect("fallback should succeed");
        assert_eq!(stats.compressed_tool_results, 1);
        assert_eq!(stats.dropped_messages, 0);
        assert!(stats.edited_chars < stats.original_chars);
        assert!(usage.is_empty());
        let archived = agent.session.messages[2]["content"].as_str().unwrap();
        assert!(archived.starts_with(crate::session::ARCHIVED_TOOL_OUTPUT_PREFIX));
        assert!(archived.contains("END_LATEST"));
    }

    #[tokio::test]
    async fn compact_context_still_rejects_oversized_latest_user_prompt() {
        let tmp = tempfile::tempdir().unwrap();
        let tools = ToolRegistry::empty(ToolContext::new(
            tmp.path().to_path_buf(),
            SandboxPolicy::new(WORKSPACE_WRITE, tmp.path()),
        ));
        let mut session = Session::new("sys");
        session.add_user_text(&"用户超大输入".repeat(12_000));

        let mut agent = AgentLoop::new(Box::new(NoopCompactionProvider), tools, session);
        agent.context_window = 16_000;
        agent.context_edit.max_tool_result_chars = 4_000;

        let err = agent.compact_context(None).await.unwrap_err();
        assert!(err.contains("无法安全压缩") || err.contains("最新用户请求"), "{err}");
    }
}
