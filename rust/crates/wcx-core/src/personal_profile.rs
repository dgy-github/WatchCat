//! Global Personal Profile (`~/.watchcat/profile.toml`) and 3-tier Personal
//! Memory (`~/.watchcat/memory_global.sqlite`).
//!
//! Design invariants:
//! 1. Explicit user declarations (`profile.toml` / `ExplicitInstruction`) always
//!    override inferred feedback (`VerifiedFeedback`).
//! 2. Implicit procedural habits stay `Candidate` until confirmed across
//!    >= [`PROCEDURAL_PROMOTION_THRESHOLD`] (3) independent accepted outcomes.
//! 3. Credentials / secrets are deterministically rejected before persistence.
//! 4. Semantic profile block is rendered deterministically for static injection
//!    at the prompt prefix (preserving provider KV cache across turns).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wcx_protocol::decompose_utc_millis;

/// Minimum independent accepted occurrences before a procedural habit promotes
/// from `Candidate` to `Active`.
pub const PROCEDURAL_PROMOTION_THRESHOLD: u32 = 3;

const DEFAULT_EPISODIC_HALF_LIFE_DAYS: u32 = 14;
const MS_PER_DAY: f64 = 86_400_000.0;

/// Resolve the global WatchCat user directory (`WCX_HOME` override or `~/.watchcat`).
pub fn default_global_watchcat_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os("WCX_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(custom);
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".watchcat")
}

pub fn personal_profile_path(global_dir: &Path) -> PathBuf {
    global_dir.join("profile.toml")
}

pub fn global_memory_db_path(global_dir: &Path) -> PathBuf {
    global_dir.join("memory_global.sqlite")
}

/// UTC quiet-hours window during which L0 digest emails are deferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHours {
    pub start_hour_utc: u8,
    pub end_hour_utc: u8,
}

impl QuietHours {
    pub fn is_quiet_at(&self, epoch_ms: i64) -> bool {
        let start = self.start_hour_utc % 24;
        let end = self.end_hour_utc % 24;
        if start == end {
            return false;
        }
        let hour = decompose_utc_millis(epoch_ms).hour as u8;
        if start < end {
            hour >= start && hour < end
        } else {
            // Wraps across UTC midnight, e.g. 22:00..07:00.
            hour >= start || hour < end
        }
    }
}

fn default_language() -> String {
    "zh-CN".to_string()
}

/// Explicit user-editable personal profile stored in `~/.watchcat/profile.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalProfile {
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub role_summary: String,
    #[serde(default = "default_language")]
    pub preferred_language: String,
    #[serde(default)]
    pub reply_tone: String,
    // Keep scalar/array fields before table/struct fields so `toml::to_string_pretty`
    // never emits `ValueAfterTable`.
    #[serde(default)]
    pub hard_boundaries: Vec<String>,
    #[serde(default)]
    pub workspace_aliases: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub quiet_hours: Option<QuietHours>,
    /// Optional user-defined PA task category keyword lexicon, mapping category
    /// names (e.g. `mail_triage`, `schedule_coord`, `doc_briefing`) to cue terms.
    #[serde(default)]
    pub pa_category_lexicon: BTreeMap<String, Vec<String>>,
}

impl Default for PersonalProfile {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            role_summary: String::new(),
            preferred_language: default_language(),
            reply_tone: String::new(),
            hard_boundaries: Vec::new(),
            workspace_aliases: BTreeMap::new(),
            quiet_hours: None,
            pa_category_lexicon: BTreeMap::new(),
        }
    }
}

impl PersonalProfile {
    /// Returns `false` when the profile only contains untouched defaults so we
    /// inject zero extra tokens into the prompt prefix.
    pub fn is_configured(&self) -> bool {
        !self.display_name.trim().is_empty()
            || !self.role_summary.trim().is_empty()
            || !self.reply_tone.trim().is_empty()
            || !self.workspace_aliases.is_empty()
            || !self.hard_boundaries.is_empty()
    }

    /// Resolve a case-insensitive workspace alias (e.g. `"主项目"` or `"main"`).
    pub fn resolve_workspace_alias(&self, hint: &str) -> Option<PathBuf> {
        let needle = hint.trim().to_lowercase();
        if needle.is_empty() {
            return None;
        }
        self.workspace_aliases
            .iter()
            .find(|(alias, _)| alias.trim().to_lowercase() == needle)
            .map(|(_, path)| path.clone())
    }

    /// Render a deterministic, KV-cache-friendly static prompt prefix block.
    /// Returns an empty string when unconfigured.
    pub fn render_static_prompt_block(&self) -> String {
        if !self.is_configured() {
            return String::new();
        }
        let mut lines = vec!["[Personal Profile — Explicit User Source of Truth]".to_string()];
        if !self.display_name.trim().is_empty() {
            lines.push(format!("- Name: {}", self.display_name.trim()));
        }
        if !self.role_summary.trim().is_empty() {
            lines.push(format!("- Role: {}", self.role_summary.trim()));
        }
        if !self.preferred_language.trim().is_empty() {
            lines.push(format!(
                "- Preferred language: {}",
                self.preferred_language.trim()
            ));
        }
        if !self.reply_tone.trim().is_empty() {
            lines.push(format!("- Reply tone: {}", self.reply_tone.trim()));
        }
        if !self.workspace_aliases.is_empty() {
            let pairs: Vec<String> = self
                .workspace_aliases
                .iter()
                .map(|(k, v)| format!("{k} -> {}", v.display()))
                .collect();
            lines.push(format!("- Workspace aliases: {}", pairs.join("; ")));
        }
        if !self.hard_boundaries.is_empty() {
            lines.push("- Hard boundaries (always obey):".to_string());
            for rule in &self.hard_boundaries {
                let clean = rule.trim();
                if !clean.is_empty() {
                    lines.push(format!("  - {clean}"));
                }
            }
        }
        lines.join("\n")
    }
}

fn has_secret_assignment_value(lower: &str, needle: &str, min_value_len: usize) -> bool {
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find(needle) {
        let val_start = search_from + rel + needle.len();
        let trimmed = lower[val_start..].trim_start_matches(['"', '\'']);
        let val_len = trimmed
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';'))
            .count();
        if val_len >= min_value_len {
            return true;
        }
        search_from = val_start;
    }
    false
}

/// Reject obvious secrets/credentials before persisting profile or memory data.
pub fn contains_sensitive_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("begin private key")
        || lower.contains("begin rsa private key")
        || lower.contains("begin openssh private key")
        || has_secret_assignment_value(&lower, "bearer ", 6)
        || has_secret_assignment_value(&lower, "password=", 6)
        || has_secret_assignment_value(&lower, "passwd=", 6)
        || has_secret_assignment_value(&lower, "api_key=", 6)
        || has_secret_assignment_value(&lower, "secret_key=", 6)
        || has_secret_assignment_value(&lower, "access_token=", 6)
    {
        return true;
    }
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '=' | ':')) {
        if token.len() >= 16
            && (token.starts_with("sk-")
                || token.starts_with("ghp_")
                || token.starts_with("gho_")
                || token.starts_with("AKIA"))
        {
            return true;
        }
    }
    false
}

/// Load `~/.watchcat/profile.toml`, falling back to defaults if absent or invalid.
pub fn load_personal_profile(global_dir: &Path) -> PersonalProfile {
    let path = personal_profile_path(global_dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return PersonalProfile::default();
    };
    match toml::from_str(&raw) {
        Ok(profile) => profile,
        Err(err) => {
            eprintln!(
                "[watchcat] warning: failed to parse {}: {err}; falling back to default profile",
                path.display()
            );
            PersonalProfile::default()
        }
    }
}

/// Atomically validate and persist `~/.watchcat/profile.toml`.
pub fn save_personal_profile(global_dir: &Path, profile: &PersonalProfile) -> Result<(), String> {
    let serialized = toml::to_string_pretty(profile)
        .map_err(|err| format!("failed to serialize personal profile: {err}"))?;
    if contains_sensitive_secret(&serialized) {
        return Err(
            "refused to save personal profile: detected potential secret or credential".to_string(),
        );
    }
    fs::create_dir_all(global_dir)
        .map_err(|err| format!("failed to create global watchcat dir: {err}"))?;
    let path = personal_profile_path(global_dir);
    let tmp = path.with_extension("toml.tmp");
    fs::write(&tmp, serialized)
        .map_err(|err| format!("failed to write temp personal profile: {err}"))?;
    fs::rename(&tmp, &path).map_err(|err| format!("failed to commit personal profile: {err}"))
}

// ── 3-Tier Global Personal Memory (SQLite) ────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTier {
    Episodic,
    Semantic,
    Procedural,
}

impl MemoryTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Episodic => "episodic",
            Self::Semantic => "semantic",
            Self::Procedural => "procedural",
        }
    }

    fn from_str_db(raw: &str) -> Self {
        match raw {
            "semantic" => Self::Semantic,
            "procedural" => Self::Procedural,
            _ => Self::Episodic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    ExplicitProfile,
    ExplicitInstruction,
    VerifiedFeedback,
}

impl ProfileSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitProfile => "explicit_profile",
            Self::ExplicitInstruction => "explicit_instruction",
            Self::VerifiedFeedback => "verified_feedback",
        }
    }

    fn from_str_db(raw: &str) -> Self {
        match raw {
            "explicit_profile" => Self::ExplicitProfile,
            "explicit_instruction" => Self::ExplicitInstruction,
            _ => Self::VerifiedFeedback,
        }
    }

    pub fn is_explicit(self) -> bool {
        matches!(self, Self::ExplicitProfile | Self::ExplicitInstruction)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HabitStatus {
    Candidate,
    Active,
    Demoted,
    Revoked,
}

impl HabitStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Active => "active",
            Self::Demoted => "demoted",
            Self::Revoked => "revoked",
        }
    }

    fn from_str_db(raw: &str) -> Self {
        match raw {
            "active" => Self::Active,
            "demoted" => Self::Demoted,
            "revoked" => Self::Revoked,
            _ => Self::Candidate,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalMemoryEntry {
    pub entry_key: String,
    pub tier: MemoryTier,
    pub title_or_pattern: String,
    pub content: String,
    pub source: ProfileSource,
    pub status: HabitStatus,
    pub confirmed_occurrences: u32,
    pub rejected_occurrences: u32,
    pub decay_half_life_days: u32,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalMemoryRecall {
    pub entry_ids: Vec<String>,
    pub text: String,
}

/// Persistent SQLite store backing the 3-tier global personal memory.
///
/// Opens short-lived connections per operation so it is cheaply shareable across
/// CLI, Tauri, and daemon runtimes without `Send`/`Sync` lock hazards.
#[derive(Debug, Clone)]
pub struct GlobalMemoryStore {
    db_path: PathBuf,
}

impl GlobalMemoryStore {
    pub fn open(db_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create global memory dir: {err}"))?;
        }
        let conn = Connection::open(&db_path).map_err(|err| err.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS global_memory (
                entry_key TEXT PRIMARY KEY,
                tier TEXT NOT NULL,
                title_or_pattern TEXT NOT NULL,
                content TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                confirmed_occurrences INTEGER NOT NULL DEFAULT 0,
                rejected_occurrences INTEGER NOT NULL DEFAULT 0,
                decay_half_life_days INTEGER NOT NULL DEFAULT 14,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_global_memory_tier_status
                ON global_memory (tier, status);",
        )
        .map_err(|err| err.to_string())?;
        Ok(Self { db_path })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn conn(&self) -> Result<Connection, String> {
        Connection::open(&self.db_path).map_err(|err| err.to_string())
    }

    /// Record a time-decaying episodic memory note (e.g. recent task outcome).
    pub fn record_episodic(
        &self,
        summary: &str,
        decay_half_life_days: u32,
        now_ms: i64,
    ) -> Result<String, String> {
        let clean = summary.trim();
        if clean.is_empty() {
            return Err("episodic summary must not be empty".to_string());
        }
        if contains_sensitive_secret(clean) {
            return Err("refused to store episodic memory containing secret".to_string());
        }
        let key = format!("ep:{}", short_hash(clean));
        let half_life = if decay_half_life_days == 0 {
            DEFAULT_EPISODIC_HALF_LIFE_DAYS
        } else {
            decay_half_life_days
        };
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO global_memory (
                entry_key, tier, title_or_pattern, content, source, status,
                confirmed_occurrences, rejected_occurrences, decay_half_life_days,
                created_at_ms, updated_at_ms
             ) VALUES (?1, 'episodic', ?2, ?3, 'verified_feedback', 'active', 1, 0, ?4, ?5, ?5)
             ON CONFLICT(entry_key) DO UPDATE SET
                content = excluded.content,
                status = 'active',
                confirmed_occurrences = global_memory.confirmed_occurrences + 1,
                decay_half_life_days = excluded.decay_half_life_days,
                updated_at_ms = excluded.updated_at_ms",
            params![key, clean, clean, i64::from(half_life), now_ms],
        )
        .map_err(|err| err.to_string())?;
        Ok(key)
    }

    /// Upsert a semantic profile fact. Explicit sources (`ExplicitProfile` /
    /// `ExplicitInstruction`) always win; `VerifiedFeedback` never overwrites an
    /// explicit fact. Returns `true` if the entry was written or updated.
    pub fn upsert_semantic(
        &self,
        key: &str,
        value: &str,
        source: ProfileSource,
        now_ms: i64,
    ) -> Result<bool, String> {
        let clean_key = key.trim().to_lowercase();
        let clean_val = value.trim();
        if clean_key.is_empty() || clean_val.is_empty() {
            return Err("semantic key and value must not be empty".to_string());
        }
        if contains_sensitive_secret(&clean_key) || contains_sensitive_secret(clean_val) {
            return Err("refused to store semantic fact containing secret".to_string());
        }
        let db_key = format!("sem:{clean_key}");
        let conn = self.conn()?;
        let existing_source: Option<String> = conn
            .query_row(
                "SELECT source FROM global_memory WHERE entry_key = ?1",
                params![db_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| err.to_string())?;
        if let Some(prev) = existing_source {
            if ProfileSource::from_str_db(&prev).is_explicit() && !source.is_explicit() {
                return Ok(false);
            }
        }
        conn.execute(
            "INSERT INTO global_memory (
                entry_key, tier, title_or_pattern, content, source, status,
                confirmed_occurrences, rejected_occurrences, decay_half_life_days,
                created_at_ms, updated_at_ms
             ) VALUES (?1, 'semantic', ?2, ?3, ?4, 'active', 1, 0, 0, ?5, ?5)
             ON CONFLICT(entry_key) DO UPDATE SET
                content = excluded.content,
                source = excluded.source,
                status = 'active',
                updated_at_ms = excluded.updated_at_ms",
            params![db_key, clean_key, clean_val, source.as_str(), now_ms],
        )
        .map_err(|err| err.to_string())?;
        Ok(true)
    }

    /// Record feedback for an implicit procedural habit. It remains `Candidate`
    /// until `confirmed_occurrences >= PROCEDURAL_PROMOTION_THRESHOLD` (3).
    pub fn observe_procedural_habit(
        &self,
        trigger_pattern: &str,
        preferred_action: &str,
        accepted: bool,
        now_ms: i64,
    ) -> Result<GlobalMemoryEntry, String> {
        let pattern = trigger_pattern.trim();
        let action = preferred_action.trim();
        if pattern.is_empty() || action.is_empty() {
            return Err("procedural pattern and action must not be empty".to_string());
        }
        if contains_sensitive_secret(pattern) || contains_sensitive_secret(action) {
            return Err("refused to store procedural habit containing secret".to_string());
        }
        let key = format!("proc:{}", short_hash(&format!("{pattern}\n{action}")));
        let conn = self.conn()?;
        let existing = read_entry_by_key(&conn, &key)?;
        let (confirmed, rejected, source, status, created_at) = match existing {
            Some(prev) => {
                let c = prev.confirmed_occurrences + u32::from(accepted);
                let r = prev.rejected_occurrences + u32::from(!accepted);
                let next_status = if prev.source.is_explicit() && prev.status != HabitStatus::Revoked
                {
                    prev.status
                } else if prev.status == HabitStatus::Revoked {
                    HabitStatus::Revoked
                } else if prev.status == HabitStatus::Demoted {
                    // Explicit user override is required to restore a demoted habit.
                    HabitStatus::Demoted
                } else if !accepted && r >= 2 && r >= c {
                    HabitStatus::Demoted
                } else if accepted && c >= PROCEDURAL_PROMOTION_THRESHOLD {
                    HabitStatus::Active
                } else {
                    prev.status
                };
                (c, r, prev.source, next_status, prev.created_at_ms)
            }
            None => {
                let c = u32::from(accepted);
                let r = u32::from(!accepted);
                (c, r, ProfileSource::VerifiedFeedback, HabitStatus::Candidate, now_ms)
            }
        };

        conn.execute(
            "INSERT INTO global_memory (
                entry_key, tier, title_or_pattern, content, source, status,
                confirmed_occurrences, rejected_occurrences, decay_half_life_days,
                created_at_ms, updated_at_ms
             ) VALUES (?1, 'procedural', ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
             ON CONFLICT(entry_key) DO UPDATE SET
                content = excluded.content,
                source = excluded.source,
                status = excluded.status,
                confirmed_occurrences = excluded.confirmed_occurrences,
                rejected_occurrences = excluded.rejected_occurrences,
                updated_at_ms = excluded.updated_at_ms",
            params![
                key,
                pattern,
                action,
                source.as_str(),
                status.as_str(),
                i64::from(confirmed),
                i64::from(rejected),
                created_at,
                now_ms
            ],
        )
        .map_err(|err| err.to_string())?;

        Ok(GlobalMemoryEntry {
            entry_key: key,
            tier: MemoryTier::Procedural,
            title_or_pattern: pattern.to_string(),
            content: action.to_string(),
            source,
            status,
            confirmed_occurrences: confirmed,
            rejected_occurrences: rejected,
            decay_half_life_days: 0,
            created_at_ms: created_at,
            updated_at_ms: now_ms,
        })
    }

    /// Directly promote an explicit user instruction as an active procedural rule.
    pub fn record_explicit_habit_override(
        &self,
        trigger_pattern: &str,
        preferred_action: &str,
        now_ms: i64,
    ) -> Result<GlobalMemoryEntry, String> {
        let pattern = trigger_pattern.trim();
        let action = preferred_action.trim();
        if pattern.is_empty() || action.is_empty() {
            return Err("procedural pattern and action must not be empty".to_string());
        }
        if contains_sensitive_secret(pattern) || contains_sensitive_secret(action) {
            return Err("refused to store explicit habit containing secret".to_string());
        }
        let key = format!("proc:{}", short_hash(&format!("{pattern}\n{action}")));
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO global_memory (
                entry_key, tier, title_or_pattern, content, source, status,
                confirmed_occurrences, rejected_occurrences, decay_half_life_days,
                created_at_ms, updated_at_ms
             ) VALUES (?1, 'procedural', ?2, ?3, 'explicit_instruction', 'active', ?4, 0, 0, ?5, ?5)
             ON CONFLICT(entry_key) DO UPDATE SET
                content = excluded.content,
                source = 'explicit_instruction',
                status = 'active',
                updated_at_ms = excluded.updated_at_ms",
            params![
                key,
                pattern,
                action,
                i64::from(PROCEDURAL_PROMOTION_THRESHOLD),
                now_ms
            ],
        )
        .map_err(|err| err.to_string())?;
        read_entry_by_key(&conn, &key)?
            .ok_or_else(|| "failed to read back explicit habit entry".to_string())
    }

    /// Mark an entry as `Revoked` so it is never recalled again.
    pub fn revoke_entry(&self, entry_key: &str, now_ms: i64) -> Result<bool, String> {
        let conn = self.conn()?;
        let affected = conn
            .execute(
                "UPDATE global_memory SET status = 'revoked', updated_at_ms = ?2 WHERE entry_key = ?1",
                params![entry_key.trim(), now_ms],
            )
            .map_err(|err| err.to_string())?;
        Ok(affected > 0)
    }

    /// Recall relevant global memory across all 3 tiers:
    /// - Semantic facts (non-revoked),
    /// - Procedural habits (`status == Active` ONLY; candidates < 3 never recall),
    /// - Episodic notes ranked by lexical/CJK-2gram overlap × exponential time decay.
    pub fn recall_for_prompt(
        &self,
        query: &str,
        now_ms: i64,
        max_episodic: usize,
        max_procedural: usize,
    ) -> GlobalMemoryRecall {
        let Ok(conn) = self.conn() else {
            return GlobalMemoryRecall::default();
        };
        let Ok(entries) = list_all_entries(&conn) else {
            return GlobalMemoryRecall::default();
        };
        let q_tokens = tokenize_for_recall(query);

        let mut semantic = Vec::new();
        let mut procedural = Vec::new();
        let mut episodic_scored: Vec<(f64, GlobalMemoryEntry)> = Vec::new();

        for entry in entries {
            if entry.status == HabitStatus::Revoked {
                continue;
            }
            match entry.tier {
                MemoryTier::Semantic => {
                    if entry.status == HabitStatus::Active {
                        semantic.push(entry);
                    }
                }
                MemoryTier::Procedural => {
                    if entry.status == HabitStatus::Active {
                        let score = token_overlap(&q_tokens, &entry.title_or_pattern)
                            + token_overlap(&q_tokens, &entry.content);
                        if score > 0 || entry.source.is_explicit() {
                            procedural.push((score, entry));
                        }
                    }
                }
                MemoryTier::Episodic => {
                    if entry.status == HabitStatus::Active {
                        let age_days =
                            (now_ms.saturating_sub(entry.updated_at_ms) as f64 / MS_PER_DAY)
                                .max(0.0);
                        let half_life = (entry.decay_half_life_days.max(1)) as f64;
                        let decay = 0.5_f64.powf(age_days / half_life);
                        let overlap = token_overlap(&q_tokens, &entry.content) as f64;
                        let score = (1.0 + overlap * 2.0) * decay;
                        episodic_scored.push((score, entry));
                    }
                }
            }
        }

        procedural.sort_by(|a, b| {
            b.1.source
                .is_explicit()
                .cmp(&a.1.source.is_explicit())
                .then_with(|| b.0.cmp(&a.0))
                .then_with(|| b.1.confirmed_occurrences.cmp(&a.1.confirmed_occurrences))
        });
        episodic_scored.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.1.updated_at_ms.cmp(&a.1.updated_at_ms))
        });

        let mut lines = Vec::new();
        let mut entry_ids = Vec::new();

        if !semantic.is_empty() {
            lines.push("Semantic facts:".to_string());
            for entry in semantic.into_iter().take(6) {
                lines.push(format!("- {}: {}", entry.title_or_pattern, entry.content));
                entry_ids.push(entry.entry_key);
            }
        }
        if !procedural.is_empty() && max_procedural > 0 {
            lines.push("Verified habits:".to_string());
            for (_, entry) in procedural.into_iter().take(max_procedural) {
                lines.push(format!(
                    "- When [{}] -> {} (confirmed x{})",
                    entry.title_or_pattern, entry.content, entry.confirmed_occurrences
                ));
                entry_ids.push(entry.entry_key);
            }
        }
        if !episodic_scored.is_empty() && max_episodic > 0 {
            lines.push("Recent context:".to_string());
            for (_, entry) in episodic_scored.into_iter().take(max_episodic) {
                lines.push(format!("- {}", entry.content));
                entry_ids.push(entry.entry_key);
            }
        }

        if lines.is_empty() {
            GlobalMemoryRecall::default()
        } else {
            GlobalMemoryRecall {
                entry_ids,
                text: lines.join("\n"),
            }
        }
    }
}

fn read_entry_by_key(conn: &Connection, key: &str) -> Result<Option<GlobalMemoryEntry>, String> {
    conn.query_row(
        "SELECT entry_key, tier, title_or_pattern, content, source, status,
                confirmed_occurrences, rejected_occurrences, decay_half_life_days,
                created_at_ms, updated_at_ms
         FROM global_memory WHERE entry_key = ?1",
        params![key],
        row_to_entry,
    )
    .optional()
    .map_err(|err| err.to_string())
}

fn list_all_entries(conn: &Connection) -> Result<Vec<GlobalMemoryEntry>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT entry_key, tier, title_or_pattern, content, source, status,
                    confirmed_occurrences, rejected_occurrences, decay_half_life_days,
                    created_at_ms, updated_at_ms
             FROM global_memory",
        )
        .map_err(|err| err.to_string())?;
    let rows = stmt
        .query_map([], row_to_entry)
        .map_err(|err| err.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|err| err.to_string())?);
    }
    Ok(out)
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<GlobalMemoryEntry> {
    let tier_s: String = row.get(1)?;
    let source_s: String = row.get(4)?;
    let status_s: String = row.get(5)?;
    let confirmed: i64 = row.get(6)?;
    let rejected: i64 = row.get(7)?;
    let half_life: i64 = row.get(8)?;
    Ok(GlobalMemoryEntry {
        entry_key: row.get(0)?,
        tier: MemoryTier::from_str_db(&tier_s),
        title_or_pattern: row.get(2)?,
        content: row.get(3)?,
        source: ProfileSource::from_str_db(&source_s),
        status: HabitStatus::from_str_db(&status_s),
        confirmed_occurrences: u32::try_from(confirmed.max(0)).unwrap_or(0),
        rejected_occurrences: u32::try_from(rejected.max(0)).unwrap_or(0),
        decay_half_life_days: u32::try_from(half_life.max(0)).unwrap_or(0),
        created_at_ms: row.get(9)?,
        updated_at_ms: row.get(10)?,
    })
}

fn short_hash(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn is_cjk(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
        || ('\u{3400}'..='\u{4DBF}').contains(&c)
        || ('\u{3040}'..='\u{30FF}').contains(&c)
}

fn tokenize_for_recall(text: &str) -> HashSet<String> {
    let mut tokens = HashSet::new();
    let mut cjk_run = Vec::new();
    let mut ascii_buf = String::new();

    let flush_cjk = |run: &mut Vec<char>, out: &mut HashSet<String>| {
        if run.len() == 1 {
            out.insert(run[0].to_string());
        } else {
            for win in run.windows(2) {
                out.insert(win.iter().collect());
            }
        }
        run.clear();
    };
    let flush_ascii = |buf: &mut String, out: &mut HashSet<String>| {
        if buf.len() >= 2 {
            out.insert(buf.to_ascii_lowercase());
        }
        buf.clear();
    };

    for ch in text.chars() {
        if is_cjk(ch) {
            flush_ascii(&mut ascii_buf, &mut tokens);
            cjk_run.push(ch);
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            flush_cjk(&mut cjk_run, &mut tokens);
            ascii_buf.push(ch);
        } else {
            flush_cjk(&mut cjk_run, &mut tokens);
            flush_ascii(&mut ascii_buf, &mut tokens);
        }
    }
    flush_cjk(&mut cjk_run, &mut tokens);
    flush_ascii(&mut ascii_buf, &mut tokens);
    tokens
}

fn token_overlap(query_tokens: &HashSet<String>, text: &str) -> usize {
    if query_tokens.is_empty() {
        return 0;
    }
    tokenize_for_recall(text)
        .intersection(query_tokens)
        .count()
}

#[cfg(test)]
#[path = "personal_profile_tests.rs"]
mod tests;
