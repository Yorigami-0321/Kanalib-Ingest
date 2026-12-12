//! I2 规则层：共享规则 crate 提供配置/匹配，入库服务保留完整十步决策。
//!
//! 文件解析失败必须拒绝启动；决策异常一律 review，不允许 fail-open。

use std::collections::HashSet;

use anyhow::Result;
use rusqlite::{OptionalExtension, params};

use crate::source::{AiType, Rating};

pub use kanalib_rules::{
    AiRules, Blacklist, CONTENT_TAG_EXCLUDES, ComboRule, Decision, DedupRules, LoadedRules,
    R18G_TAGS, RatingRules, RuleConfig, RuleOutcome, RulesSection, SizeRules, TagBudget,
    author_blacklisted, blacklist_hits, combo_hits, compare_versions, config_hash,
    content_tag_count, content_tag_values, has_r18g_tag, is_content_tag, load_file, load_str,
    normalize_tag, watch_hits,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSubject {
    pub source: String,
    pub source_enabled: bool,
    pub author_external_id: Option<String>,
    pub rating: Rating,
    pub x_restrict: Option<i64>,
    pub sanity_level: Option<i64>,
    pub restriction_attributes: Vec<String>,
    pub ai: AiType,
    pub tags: Vec<(String, Option<String>)>,
    /// 本轮判定前是否已经跑过模型补标；组合条件只在补标前要求补一次，避免反复触发。
    pub tagged: bool,
    pub tag_count: usize,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub sha1: Option<String>,
    pub item_id: String,
}

pub struct DecisionInput<'a> {
    pub db: &'a crate::db::Db,
    pub config: &'a RuleConfig,
    pub subject: &'a RuleSubject,
}

pub fn evaluate(input: DecisionInput<'_>) -> Result<RuleOutcome> {
    let config = input.config;
    let subject = input.subject;
    let mut matched = Vec::new();

    if !subject.source_enabled {
        return Ok(RuleOutcome::block("source disabled", matched));
    }
    if let Some(author) = subject.author_external_id.as_ref()
        && author_blacklisted(config, std::slice::from_ref(author)).is_some()
    {
        matched.push(format!("user:{author}"));
        return Ok(RuleOutcome::block("author blacklist", matched));
    }
    if subject.ai == AiType::Ai && !config.rules.ai.allow {
        matched.push("ai:generated".to_string());
        return Ok(RuleOutcome::block("ai generation disabled", matched));
    }

    let tags = subject
        .tags
        .iter()
        .flat_map(|(name, translated)| content_tag_values(name, translated.as_deref()))
        .collect::<HashSet<_>>();

    if let Some(reason) = hard_r18g_reason(subject, &tags) {
        matched.push(reason);
        return Ok(RuleOutcome::block("r18g", matched));
    }
    // 三路字段全缺时不能当全年龄放行；sanity 只是兜底信号，转 review。
    if subject.rating == Rating::Unknown
        && subject.x_restrict.is_none()
        && subject.sanity_level.unwrap_or(0) >= config.rules.rating.sanity_review_threshold
    {
        matched.push("rating:sanity".to_string());
        return Ok(RuleOutcome::review("rating sanity review", matched));
    }

    let rating = match (subject.rating, subject.x_restrict) {
        (Rating::Unknown, Some(0)) => "all",
        (Rating::Unknown, Some(1)) => "r18",
        (Rating::Unknown, Some(2)) => "r18g",
        (Rating::All, _) => "all",
        (Rating::R18, _) => "r18",
        (Rating::R18G, _) => "r18g",
        (Rating::Unknown, _) => "unknown",
    };
    if config
        .rules
        .rating
        .block
        .iter()
        .any(|value| value == rating)
    {
        matched.push(format!("rating:{rating}"));
        return Ok(RuleOutcome::block("rating blocked", matched));
    }
    if rating == "unknown" {
        matched.push("rating:unknown".to_string());
        return Ok(RuleOutcome::review("rating unknown", matched));
    }
    if !config
        .rules
        .rating
        .allow
        .iter()
        .any(|value| value == rating)
    {
        matched.push(format!("rating:{rating}"));
        return Ok(RuleOutcome::block("rating not allowed", matched));
    }

    let mut hits = blacklist_hits(config, &tags);
    if !hits.is_empty() {
        matched.extend(hits);
        return Ok(RuleOutcome::block("tag blacklist", matched));
    }

    let combos = combo_hits(config, &tags);
    if !combos.is_empty() {
        // 同一作品可能同时命中 block 与 review 的组合；取更严的那个。
        let action = if combos.iter().any(|(combo, _)| combo.action == "block") {
            "block"
        } else {
            "review"
        };
        matched.extend(combos.iter().map(|(_, hit)| hit.clone()));
        return Ok(policy_outcome(action, "combo rule", matched));
    }

    if config.rules.dedup.enabled && duplicate_exists(input.db, subject)? {
        matched.push("dedup:sha1".to_string());
        return Ok(policy_outcome(
            &config.rules.dedup.on_conflict,
            "duplicate hash",
            matched,
        ));
    }

    hits = watch_hits(config, &tags);
    if !hits.is_empty() {
        let reason = hits.join(", ");
        matched.extend(hits);
        return Ok(RuleOutcome::review(reason, matched));
    }
    if subject.width < config.rules.size.min_width || subject.height < config.rules.size.min_height
    {
        matched.push("size:low".to_string());
        return Ok(policy_outcome(
            &config.rules.size.on_fail,
            "size below minimum",
            matched,
        ));
    }
    if subject.bytes == 0 {
        matched.push("size:empty".to_string());
        return Ok(policy_outcome(
            &config.rules.size.on_fail,
            "empty image",
            matched,
        ));
    }

    // 组合条件依赖标签，排在去重/观察词/尺寸之后：这几条已有终态，没必要为它们白跑一次模型。
    if combo_needs_tags(config, subject, &tags) {
        return Ok(RuleOutcome {
            decision: Decision::Review,
            reason: "combo rule needs tags".to_string(),
            matched,
            needs_tagging: true,
        });
    }

    if content_tag_count(config, &subject.tags) < config.rules.tag_budget.min_tags {
        return Ok(RuleOutcome {
            decision: Decision::Review,
            reason: "tag budget short".to_string(),
            matched,
            needs_tagging: true,
        });
    }

    matched.clear();
    Ok(RuleOutcome::allow("all rules passed"))
}

/// `dedup.on_conflict` / `size.on_fail` 在校验层只允许 block|review。
fn policy_outcome(policy: &str, reason: &str, matched: Vec<String>) -> RuleOutcome {
    if policy == "review" {
        RuleOutcome::review(reason, matched)
    } else {
        RuleOutcome::block(reason, matched)
    }
}

fn combo_needs_tags(config: &RuleConfig, subject: &RuleSubject, tags: &HashSet<String>) -> bool {
    !subject.tagged
        && config.rules.blacklist.combos.iter().any(|combo| {
            combo.needs_tags
                && !combo
                    .any
                    .iter()
                    .chain(combo.none.iter())
                    .map(|rule| normalize_tag(rule))
                    .any(|rule| tags.contains(&rule))
        })
}

fn hard_r18g_reason(subject: &RuleSubject, tags: &HashSet<String>) -> Option<String> {
    if subject.rating == Rating::R18G || subject.x_restrict == Some(2) {
        return Some("rating:x_restrict".to_string());
    }
    if has_r18g_tag(tags) {
        return Some("rating:tag".to_string());
    }
    if subject
        .restriction_attributes
        .iter()
        .any(|attribute| normalize_tag(attribute) == "r18g")
    {
        return Some("rating:restriction".to_string());
    }
    None
}

fn duplicate_exists(db: &crate::db::Db, subject: &RuleSubject) -> Result<bool> {
    let Some(sha1) = subject.sha1.as_deref().filter(|value| !value.is_empty()) else {
        return Ok(false);
    };
    // 只在“已有更早的同哈希条目”时判重；否则同一批 pending 的两条会互相判重、双双丢弃。
    let existing: Option<String> = db
        .connection()
        .query_row(
            "SELECT earlier.id
               FROM items earlier
               JOIN items subject ON subject.id = ?2
              WHERE earlier.sha1 = ?1
                AND earlier.id <> subject.id
                AND (earlier.created_at < subject.created_at
                     OR (earlier.created_at = subject.created_at AND earlier.id < subject.id))
              LIMIT 1",
            params![sha1, subject.item_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(existing.is_some())
}
