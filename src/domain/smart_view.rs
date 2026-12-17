use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::note::Note;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SmartFilterRules {
    pub query: String,
    pub include_tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    pub note_type: Option<String>,
    pub only_unchecked_tasks: bool,
    pub only_starred: bool,
    pub only_pinned: bool,
    pub include_archived: bool,
    pub updated_within_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SmartView {
    pub id: String,
    pub name: String,
    pub rules: SmartFilterRules,
    pub created_at: i64,
}

impl SmartView {
    pub fn new(name: impl Into<String>, rules: SmartFilterRules, now_ms: i64) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            rules,
            created_at: now_ms,
        }
    }

    pub fn matches(&self, note: &Note, now_ms: i64) -> bool {
        if note.trashed {
            return false;
        }
        if note.archived && !self.rules.include_archived {
            return false;
        }
        if self.rules.only_starred && !note.starred {
            return false;
        }
        if self.rules.only_pinned && !note.pinned {
            return false;
        }
        if let Some(ref kind) = self.rules.note_type
            && !kind.is_empty()
            && note.note_type.as_str() != kind
        {
            return false;
        }
        if self.rules.only_unchecked_tasks {
            let (done, total) = note.checklist_counts();
            if total == 0 || done >= total {
                return false;
            }
        }
        if let Some(days) = self.rules.updated_within_days
            && days > 0
        {
            let cutoff = now_ms - i64::from(days) * 86_400_000;
            if note.updated_at < cutoff {
                return false;
            }
        }

        // Include tags (supports hierarchical prefix match: `#work` matches `#work` & `#work/2026`)
        for req_tag in &self.rules.include_tags {
            let prefix = format!("{req_tag}/");
            let has_match = note.tags.iter().any(|t| {
                t.eq_ignore_ascii_case(req_tag)
                    || t.to_lowercase().starts_with(&prefix.to_lowercase())
            });
            if !has_match {
                return false;
            }
        }

        for ex_tag in &self.rules.exclude_tags {
            let prefix = format!("{ex_tag}/");
            let excluded = note.tags.iter().any(|t| {
                t.eq_ignore_ascii_case(ex_tag)
                    || t.to_lowercase().starts_with(&prefix.to_lowercase())
            });
            if excluded {
                return false;
            }
        }

        let q = self.rules.query.trim().to_lowercase();
        if !q.is_empty() {
            let in_title = note.title.to_lowercase().contains(&q);
            let in_body = note.content.to_lowercase().contains(&q);
            if !in_title && !in_body {
                return false;
            }
        }

        true
    }

    /// Parses a concise rule expression entered by the user, e.g.:
    /// `"#work -#done is:unchecked is:starred type:tasks days:7 sprint"`
    pub fn from_dsl(name: &str, dsl: &str, now_ms: i64) -> Self {
        let mut rules = SmartFilterRules::default();
        let mut free_words = Vec::new();

        for tok in dsl.split_whitespace() {
            if let Some(tag) = tok.strip_prefix("-#") {
                if !tag.is_empty() {
                    rules.exclude_tags.push(tag.to_lowercase());
                }
            } else if let Some(tag) = tok.strip_prefix('#') {
                if !tag.is_empty() {
                    rules.include_tags.push(tag.to_lowercase());
                }
            } else if tok.eq_ignore_ascii_case("is:unchecked")
                || tok.eq_ignore_ascii_case("is:open")
            {
                rules.only_unchecked_tasks = true;
            } else if tok.eq_ignore_ascii_case("is:starred") {
                rules.only_starred = true;
            } else if tok.eq_ignore_ascii_case("is:pinned") {
                rules.only_pinned = true;
            } else if tok.eq_ignore_ascii_case("is:archived") {
                rules.include_archived = true;
            } else if let Some(kind) = tok.strip_prefix("type:") {
                if !kind.is_empty() {
                    rules.note_type = Some(kind.to_lowercase());
                }
            } else if let Some(days_str) = tok.strip_prefix("days:") {
                if let Ok(d) = days_str.parse::<u32>() {
                    rules.updated_within_days = Some(d);
                }
            } else {
                free_words.push(tok);
            }
        }

        rules.query = free_words.join(" ");
        Self::new(name.trim(), rules, now_ms)
    }

    pub fn to_dsl(&self) -> String {
        let mut parts = Vec::new();
        for t in &self.rules.include_tags {
            parts.push(format!("#{t}"));
        }
        for t in &self.rules.exclude_tags {
            parts.push(format!("-#{t}"));
        }
        if self.rules.only_unchecked_tasks {
            parts.push("is:unchecked".into());
        }
        if self.rules.only_starred {
            parts.push("is:starred".into());
        }
        if self.rules.only_pinned {
            parts.push("is:pinned".into());
        }
        if self.rules.include_archived {
            parts.push("is:archived".into());
        }
        if let Some(ref kind) = self.rules.note_type {
            parts.push(format!("type:{kind}"));
        }
        if let Some(d) = self.rules.updated_within_days {
            parts.push(format!("days:{d}"));
        }
        if !self.rules.query.is_empty() {
            parts.push(self.rules.query.clone());
        }
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::note::NoteType;

    #[test]
    fn parses_dsl_and_evaluates_hierarchical_smart_view() {
        let now = 1_700_000_000_000i64;
        let sv = SmartView::from_dsl(
            "Active Work Tasks",
            "#work -#archived is:unchecked days:7",
            now,
        );

        let mut matching = Note::new(
            NoteType::Markdown,
            false,
            vec!["work/2026".into()],
            now - 3_600_000,
        );
        matching.content = "- [ ] Ship Phase 7\n- [x] Plan".into();
        assert!(sv.matches(&matching, now));

        // Completed all tasks -> excluded by `is:unchecked`
        matching.content = "- [x] Ship Phase 7".into();
        assert!(!sv.matches(&matching, now));
    }
}
