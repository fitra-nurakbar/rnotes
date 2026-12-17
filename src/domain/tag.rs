use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagSummary {
    pub id: String,
    pub name: String,
    pub note_count: usize,
    pub expanded: bool,
    pub icon: String,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Flattened tree row ready for rendering in the Slint Sidebar with folder hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagTreeNode {
    pub id: String,
    pub full_name: String,
    pub display_name: String,
    pub depth: usize,
    pub note_count: usize,
    pub has_children: bool,
    pub expanded: bool,
    pub icon: String,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Builds a hierarchical Standard Notes style `#parent/child` tag tree, synthesizing
/// virtual parent folders if only `#work/2026` exists, floating favorites first per level,
/// and honoring collapsed folders.
pub fn build_tag_tree(tags: &[TagSummary], active_note_tags: &[Vec<String>]) -> Vec<TagTreeNode> {
    let mut summary_map: HashMap<String, &TagSummary> = HashMap::new();
    let mut all_paths: BTreeMap<String, ()> = BTreeMap::new();

    for t in tags {
        summary_map.insert(t.name.to_lowercase(), t);
        let segments: Vec<&str> = t.name.split('/').filter(|s| !s.is_empty()).collect();
        let mut accum = String::new();
        for seg in segments {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(&seg.to_lowercase());
            all_paths.insert(accum.clone(), ());
        }
    }

    let path_list: Vec<String> = all_paths.into_keys().collect();
    let mut children_map: HashMap<String, Vec<String>> = HashMap::new();
    for p in &path_list {
        let parent = p
            .rsplit_once('/')
            .map(|(par, _)| par.to_string())
            .unwrap_or_default();
        children_map.entry(parent).or_default().push(p.clone());
    }

    for siblings in children_map.values_mut() {
        siblings.sort_by(|a, b| {
            let fav_a = summary_map.get(a).is_some_and(|s| s.favorite);
            let fav_b = summary_map.get(b).is_some_and(|s| s.favorite);
            fav_b.cmp(&fav_a).then_with(|| a.cmp(b))
        });
    }

    fn emit_subtree(
        parent: &str,
        children_map: &HashMap<String, Vec<String>>,
        summary_map: &HashMap<String, &TagSummary>,
        active_note_tags: &[Vec<String>],
        out: &mut Vec<TagTreeNode>,
    ) {
        let Some(children) = children_map.get(parent) else {
            return;
        };
        for full in children {
            let summary = summary_map.get(full).copied();
            let depth = full.chars().filter(|&c| c == '/').count();
            let display_name = full
                .rsplit_once('/')
                .map(|(_, leaf)| leaf.to_string())
                .unwrap_or_else(|| full.clone());

            let prefix = format!("{full}/");
            let hierarchical_count = active_note_tags
                .iter()
                .filter(|nt| {
                    nt.iter().any(|t| {
                        t.eq_ignore_ascii_case(full) || t.to_lowercase().starts_with(&prefix)
                    })
                })
                .count();

            let expanded = summary.is_none_or(|s| s.expanded);
            let has_children = children_map.get(full).is_some_and(|c| !c.is_empty());

            out.push(TagTreeNode {
                id: summary.map_or_else(String::new, |s| s.id.clone()),
                full_name: full.clone(),
                display_name,
                depth,
                note_count: hierarchical_count,
                has_children,
                expanded,
                icon: summary.map_or_else(String::new, |s| s.icon.clone()),
                favorite: summary.is_some_and(|s| s.favorite),
                created_at: summary.map_or(0, |s| s.created_at),
                updated_at: summary.map_or(0, |s| s.updated_at),
            });

            if expanded {
                emit_subtree(full, children_map, summary_map, active_note_tags, out);
            }
        }
    }

    let mut out = Vec::with_capacity(path_list.len());
    emit_subtree("", &children_map, &summary_map, active_note_tags, &mut out);
    out
}

/// Suggests up to `limit` existing tags matching `raw_draft` that are not yet attached to the note.
pub fn autocomplete_tags(
    all_tags: &[TagSummary],
    attached: &[String],
    raw_draft: &str,
    limit: usize,
) -> Vec<String> {
    let needle = raw_draft.trim().trim_start_matches('#').to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut matches: Vec<String> = all_tags
        .iter()
        .map(|t| t.name.clone())
        .filter(|name| {
            name.to_lowercase().contains(&needle)
                && !attached
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(name))
        })
        .collect();

    // Prioritize prefix matches before substring matches
    matches.sort_by(|a, b| {
        let a_pref = a.to_lowercase().starts_with(&needle);
        let b_pref = b.to_lowercase().starts_with(&needle);
        b_pref.cmp(&a_pref).then_with(|| a.cmp(b))
    });
    matches.truncate(limit);
    matches
}

/// Normalizes a single tag token into Standard Notes style lowercase slug
/// (preserving `/`, `-`, `_`, `.`, and alphanumeric characters).
pub fn normalize_tag_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('#').trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = false;
    let mut prev_slash = false;

    for ch in trimmed.chars() {
        if ch == '/' {
            if !out.is_empty() && !prev_slash {
                out.push('/');
                prev_slash = true;
                prev_dash = false;
            }
        } else if ch.is_alphanumeric() || ch == '_' || ch == '.' {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            prev_dash = false;
            prev_slash = false;
        } else if (ch.is_whitespace() || ch == '-') && !out.is_empty() && !prev_dash && !prev_slash
        {
            out.push('-');
            prev_dash = true;
        }
    }

    let clean = out.trim_matches('-').trim_matches('/').to_string();
    if clean.is_empty() { None } else { Some(clean) }
}

/// Parses comma-separated tag input into normalized unique tag names.
pub fn parse_tag_inputs(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for part in raw.split(',') {
        if let Some(tag) = normalize_tag_name(part)
            && !result.contains(&tag)
        {
            result.push(tag);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_parses_tags_cleanly() {
        assert_eq!(
            normalize_tag_name("  #Rust Lang  "),
            Some("rust-lang".into())
        );
        assert_eq!(
            normalize_tag_name("#work/2026/q4"),
            Some("work/2026/q4".into())
        );
        assert_eq!(normalize_tag_name("   ###   "), None);

        let parsed = parse_tag_inputs("#Rust, linux desktop, #rust");
        assert_eq!(parsed, vec!["rust", "linux-desktop"]);
    }

    #[test]
    fn builds_nested_tag_tree_with_collapsible_folders_and_subtag_counts() {
        let summaries = vec![
            TagSummary {
                id: "1".into(),
                name: "alpha".into(),
                note_count: 1,
                expanded: true,
                icon: String::new(),
                favorite: false,
                created_at: 100,
                updated_at: 100,
            },
            TagSummary {
                id: "2".into(),
                name: "work".into(),
                note_count: 1,
                expanded: true,
                icon: "check".into(),
                favorite: true,
                created_at: 100,
                updated_at: 200,
            },
            TagSummary {
                id: "3".into(),
                name: "work/2026/sprint".into(),
                note_count: 1,
                expanded: true,
                icon: String::new(),
                favorite: false,
                created_at: 100,
                updated_at: 100,
            },
        ];
        let note_tags = vec![
            vec!["work/2026/sprint".to_string()],
            vec!["work".to_string()],
        ];

        let tree = build_tag_tree(&summaries, &note_tags);
        assert_eq!(tree.len(), 4); // `work` (favorite floats first), `work/2026`, `work/2026/sprint`, `alpha`
        assert_eq!(tree[0].full_name, "work");
        assert!(tree[0].favorite);
        assert_eq!(tree[0].icon, "check");
        assert_eq!(tree[0].note_count, 2); // Includes child note!
        assert!(tree[0].has_children);
        assert_eq!(tree[1].display_name, "2026");
        assert_eq!(tree[1].depth, 1);
        assert_eq!(tree[2].display_name, "sprint");
        assert_eq!(tree[2].depth, 2);
        assert_eq!(tree[3].full_name, "alpha");

        // Collapse root `work` -> descendants hidden
        let mut collapsed = summaries.clone();
        collapsed[1].expanded = false;
        let collapsed_tree = build_tag_tree(&collapsed, &note_tags);
        assert_eq!(collapsed_tree.len(), 2); // `work` + `alpha`
    }
}
