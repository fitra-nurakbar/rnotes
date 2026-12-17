use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::Sha1;
use uuid::Uuid;

type HmacSha1 = Hmac<Sha1>;

// ============================================================================
// 1. TASK EDITOR (Standard Notes Dedicated Task List)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskEntry {
    pub id: String,
    pub text: String,
    pub completed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskDoc {
    pub tasks: Vec<TaskEntry>,
}

impl TaskDoc {
    pub fn parse_or_migrate(raw: &str) -> Self {
        if let Ok(doc) = serde_json::from_str::<Self>(raw) {
            return doc;
        }
        // Fallback: migrate Markdown `- [ ]` / `- [x]` lines into structured tasks!
        let mut tasks = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("- [ ] ")
                .or_else(|| trimmed.strip_prefix("* [ ] "))
            {
                tasks.push(TaskEntry {
                    id: Uuid::new_v4().to_string(),
                    text: rest.trim().to_string(),
                    completed: false,
                });
            } else if let Some(rest) = trimmed
                .strip_prefix("- [x] ")
                .or_else(|| trimmed.strip_prefix("- [X] "))
                .or_else(|| trimmed.strip_prefix("* [x] "))
            {
                tasks.push(TaskEntry {
                    id: Uuid::new_v4().to_string(),
                    text: rest.trim().to_string(),
                    completed: true,
                });
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                tasks.push(TaskEntry {
                    id: Uuid::new_v4().to_string(),
                    text: trimmed.trim_start_matches("- ").to_string(),
                    completed: false,
                });
            }
        }
        Self { tasks }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{\"tasks\":[]}".into())
    }

    pub fn to_markdown(&self) -> String {
        self.tasks
            .iter()
            .map(|t| {
                if t.completed {
                    format!("- [x] {}", t.text)
                } else {
                    format!("- [ ] {}", t.text)
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn counts(&self) -> (usize, usize) {
        let total = self.tasks.len();
        let done = self.tasks.iter().filter(|t| t.completed).count();
        (done, total)
    }

    pub fn add_task(&mut self, text: &str) -> bool {
        let clean = text.trim();
        if clean.is_empty() {
            return false;
        }
        self.tasks.insert(
            0,
            TaskEntry {
                id: Uuid::new_v4().to_string(),
                text: clean.to_string(),
                completed: false,
            },
        );
        true
    }

    pub fn toggle_task(&mut self, id: &str) -> bool {
        if let Some(item) = self.tasks.iter_mut().find(|t| t.id == id) {
            item.completed = !item.completed;
            // Keep open tasks above completed tasks like Standard Notes Task Editor
            self.tasks.sort_by_key(|t| t.completed);
            return true;
        }
        false
    }

    pub fn delete_task(&mut self, id: &str) -> bool {
        let before = self.tasks.len();
        self.tasks.retain(|t| t.id != id);
        self.tasks.len() != before
    }

    pub fn clear_completed(&mut self) -> usize {
        let before = self.tasks.len();
        self.tasks.retain(|t| !t.completed);
        before - self.tasks.len()
    }
}

// ============================================================================
// 2. AUTHENTICATOR / TOKENVAULT (RFC 6238 TOTP 2FA)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpAccount {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub secret: String,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
}

fn default_digits() -> u32 {
    6
}
fn default_period() -> u64 {
    30
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpDoc {
    pub accounts: Vec<TotpAccount>,
}

impl TotpDoc {
    pub fn parse_or_default(raw: &str) -> Self {
        if let Ok(doc) = serde_json::from_str::<Self>(raw)
            && !doc.accounts.is_empty()
        {
            return doc;
        }
        // Official Standard Notes TokenVault compatibility (`[{"service":...}]` or `{"entries":[...]}`)
        if let Ok(val) = serde_json::from_str::<Value>(raw) {
            let maybe_arr = val
                .as_array()
                .or_else(|| val.get("entries").and_then(Value::as_array))
                .or_else(|| val.get("accounts").and_then(Value::as_array));
            if let Some(arr) = maybe_arr {
                let mut accounts = Vec::new();
                for item in arr {
                    let Some(secret) = item.get("secret").and_then(Value::as_str) else {
                        continue;
                    };
                    let issuer = item
                        .get("issuer")
                        .or_else(|| item.get("service"))
                        .and_then(Value::as_str)
                        .unwrap_or("Service")
                        .to_string();
                    let account = item
                        .get("account")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let digits = item
                        .get("digits")
                        .and_then(Value::as_u64)
                        .map(|d| d as u32)
                        .unwrap_or(6);
                    let period = item.get("period").and_then(Value::as_u64).unwrap_or(30);
                    let id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| Uuid::new_v4().to_string());
                    accounts.push(TotpAccount {
                        id,
                        issuer,
                        account,
                        secret: secret.trim().to_ascii_uppercase(),
                        digits,
                        period,
                    });
                }
                return Self { accounts };
            }
        }
        Self::default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{\"accounts\":[]}".into())
    }

    /// Serializes into official Standard Notes TokenVault array schema (`[{"service":...}]`).
    pub fn to_sn_token_vault_json(&self) -> String {
        let entries: Vec<Value> = self
            .accounts
            .iter()
            .map(|a| {
                json!({
                    "id": a.id,
                    "service": a.issuer,
                    "account": a.account,
                    "secret": a.secret,
                    "digits": a.digits,
                    "period": a.period,
                    "notes": ""
                })
            })
            .collect();
        serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into())
    }

    pub fn add_account(&mut self, issuer: &str, account: &str, secret: &str) -> Result<(), String> {
        let clean_secret: String = secret
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        decode_base32(&clean_secret)?;
        self.accounts.push(TotpAccount {
            id: Uuid::new_v4().to_string(),
            issuer: if issuer.trim().is_empty() {
                "Service".into()
            } else {
                issuer.trim().into()
            },
            account: account.trim().into(),
            secret: clean_secret,
            digits: 6,
            period: 30,
        });
        Ok(())
    }

    pub fn remove_account(&mut self, id: &str) -> bool {
        let before = self.accounts.len();
        self.accounts.retain(|a| a.id != id);
        self.accounts.len() != before
    }
}

/// Decodes RFC 4648 Base32 secrets used by 2FA TOTP seeds.
pub fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    let clean = input.trim().trim_end_matches('=');
    if clean.is_empty() {
        return Err("Secret Base32 kosong".into());
    }
    let mut bits = 0u32;
    let mut bit_count = 0u32;
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);

    for ch in clean.chars() {
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u8) - b'A',
            '2'..='7' => (ch as u8) - b'2' + 26,
            _ => return Err(format!("Invalid Base32 character: '{ch}'")),
        };
        bits = (bits << 5) | u32::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Generates an RFC 6238 TOTP code `(formatted_code, seconds_remaining)` for `unix_secs`.
pub fn generate_totp_code(account: &TotpAccount, unix_secs: u64) -> Result<(String, u64), String> {
    let key = decode_base32(&account.secret)?;
    let period = account.period.max(1);
    let counter = unix_secs / period;
    let remaining = period - (unix_secs % period);

    let mut mac = HmacSha1::new_from_slice(&key).map_err(|e| format!("HMAC error: {e}"))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset] & 0x7f)) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let digits = account.digits.clamp(6, 8);
    let modulo = 10u32.pow(digits);
    let raw = format!("{:0width$}", binary % modulo, width = digits as usize);
    let formatted = if raw.len() == 6 {
        format!("{} {}", &raw[..3], &raw[3..])
    } else {
        raw
    };

    Ok((formatted, remaining))
}

// ============================================================================
// 3. SUPER EDITOR (Block-Based Structured Document + Slash Commands)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SuperBlockType {
    Heading1,
    Heading2,
    Paragraph,
    Checklist,
    Callout,
    Toggle,
    Quote,
    Code,
    Divider,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuperBlock {
    pub id: String,
    pub block_type: SuperBlockType,
    pub text: String,
    #[serde(default)]
    pub checked: bool,
    #[serde(default = "default_true")]
    pub expanded: bool,
    #[serde(default)]
    pub secondary_text: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuperDoc {
    pub blocks: Vec<SuperBlock>,
}

impl SuperDoc {
    pub fn parse_or_migrate(raw: &str) -> Self {
        if let Ok(val) = serde_json::from_str::<Value>(raw) {
            if val.get("blocks").is_some()
                && let Ok(doc) = serde_json::from_value::<Self>(val.clone())
            {
                return doc;
            }
            // Official Standard Notes Super Editor Lexical AST (`{"root":{"children":[...]}}`)
            if let Some(children) = val
                .get("root")
                .and_then(|r| r.get("children"))
                .and_then(Value::as_array)
            {
                let blocks = parse_lexical_nodes(children);
                if !blocks.is_empty() {
                    return Self { blocks };
                }
            }
        }
        let mut blocks = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (block_type, text, checked) = if let Some(h) = trimmed.strip_prefix("# ") {
                (SuperBlockType::Heading1, h.to_string(), false)
            } else if let Some(h) = trimmed.strip_prefix("## ") {
                (SuperBlockType::Heading2, h.to_string(), false)
            } else if let Some(t) = trimmed
                .strip_prefix("- [x] ")
                .or_else(|| trimmed.strip_prefix("- [X] "))
            {
                (SuperBlockType::Checklist, t.to_string(), true)
            } else if let Some(t) = trimmed.strip_prefix("- [ ] ") {
                (SuperBlockType::Checklist, t.to_string(), false)
            } else if let Some(q) = trimmed.strip_prefix("> ") {
                (SuperBlockType::Quote, q.to_string(), false)
            } else if trimmed == "---" {
                (SuperBlockType::Divider, String::new(), false)
            } else {
                (SuperBlockType::Paragraph, trimmed.to_string(), false)
            };

            blocks.push(SuperBlock {
                id: Uuid::new_v4().to_string(),
                block_type,
                text,
                checked,
                expanded: true,
                secondary_text: String::new(),
            });
        }

        if blocks.is_empty() {
            blocks.push(SuperBlock {
                id: Uuid::new_v4().to_string(),
                block_type: SuperBlockType::Paragraph,
                text: String::new(),
                checked: false,
                expanded: true,
                secondary_text: String::new(),
            });
        }
        Self { blocks }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{\"blocks\":[]}".into())
    }

    /// Parses slash-commands like `/h1 Title`, `/todo Task`, `/callout Tip`, `/toggle FAQ | Answer`, `/code fn main()`, `/hr`.
    pub fn add_block_from_slash(&mut self, raw_input: &str) {
        let trimmed = raw_input.trim();
        let (block_type, body) = if let Some(rest) = trimmed.strip_prefix("/h1") {
            (SuperBlockType::Heading1, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/h2") {
            (SuperBlockType::Heading2, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/todo") {
            (SuperBlockType::Checklist, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/callout") {
            (SuperBlockType::Callout, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/toggle") {
            (SuperBlockType::Toggle, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/quote") {
            (SuperBlockType::Quote, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/code") {
            (SuperBlockType::Code, rest.trim())
        } else if trimmed == "/hr" || trimmed == "/divider" {
            (SuperBlockType::Divider, "")
        } else {
            (SuperBlockType::Paragraph, trimmed)
        };

        let (primary, secondary) = if block_type == SuperBlockType::Toggle {
            body.split_once('|')
                .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
                .unwrap_or_else(|| (body.to_string(), "Details...".to_string()))
        } else {
            (body.to_string(), String::new())
        };

        self.blocks.push(SuperBlock {
            id: Uuid::new_v4().to_string(),
            block_type,
            text: primary,
            checked: false,
            expanded: true,
            secondary_text: secondary,
        });
    }

    pub fn move_block(&mut self, id: &str, delta: isize) -> bool {
        let Some(idx) = self.blocks.iter().position(|b| b.id == id) else {
            return false;
        };
        let next = idx as isize + delta;
        if next < 0 || next >= self.blocks.len() as isize {
            return false;
        }
        self.blocks.swap(idx, next as usize);
        true
    }

    pub fn to_markdown(&self) -> String {
        self.blocks
            .iter()
            .map(|b| match b.block_type {
                SuperBlockType::Heading1 => format!("# {}", b.text),
                SuperBlockType::Heading2 => format!("## {}", b.text),
                SuperBlockType::Paragraph => b.text.clone(),
                SuperBlockType::Checklist => {
                    if b.checked {
                        format!("- [x] {}", b.text)
                    } else {
                        format!("- [ ] {}", b.text)
                    }
                }
                SuperBlockType::Callout => format!("> **Note:** {}", b.text),
                SuperBlockType::Toggle => format!("### {}\n{}", b.text, b.secondary_text),
                SuperBlockType::Quote => format!("> {}", b.text),
                SuperBlockType::Code => format!("```\n{}\n```", b.text),
                SuperBlockType::Divider => "---".to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// Exports blocks into official Standard Notes Super Editor **Lexical JSON** (`root.children`).
    pub fn to_sn_lexical_json(&self) -> String {
        let text_node = |txt: &str| -> Value {
            json!({
                "detail": 0,
                "format": 0,
                "mode": "normal",
                "style": "",
                "text": txt,
                "type": "text",
                "version": 1
            })
        };

        let children: Vec<Value> = self
            .blocks
            .iter()
            .map(|b| match b.block_type {
                SuperBlockType::Heading1 | SuperBlockType::Heading2 => {
                    let tag = if b.block_type == SuperBlockType::Heading1 {
                        "h1"
                    } else {
                        "h2"
                    };
                    json!({
                        "children": [text_node(&b.text)],
                        "direction": "ltr",
                        "format": "",
                        "indent": 0,
                        "type": "heading",
                        "tag": tag,
                        "version": 1
                    })
                }
                SuperBlockType::Paragraph => json!({
                    "children": [text_node(&b.text)],
                    "direction": "ltr",
                    "format": "",
                    "indent": 0,
                    "type": "paragraph",
                    "version": 1
                }),
                SuperBlockType::Checklist => json!({
                    "children": [{
                        "children": [text_node(&b.text)],
                        "checked": b.checked,
                        "direction": "ltr",
                        "format": "",
                        "indent": 0,
                        "type": "listitem",
                        "value": 1,
                        "version": 1
                    }],
                    "direction": "ltr",
                    "format": "",
                    "indent": 0,
                    "listType": "check",
                    "start": 1,
                    "tag": "ul",
                    "type": "list",
                    "version": 1
                }),
                SuperBlockType::Quote | SuperBlockType::Callout => json!({
                    "children": [text_node(&b.text)],
                    "direction": "ltr",
                    "format": "",
                    "indent": 0,
                    "type": "quote",
                    "version": 1
                }),
                SuperBlockType::Toggle => json!({
                    "children": [
                        {
                            "children": [text_node(&b.text)],
                            "type": "collapsible-title",
                            "version": 1
                        },
                        {
                            "children": [{
                                "children": [text_node(&b.secondary_text)],
                                "type": "paragraph",
                                "version": 1
                            }],
                            "type": "collapsible-content",
                            "version": 1
                        }
                    ],
                    "open": b.expanded,
                    "type": "collapsible-container",
                    "version": 1
                }),
                SuperBlockType::Code => json!({
                    "children": [text_node(&b.text)],
                    "direction": "ltr",
                    "format": "",
                    "indent": 0,
                    "language": "rust",
                    "type": "code",
                    "version": 1
                }),
                SuperBlockType::Divider => json!({
                    "type": "horizontalrule",
                    "version": 1
                }),
            })
            .collect();

        let lexical = json!({
            "root": {
                "children": children,
                "direction": "ltr",
                "format": "",
                "indent": 0,
                "type": "root",
                "version": 1
            }
        });
        serde_json::to_string(&lexical).unwrap_or_default()
    }
}

fn extract_lexical_text(node: &Value) -> String {
    if let Some(t) = node.get("text").and_then(Value::as_str) {
        return t.to_string();
    }
    if node.get("type").and_then(Value::as_str) == Some("linebreak") {
        return "\n".to_string();
    }
    if let Some(children) = node.get("children").and_then(Value::as_array) {
        return children
            .iter()
            .map(extract_lexical_text)
            .collect::<Vec<_>>()
            .join("");
    }
    String::new()
}

fn parse_lexical_nodes(nodes: &[Value]) -> Vec<SuperBlock> {
    let mut blocks = Vec::new();
    for node in nodes {
        let ntype = node.get("type").and_then(Value::as_str).unwrap_or("");
        match ntype {
            "heading" => {
                let tag = node.get("tag").and_then(Value::as_str).unwrap_or("h1");
                let btype = if tag == "h1" {
                    SuperBlockType::Heading1
                } else {
                    SuperBlockType::Heading2
                };
                blocks.push(SuperBlock {
                    id: Uuid::new_v4().to_string(),
                    block_type: btype,
                    text: extract_lexical_text(node),
                    checked: false,
                    expanded: true,
                    secondary_text: String::new(),
                });
            }
            "list" => {
                let is_check = node.get("listType").and_then(Value::as_str) == Some("check");
                if let Some(items) = node.get("children").and_then(Value::as_array) {
                    for li in items {
                        let checked = li.get("checked").and_then(Value::as_bool).unwrap_or(false);
                        blocks.push(SuperBlock {
                            id: Uuid::new_v4().to_string(),
                            block_type: if is_check {
                                SuperBlockType::Checklist
                            } else {
                                SuperBlockType::Paragraph
                            },
                            text: extract_lexical_text(li),
                            checked,
                            expanded: true,
                            secondary_text: String::new(),
                        });
                    }
                }
            }
            "quote" => blocks.push(SuperBlock {
                id: Uuid::new_v4().to_string(),
                block_type: SuperBlockType::Quote,
                text: extract_lexical_text(node),
                checked: false,
                expanded: true,
                secondary_text: String::new(),
            }),
            "callout" | "sn-callout" => blocks.push(SuperBlock {
                id: Uuid::new_v4().to_string(),
                block_type: SuperBlockType::Callout,
                text: extract_lexical_text(node),
                checked: false,
                expanded: true,
                secondary_text: String::new(),
            }),
            "collapsible-container" => {
                let open = node.get("open").and_then(Value::as_bool).unwrap_or(true);
                let mut title = String::new();
                let mut body = String::new();
                if let Some(ch) = node.get("children").and_then(Value::as_array) {
                    for sub in ch {
                        match sub.get("type").and_then(Value::as_str) {
                            Some("collapsible-title") => title = extract_lexical_text(sub),
                            Some("collapsible-content") => body = extract_lexical_text(sub),
                            _ => {}
                        }
                    }
                }
                blocks.push(SuperBlock {
                    id: Uuid::new_v4().to_string(),
                    block_type: SuperBlockType::Toggle,
                    text: title,
                    checked: false,
                    expanded: open,
                    secondary_text: body,
                });
            }
            "code" => blocks.push(SuperBlock {
                id: Uuid::new_v4().to_string(),
                block_type: SuperBlockType::Code,
                text: extract_lexical_text(node),
                checked: false,
                expanded: true,
                secondary_text: String::new(),
            }),
            "horizontalrule" => blocks.push(SuperBlock {
                id: Uuid::new_v4().to_string(),
                block_type: SuperBlockType::Divider,
                text: String::new(),
                checked: false,
                expanded: true,
                secondary_text: String::new(),
            }),
            _ => {
                let txt = extract_lexical_text(node);
                if !txt.is_empty() || ntype == "paragraph" {
                    blocks.push(SuperBlock {
                        id: Uuid::new_v4().to_string(),
                        block_type: SuperBlockType::Paragraph,
                        text: txt,
                        checked: false,
                        expanded: true,
                        secondary_text: String::new(),
                    });
                }
            }
        }
    }
    blocks
}

// ============================================================================
// 4. SPREADSHEET EDITOR (Lightweight Grid + Formula Evaluator)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SheetDoc {
    pub rows: usize,
    pub cols: usize,
    /// Row-major raw cell strings (`rows * cols`), e.g. `"120"`, `"=SUM(A1:A3)"`
    pub cells: Vec<String>,
}

impl Default for SheetDoc {
    fn default() -> Self {
        Self::new_grid(8, 5)
    }
}

impl SheetDoc {
    pub fn new_grid(rows: usize, cols: usize) -> Self {
        let r = rows.clamp(2, 50);
        let c = cols.clamp(2, 12);
        Self {
            rows: r,
            cols: c,
            cells: vec![String::new(); r * c],
        }
    }

    pub fn parse_or_default(raw: &str) -> Self {
        if let Ok(mut doc) = serde_json::from_str::<Self>(raw)
            && doc.rows > 0
            && doc.cols > 0
        {
            let expected = doc.rows * doc.cols;
            doc.cells.resize(expected, String::new());
            return doc;
        }
        // Official Standard Notes Standard Sheets (Kendo Spreadsheet `{"sheets":[{"rows":[...]}]}`)
        if let Ok(val) = serde_json::from_str::<Value>(raw)
            && let Some(rows_arr) = val
                .get("sheets")
                .and_then(Value::as_array)
                .and_then(|s| s.first())
                .and_then(|s0| s0.get("rows"))
                .and_then(Value::as_array)
        {
            let mut max_r = 8usize;
            let mut max_c = 5usize;
            let mut parsed_cells: Vec<(usize, usize, String)> = Vec::new();
            for (fallback_r, row_obj) in rows_arr.iter().enumerate() {
                let r_idx = row_obj
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|x| x as usize)
                    .unwrap_or(fallback_r);
                if let Some(cells_arr) = row_obj.get("cells").and_then(Value::as_array) {
                    for (fallback_c, cell_obj) in cells_arr.iter().enumerate() {
                        let c_idx = cell_obj
                            .get("index")
                            .and_then(Value::as_u64)
                            .map(|x| x as usize)
                            .unwrap_or(fallback_c);
                        let text_val = if let Some(f) =
                            cell_obj.get("formula").and_then(Value::as_str)
                            && !f.trim().is_empty()
                        {
                            let clean_f = f.trim();
                            if clean_f.starts_with('=') {
                                clean_f.to_string()
                            } else {
                                format!("={clean_f}")
                            }
                        } else if let Some(s) = cell_obj.get("value").and_then(Value::as_str) {
                            s.to_string()
                        } else if let Some(n) = cell_obj.get("value").and_then(Value::as_f64) {
                            format_sheet_num(n)
                        } else {
                            String::new()
                        };
                        if !text_val.is_empty() && r_idx < 50 && c_idx < 12 {
                            max_r = max_r.max(r_idx + 1);
                            max_c = max_c.max(c_idx + 1);
                            parsed_cells.push((r_idx, c_idx, text_val));
                        }
                    }
                }
            }
            let mut sheet = Self::new_grid(max_r, max_c);
            for (r, c, v) in parsed_cells {
                sheet.set_raw(r, c, v);
            }
            return sheet;
        }
        Self::default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Exports into official Standard Notes Standard Sheets (`kendo-spreadsheet`) JSON!
    pub fn to_sn_sheets_json(&self) -> String {
        let mut rows_json = Vec::new();
        for r in 0..self.rows {
            let mut cells_json = Vec::new();
            for c in 0..self.cols {
                let raw = self.get_raw(r, c).trim();
                if raw.is_empty() {
                    continue;
                }
                if let Some(formula) = raw.strip_prefix('=') {
                    cells_json.push(json!({
                        "index": c,
                        "formula": formula,
                        "value": self.evaluate_cell(r, c)
                    }));
                } else if let Ok(num) = raw.parse::<f64>() {
                    cells_json.push(json!({
                        "index": c,
                        "value": num
                    }));
                } else {
                    cells_json.push(json!({
                        "index": c,
                        "value": raw
                    }));
                }
            }
            if !cells_json.is_empty() {
                rows_json.push(json!({
                    "index": r,
                    "cells": cells_json
                }));
            }
        }
        serde_json::to_string(&json!({
            "sheets": [{
                "name": "Sheet1",
                "rows": rows_json
            }]
        }))
        .unwrap_or_default()
    }

    pub fn get_raw(&self, r: usize, c: usize) -> &str {
        self.cells
            .get(r * self.cols + c)
            .map(String::as_str)
            .unwrap_or("")
    }

    pub fn set_raw(&mut self, r: usize, c: usize, val: String) {
        if r < self.rows && c < self.cols {
            self.cells[r * self.cols + c] = val;
        }
    }

    pub fn add_row(&mut self) {
        if self.rows < 50 {
            self.rows += 1;
            self.cells.extend(vec![String::new(); self.cols]);
        }
    }

    pub fn evaluate_cell(&self, r: usize, c: usize) -> String {
        self.eval_recursive(r, c, 0)
    }

    fn eval_recursive(&self, r: usize, c: usize, depth: u8) -> String {
        if depth > 6 {
            return "#CYCLE!".into();
        }
        let raw = self.get_raw(r, c).trim();
        let Some(expr) = raw.strip_prefix('=') else {
            return raw.to_string();
        };
        let upper = expr.trim().to_ascii_uppercase();

        for func in ["SUM", "AVG", "MIN", "MAX"] {
            if let Some(inner) = upper
                .strip_prefix(&format!("{func}("))
                .and_then(|s| s.strip_suffix(')'))
            {
                let vals = self.collect_range_numbers(inner, depth + 1);
                if vals.is_empty() {
                    return "0".into();
                }
                let result = match func {
                    "SUM" => vals.iter().sum::<f64>(),
                    "AVG" => vals.iter().sum::<f64>() / (vals.len() as f64),
                    "MIN" => vals.iter().copied().fold(f64::INFINITY, f64::min),
                    "MAX" => vals.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    _ => 0.0,
                };
                return format_sheet_num(result);
            }
        }

        // Binary arithmetic: `A1+B1`, `A1-B1`, `A1*B1`, `A1/B1`
        for op in ['+', '-', '*', '/'] {
            if let Some((lhs, rhs)) = upper.split_once(op)
                && let (Some(a), Some(b)) = (
                    self.resolve_operand(lhs.trim(), depth + 1),
                    self.resolve_operand(rhs.trim(), depth + 1),
                )
            {
                let res = match op {
                    '+' => a + b,
                    '-' => a - b,
                    '*' => a * b,
                    '/' => {
                        if b.abs() < f64::EPSILON {
                            return "#DIV/0!".into();
                        }
                        a / b
                    }
                    _ => 0.0,
                };
                return format_sheet_num(res);
            }
        }

        if let Some(val) = self.resolve_operand(&upper, depth + 1) {
            return format_sheet_num(val);
        }

        "#ERR".into()
    }

    fn resolve_operand(&self, token: &str, depth: u8) -> Option<f64> {
        if let Ok(n) = token.parse::<f64>() {
            return Some(n);
        }
        let (r, c) = parse_cell_coord(token)?;
        if r >= self.rows || c >= self.cols {
            return Some(0.0);
        }
        self.eval_recursive(r, c, depth).parse::<f64>().ok()
    }

    fn collect_range_numbers(&self, range_expr: &str, depth: u8) -> Vec<f64> {
        let mut nums = Vec::new();
        if let Some((start_s, end_s)) = range_expr.split_once(':') {
            if let (Some((r1, c1)), Some((r2, c2))) = (
                parse_cell_coord(start_s.trim()),
                parse_cell_coord(end_s.trim()),
            ) {
                for r in r1.min(r2)..=r1.max(r2) {
                    for c in c1.min(c2)..=c1.max(c2) {
                        if r < self.rows
                            && c < self.cols
                            && let Ok(v) = self.eval_recursive(r, c, depth).parse::<f64>()
                        {
                            nums.push(v);
                        }
                    }
                }
            }
        } else {
            for part in range_expr.split(',') {
                if let Some(v) = self.resolve_operand(part.trim(), depth) {
                    nums.push(v);
                }
            }
        }
        nums
    }

    pub fn to_csv(&self) -> String {
        (0..self.rows)
            .map(|r| {
                (0..self.cols)
                    .map(|c| {
                        let v = self.evaluate_cell(r, c);
                        if v.contains(',') || v.contains('"') {
                            format!("\"{}\"", v.replace('"', "\"\""))
                        } else {
                            v
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub fn parse_cell_coord(coord: &str) -> Option<(usize, usize)> {
    let trimmed = coord.trim();
    if trimmed.len() < 2 {
        return None;
    }
    let col_char = trimmed.chars().next()?.to_ascii_uppercase();
    if !col_char.is_ascii_uppercase() {
        return None;
    }
    let col = (col_char as usize) - ('A' as usize);
    let row_1based: usize = trimmed[1..].parse().ok()?;
    if row_1based == 0 {
        return None;
    }
    Some((row_1based - 1, col))
}

fn format_sheet_num(val: f64) -> String {
    if (val.fract()).abs() < 1e-9 {
        format!("{}", val as i64)
    } else {
        format!("{val:.2}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_rfc6238_totp_codes_accurately() {
        // RFC 6238 test seed "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" ("12345678901234567890" in ASCII)
        let acc = TotpAccount {
            id: "1".into(),
            issuer: "GitHub".into(),
            account: "dev@example.com".into(),
            secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
            digits: 8,
            period: 30,
        };
        let (code, rem) = generate_totp_code(&acc, 59).unwrap();
        assert_eq!(code, "94287082");
        assert_eq!(rem, 1);
    }

    #[test]
    fn evaluates_spreadsheet_formulas_sum_avg_and_arithmetic() {
        let mut sheet = SheetDoc::new_grid(4, 3);
        sheet.set_raw(0, 0, "10".into()); // A1
        sheet.set_raw(1, 0, "20".into()); // A2
        sheet.set_raw(2, 0, "30".into()); // A3
        sheet.set_raw(3, 0, "=SUM(A1:A3)".into()); // A4
        sheet.set_raw(0, 1, "=AVG(A1:A3)".into()); // B1
        sheet.set_raw(1, 1, "=A4+B1".into()); // B2

        assert_eq!(sheet.evaluate_cell(3, 0), "60");
        assert_eq!(sheet.evaluate_cell(0, 1), "20");
        assert_eq!(sheet.evaluate_cell(1, 1), "80");

        let kendo_json = sheet.to_sn_sheets_json();
        let reimported = SheetDoc::parse_or_default(&kendo_json);
        assert_eq!(reimported.evaluate_cell(3, 0), "60");
    }

    #[test]
    fn roundtrips_official_sn_lexical_super_and_tokenvault_schemas() {
        let mut sup = SuperDoc::parse_or_migrate("# Welcome\n- [x] Ship Lexical AST");
        sup.add_block_from_slash("/toggle FAQ | Works natively!");
        let lexical = sup.to_sn_lexical_json();
        assert!(lexical.contains("\"type\":\"root\""));

        let parsed = SuperDoc::parse_or_migrate(&lexical);
        assert_eq!(parsed.blocks.len(), 3);
        assert_eq!(parsed.blocks[0].block_type, SuperBlockType::Heading1);
        assert_eq!(parsed.blocks[1].block_type, SuperBlockType::Checklist);
        assert!(parsed.blocks[1].checked);
        assert_eq!(parsed.blocks[2].block_type, SuperBlockType::Toggle);
        assert_eq!(parsed.blocks[2].secondary_text, "Works natively!");

        let mut totp = TotpDoc::default();
        totp.add_account("StandardNotes", "user@sn.org", "JBSWY3DPEHPK3PXP")
            .unwrap();
        let sn_tv = totp.to_sn_token_vault_json();
        let parsed_tv = TotpDoc::parse_or_default(&sn_tv);
        assert_eq!(parsed_tv.accounts.len(), 1);
        assert_eq!(parsed_tv.accounts[0].issuer, "StandardNotes");
    }
}
