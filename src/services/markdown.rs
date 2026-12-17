use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedKind {
    Heading(u8),
    Paragraph,
    Checklist {
        checked: bool,
    },
    Bullet,
    Ordered {
        number: u64,
    },
    Quote,
    Code {
        language: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Image {
        alt: String,
        url: String,
    },
    Divider,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBlock {
    pub kind: ParsedKind,
    /// Inline CommonMark/HTML markup ready for `slint::StyledText::from_markdown`
    /// (or raw code text when `kind` is `Code`).
    pub text: String,
    pub indent: usize,
    /// Exact UTF-8 byte start of `[ ]` / `[x]` for `Checklist` blocks.
    pub byte_offset: usize,
}

#[derive(Debug, Clone)]
enum ListState {
    Unordered,
    Ordered(u64),
}

struct PendingItem {
    is_ordered: Option<u64>,
    task: Option<(bool, usize)>,
    text: String,
    indent: usize,
}

fn markdown_options() -> Options {
    Options::ENABLE_TASKLISTS | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TABLES
}

/// Converts `[[Note Title]]` or `[[Note Title|Custom Label]]` outside code fences into
/// clickable CommonMark links `[🔗 Custom Label](rnotes://note/...)`.
pub fn preprocess_wiki_links(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    let mut in_fence = false;

    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            out.push_str(line);
            continue;
        }
        if in_fence || !line.contains("[[") {
            out.push_str(line);
            continue;
        }

        let mut rest = line;
        while let Some(start) = rest.find("[[") {
            out.push_str(&rest[..start]);
            let after_open = &rest[start + 2..];
            if let Some(end) = after_open.find("]]") {
                let inside = &after_open[..end];
                let (target, label) = inside
                    .split_once('|')
                    .map(|(t, l)| (t.trim(), l.trim()))
                    .unwrap_or((inside.trim(), inside.trim()));
                if !target.is_empty() {
                    let encoded = percent_encode_target(target);
                    out.push_str(&format!("[🔗 {label}](rnotes://note/{encoded})"));
                } else {
                    out.push_str("[[]]");
                }
                rest = &after_open[end + 2..];
            } else {
                out.push_str("[[");
                rest = after_open;
                break;
            }
        }
        out.push_str(rest);
    }

    out
}

/// Extracts unique target note titles referenced via `[[Target]]` or `[[Target|Alias]]`.
pub fn extract_wiki_links(content: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_fence = false;

    for line in content.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("[[") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("]]") else { break };
            let inside = &after[..end];
            let target = inside
                .split_once('|')
                .map(|(t, _)| t.trim())
                .unwrap_or_else(|| inside.trim());
            if !target.is_empty()
                && !targets
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(target))
            {
                targets.push(target.to_string());
            }
            rest = &after[end + 2..];
        }
    }

    targets
}

pub fn percent_encode_target(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.' {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn percent_decode_target(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses CommonMark + GFM Markdown into structured native Slint blocks while preserving
/// inline CommonMark formatting (`**bold**`, `*italic*`, `~~strike~~`, `` `code` ``, `[link](url)`).
///
/// Crucially, `checklist` byte offsets are measured against the *original* `content` string!
pub fn parse_markdown_blocks(content: &str) -> Vec<ParsedBlock> {
    // First collect exact task marker byte offsets from the unmodified `content`
    let mut raw_task_offsets = Vec::new();
    for (ev, range) in Parser::new_ext(content, markdown_options()).into_offset_iter() {
        if let Event::TaskListMarker(checked) = ev {
            raw_task_offsets.push((checked, range.start));
        }
    }
    let mut task_cursor = 0usize;

    let preprocessed = preprocess_wiki_links(content);
    let mut blocks = Vec::new();

    let mut heading_level: Option<u8> = None;
    let mut in_paragraph = false;
    let mut quote_depth = 0usize;
    let mut code_lang: Option<String> = None;

    let mut in_table = false;
    let mut in_table_head = false;
    let mut table_headers: Vec<String> = Vec::new();
    let mut table_row_cells: Vec<String> = Vec::new();
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut current_cell = String::new();
    let mut in_table_cell = false;

    let mut active_link_dest: Option<String> = None;
    let mut active_image_dest: Option<String> = None;
    let mut image_alt_buf = String::new();

    let mut list_stack: Vec<ListState> = Vec::new();
    let mut item_stack: Vec<PendingItem> = Vec::new();
    let mut buffer = String::new();
    let mut quote_buffer = String::new();

    for event in Parser::new_ext(&preprocessed, markdown_options()) {
        match event {
            Event::Start(tag) => match tag {
                Tag::Heading { level, .. } => {
                    let lvl = match level {
                        HeadingLevel::H1 => 1,
                        HeadingLevel::H2 => 2,
                        HeadingLevel::H3 => 3,
                        HeadingLevel::H4 => 4,
                        HeadingLevel::H5 => 5,
                        HeadingLevel::H6 => 6,
                    };
                    heading_level = Some(lvl);
                    buffer.clear();
                }
                Tag::Paragraph => {
                    in_paragraph = true;
                    if item_stack.is_empty() && quote_depth == 0 {
                        buffer.clear();
                    } else if quote_depth > 0 && !quote_buffer.is_empty() {
                        quote_buffer.push('\n');
                    }
                }
                Tag::BlockQuote(_) => {
                    quote_depth += 1;
                    if quote_depth == 1 {
                        quote_buffer.clear();
                    }
                }
                Tag::CodeBlock(kind) => {
                    let lang = match kind {
                        CodeBlockKind::Fenced(info) => {
                            info.split_whitespace().next().unwrap_or("").to_string()
                        }
                        CodeBlockKind::Indented => String::new(),
                    };
                    code_lang = Some(lang);
                    buffer.clear();
                }
                Tag::List(start_num) => {
                    if let Some(parent) = item_stack.last_mut() {
                        let trimmed = parent.text.trim();
                        if !trimmed.is_empty() {
                            blocks.push(finish_item(
                                parent.is_ordered,
                                parent.task.take(),
                                trimmed.to_string(),
                                parent.indent,
                            ));
                            parent.text.clear();
                        }
                    }

                    match start_num {
                        Some(n) => list_stack.push(ListState::Ordered(n)),
                        None => list_stack.push(ListState::Unordered),
                    }
                }
                Tag::Item => {
                    let indent = list_stack.len().saturating_sub(1);
                    let is_ordered = match list_stack.last_mut() {
                        Some(ListState::Ordered(curr)) => {
                            let n = *curr;
                            *curr += 1;
                            Some(n)
                        }
                        _ => None,
                    };
                    item_stack.push(PendingItem {
                        is_ordered,
                        task: None,
                        text: String::new(),
                        indent,
                    });
                }
                Tag::Table(_) => {
                    in_table = true;
                    table_headers.clear();
                    table_rows.clear();
                }
                Tag::TableHead => {
                    in_table_head = true;
                    table_row_cells.clear();
                }
                Tag::TableRow => {
                    in_table_head = false;
                    table_row_cells.clear();
                }
                Tag::TableCell => {
                    in_table_cell = true;
                    current_cell.clear();
                }
                Tag::Strong => push_inline_marker(
                    "**",
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                ),
                Tag::Emphasis => push_inline_marker(
                    "*",
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                ),
                Tag::Strikethrough => push_inline_marker(
                    "~~",
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                ),
                Tag::Link { dest_url, .. } => {
                    active_link_dest = Some(dest_url.to_string());
                    push_inline_marker(
                        "[",
                        in_table,
                        in_table_cell,
                        code_lang.is_some(),
                        quote_depth,
                        &mut current_cell,
                        &mut item_stack,
                        &mut quote_buffer,
                        &mut buffer,
                    );
                }
                Tag::Image { dest_url, .. } => {
                    active_image_dest = Some(dest_url.to_string());
                    image_alt_buf.clear();
                }
                _ => {}
            },

            Event::End(tag_end) => match tag_end {
                TagEnd::Heading(_) => {
                    if let Some(level) = heading_level.take() {
                        let text = buffer.trim().to_string();
                        if !text.is_empty() {
                            blocks.push(ParsedBlock {
                                kind: ParsedKind::Heading(level),
                                text,
                                indent: 0,
                                byte_offset: 0,
                            });
                        }
                        buffer.clear();
                    }
                }
                TagEnd::Paragraph => {
                    in_paragraph = false;
                    if item_stack.is_empty() && quote_depth == 0 {
                        let text = buffer.trim().to_string();
                        if !text.is_empty() {
                            blocks.push(ParsedBlock {
                                kind: ParsedKind::Paragraph,
                                text,
                                indent: 0,
                                byte_offset: 0,
                            });
                        }
                        buffer.clear();
                    }
                }
                TagEnd::BlockQuote(_) => {
                    quote_depth = quote_depth.saturating_sub(1);
                    if quote_depth == 0 {
                        let text = quote_buffer.trim().to_string();
                        if !text.is_empty() {
                            blocks.push(ParsedBlock {
                                kind: ParsedKind::Quote,
                                text,
                                indent: 0,
                                byte_offset: 0,
                            });
                        }
                        quote_buffer.clear();
                    }
                }
                TagEnd::CodeBlock => {
                    if let Some(language) = code_lang.take() {
                        let text = buffer.trim_end_matches('\n').to_string();
                        blocks.push(ParsedBlock {
                            kind: ParsedKind::Code { language },
                            text,
                            indent: 0,
                            byte_offset: 0,
                        });
                        buffer.clear();
                    }
                }
                TagEnd::Item => {
                    if let Some(item) = item_stack.pop() {
                        let trimmed = item.text.trim().to_string();
                        if !trimmed.is_empty() || item.task.is_some() {
                            blocks.push(finish_item(
                                item.is_ordered,
                                item.task,
                                trimmed,
                                item.indent,
                            ));
                        }
                    }
                }
                TagEnd::List(_) => {
                    list_stack.pop();
                }
                TagEnd::TableCell => {
                    in_table_cell = false;
                    table_row_cells.push(current_cell.trim().to_string());
                    current_cell.clear();
                }
                TagEnd::TableHead => {
                    in_table_head = false;
                    table_headers = std::mem::take(&mut table_row_cells);
                }
                TagEnd::TableRow => {
                    if !table_row_cells.is_empty() {
                        table_rows.push(std::mem::take(&mut table_row_cells));
                    }
                }
                TagEnd::Table => {
                    in_table = false;
                    if !table_headers.is_empty() || !table_rows.is_empty() {
                        blocks.push(ParsedBlock {
                            kind: ParsedKind::Table {
                                headers: std::mem::take(&mut table_headers),
                                rows: std::mem::take(&mut table_rows),
                            },
                            text: String::new(),
                            indent: 0,
                            byte_offset: 0,
                        });
                    }
                }
                TagEnd::Strong => push_inline_marker(
                    "**",
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                ),
                TagEnd::Emphasis => push_inline_marker(
                    "*",
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                ),
                TagEnd::Strikethrough => push_inline_marker(
                    "~~",
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                ),
                TagEnd::Link => {
                    if let Some(url) = active_link_dest.take() {
                        let closing = format!("]({url})");
                        push_inline_marker(
                            &closing,
                            in_table,
                            in_table_cell,
                            code_lang.is_some(),
                            quote_depth,
                            &mut current_cell,
                            &mut item_stack,
                            &mut quote_buffer,
                            &mut buffer,
                        );
                    }
                }
                TagEnd::Image => {
                    if let Some(url) = active_image_dest.take() {
                        // Flush any buffered paragraph text before emitting standalone image block
                        let pending = buffer.trim().to_string();
                        if !pending.is_empty() && item_stack.is_empty() && quote_depth == 0 {
                            blocks.push(ParsedBlock {
                                kind: ParsedKind::Paragraph,
                                text: pending,
                                indent: 0,
                                byte_offset: 0,
                            });
                            buffer.clear();
                        }
                        blocks.push(ParsedBlock {
                            kind: ParsedKind::Image {
                                alt: std::mem::take(&mut image_alt_buf),
                                url,
                            },
                            text: String::new(),
                            indent: 0,
                            byte_offset: 0,
                        });
                    }
                }
                _ => {
                    let _ = in_table_head;
                }
            },

            Event::TaskListMarker(checked) => {
                let exact_offset = raw_task_offsets
                    .get(task_cursor)
                    .map(|&(_, off)| off)
                    .unwrap_or(0);
                task_cursor += 1;
                if let Some(item) = item_stack.last_mut() {
                    item.task = Some((checked, exact_offset));
                }
            }

            Event::Text(text) => {
                if active_image_dest.is_some() {
                    image_alt_buf.push_str(&text);
                } else {
                    push_inline_text(
                        &text,
                        false,
                        in_table,
                        in_table_cell,
                        code_lang.is_some(),
                        quote_depth,
                        in_paragraph,
                        &mut current_cell,
                        &mut item_stack,
                        &mut quote_buffer,
                        &mut buffer,
                    );
                }
            }

            Event::Code(inline_code) => {
                let formatted = format!("`{inline_code}`");
                push_inline_text(
                    &formatted,
                    false,
                    in_table,
                    in_table_cell,
                    false,
                    quote_depth,
                    in_paragraph,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                );
            }

            Event::SoftBreak => {
                push_inline_text(
                    " ",
                    true,
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    in_paragraph,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                );
            }

            Event::HardBreak => {
                push_inline_text(
                    "\n",
                    true,
                    in_table,
                    in_table_cell,
                    code_lang.is_some(),
                    quote_depth,
                    in_paragraph,
                    &mut current_cell,
                    &mut item_stack,
                    &mut quote_buffer,
                    &mut buffer,
                );
            }

            Event::Rule => {
                blocks.push(ParsedBlock {
                    kind: ParsedKind::Divider,
                    text: String::new(),
                    indent: 0,
                    byte_offset: 0,
                });
            }

            _ => {}
        }
    }

    blocks
}

#[allow(clippy::too_many_arguments)]
fn push_inline_marker(
    marker: &str,
    in_table: bool,
    in_table_cell: bool,
    in_code_block: bool,
    quote_depth: usize,
    current_cell: &mut String,
    item_stack: &mut [PendingItem],
    quote_buffer: &mut String,
    buffer: &mut String,
) {
    if in_code_block {
        return;
    }
    push_inline_text(
        marker,
        false,
        in_table,
        in_table_cell,
        false,
        quote_depth,
        true,
        current_cell,
        item_stack,
        quote_buffer,
        buffer,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_inline_text(
    fragment: &str,
    is_break: bool,
    in_table: bool,
    in_table_cell: bool,
    in_code_block: bool,
    quote_depth: usize,
    _in_paragraph: bool,
    current_cell: &mut String,
    item_stack: &mut [PendingItem],
    quote_buffer: &mut String,
    buffer: &mut String,
) {
    if in_code_block {
        buffer.push_str(fragment);
    } else if in_table && in_table_cell {
        current_cell.push_str(fragment);
    } else if let Some(item) = item_stack.last_mut() {
        if !is_break || (!item.text.is_empty() && !item.text.ends_with(' ')) {
            item.text.push_str(fragment);
        }
    } else if quote_depth > 0 {
        quote_buffer.push_str(fragment);
    } else {
        buffer.push_str(fragment);
    }
}

fn finish_item(
    is_ordered: Option<u64>,
    task: Option<(bool, usize)>,
    text: String,
    indent: usize,
) -> ParsedBlock {
    if let Some((checked, byte_offset)) = task {
        ParsedBlock {
            kind: ParsedKind::Checklist { checked },
            text,
            indent,
            byte_offset,
        }
    } else if let Some(number) = is_ordered {
        ParsedBlock {
            kind: ParsedKind::Ordered { number },
            text,
            indent,
            byte_offset: 0,
        }
    } else {
        ParsedBlock {
            kind: ParsedKind::Bullet,
            text,
            indent,
            byte_offset: 0,
        }
    }
}

/// Lightweight lexical syntax highlighter producing Slint `StyledText` `<font color="...">` spans!
pub fn highlight_code_to_styled_markup(code: &str, _lang: &str, dark_mode: bool) -> String {
    let kw_color = if dark_mode { "#ff7b72" } else { "#cf222e" };
    let str_color = if dark_mode { "#a5d6ff" } else { "#0a3069" };
    let cmt_color = if dark_mode { "#8b949e" } else { "#6e7781" };
    let num_color = if dark_mode { "#79c0ff" } else { "#0550ae" };
    let type_color = if dark_mode { "#ffa657" } else { "#953800" };

    const KEYWORDS: &[&str] = &[
        "fn",
        "pub",
        "let",
        "mut",
        "const",
        "struct",
        "enum",
        "impl",
        "trait",
        "use",
        "mod",
        "match",
        "if",
        "else",
        "for",
        "while",
        "loop",
        "return",
        "async",
        "await",
        "where",
        "function",
        "export",
        "import",
        "from",
        "class",
        "interface",
        "type",
        "def",
        "SELECT",
        "FROM",
        "WHERE",
        "INSERT",
        "UPDATE",
        "DELETE",
        "CREATE",
        "TABLE",
        "JOIN",
        "AND",
        "OR",
        "true",
        "false",
        "null",
        "None",
        "Some",
        "Ok",
        "Err",
    ];

    let mut out = String::with_capacity(code.len() * 2);

    for (l_idx, line) in code.split('\n').enumerate() {
        if l_idx > 0 {
            out.push_str("  \n");
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("--") {
            out.push_str(&format!(
                "<font color=\"{cmt_color}\">{}</font>",
                escape_styled_markdown(line)
            ));
            continue;
        }

        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let ch = chars[i];
            // Inline comment `//`
            if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
                let rest: String = chars[i..].iter().collect();
                out.push_str(&format!(
                    "<font color=\"{cmt_color}\">{}</font>",
                    escape_styled_markdown(&rest)
                ));
                break;
            }
            // String literal `"..."` or `'...'`
            if ch == '"' || ch == '\'' {
                let quote = ch;
                let start = i;
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if chars[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let lit: String = chars[start..i.min(chars.len())].iter().collect();
                out.push_str(&format!(
                    "<font color=\"{str_color}\">{}</font>",
                    escape_styled_markdown(&lit)
                ));
                continue;
            }
            // Identifier or Keyword
            if ch.is_ascii_alphabetic() || ch == '_' {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                if KEYWORDS.contains(&ident.as_str()) {
                    out.push_str(&format!(
                        "<font color=\"{kw_color}\"><b>{}</b></font>",
                        escape_styled_markdown(&ident)
                    ));
                } else if ident.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    out.push_str(&format!(
                        "<font color=\"{type_color}\">{}</font>",
                        escape_styled_markdown(&ident)
                    ));
                } else {
                    out.push_str(&escape_styled_markdown(&ident));
                }
                continue;
            }
            // Numeric literal
            if ch.is_ascii_digit() {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
                {
                    i += 1;
                }
                let num: String = chars[start..i].iter().collect();
                out.push_str(&format!(
                    "<font color=\"{num_color}\">{}</font>",
                    escape_styled_markdown(&num)
                ));
                continue;
            }

            out.push_str(&escape_styled_markdown(&ch.to_string()));
            i += 1;
        }
    }

    out
}

fn escape_styled_markdown(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => s.push_str("&lt;"),
            '>' => s.push_str("&gt;"),
            '&' => s.push_str("&amp;"),
            '*' | '_' | '`' | '[' | ']' | '~' | '\\' => {
                s.push('\\');
                s.push(ch);
            }
            ' ' => s.push('\u{00A0}'), // Preserve indentation in StyledText!
            _ => s.push(ch),
        }
    }
    s
}

/// Auto-continues `- [ ] `, `- `, `* `, or numbered `1. ` lists when the user presses Enter
/// at the end of a line!
pub fn apply_markdown_smart_enter(previous: &str, edited: &str) -> Option<String> {
    // Trigger only when a single `\n` was inserted
    if edited.len() != previous.len() + 1 {
        return None;
    }
    // Find exact byte index where `\n` was inserted
    let pre_bytes = previous.as_bytes();
    let ed_bytes = edited.as_bytes();
    let mut diff_idx = 0;
    while diff_idx < pre_bytes.len() && pre_bytes[diff_idx] == ed_bytes[diff_idx] {
        diff_idx += 1;
    }
    if ed_bytes.get(diff_idx) != Some(&b'\n') {
        return None;
    }
    if previous[diff_idx..] != edited[diff_idx + 1..] {
        return None;
    }

    let before_newline = &edited[..diff_idx];
    let line_start = before_newline.rfind('\n').map(|p| p + 1).unwrap_or(0);
    let prev_line = &before_newline[line_start..];

    let indent: String = prev_line.chars().take_while(|c| *c == ' ').collect();
    let trimmed = &prev_line[indent.len()..];

    // Empty marker pressed Enter twice -> clear marker cleanly!
    for empty_marker in ["- [ ]", "- [x]", "-", "*"] {
        if trimmed.trim_end() == empty_marker {
            let mut cleared = String::with_capacity(edited.len());
            cleared.push_str(&edited[..line_start]);
            cleared.push('\n');
            cleared.push_str(&edited[diff_idx + 1..]);
            return Some(cleared);
        }
    }

    let continuation = if trimmed.starts_with("- [ ] ")
        || trimmed.starts_with("- [x] ")
        || trimmed.starts_with("- [X] ")
    {
        Some(format!("{indent}- [ ] "))
    } else if trimmed.starts_with("- ") {
        Some(format!("{indent}- "))
    } else if trimmed.starts_with("* ") {
        Some(format!("{indent}* "))
    } else {
        let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty()
            && trimmed[digits.len()..].starts_with(". ")
            && let Ok(n) = digits.parse::<u64>()
        {
            if trimmed[digits.len() + 2..].trim().is_empty() {
                let mut cleared = String::with_capacity(edited.len());
                cleared.push_str(&edited[..line_start]);
                cleared.push('\n');
                cleared.push_str(&edited[diff_idx + 1..]);
                return Some(cleared);
            }
            Some(format!("{indent}{}. ", n + 1))
        } else {
            None
        }
    }?;

    let mut out = String::with_capacity(edited.len() + continuation.len());
    out.push_str(&edited[..diff_idx + 1]);
    out.push_str(&continuation);
    out.push_str(&edited[diff_idx + 1..]);
    Some(out)
}

/// Counts case-insensitive occurrences of `needle` inside `haystack`.
pub fn count_in_note_matches(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let h = haystack.to_lowercase();
    let n = needle.to_lowercase();
    h.matches(&n).count()
}

/// Replaces all case-sensitive or exact occurrences of `needle` with `replacement`.
pub fn replace_all_in_note(haystack: &str, needle: &str, replacement: &str) -> (String, usize) {
    let ranges = find_match_ranges(haystack, needle);
    if ranges.is_empty() {
        return (haystack.to_string(), 0);
    }
    let mut out = String::with_capacity(haystack.len());
    let mut last = 0;
    for (s, e) in &ranges {
        out.push_str(&haystack[last..*s]);
        out.push_str(replacement);
        last = *e;
    }
    out.push_str(&haystack[last..]);
    (out, ranges.len())
}

fn clamp_utf8_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// Finds all case-insensitive `(byte_start, byte_end)` match ranges of `needle` inside `haystack`.
pub fn find_match_ranges(haystack: &str, needle: &str) -> Vec<(usize, usize)> {
    if needle.is_empty() {
        return Vec::new();
    }
    let needle_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if needle_lower.is_empty() {
        return Vec::new();
    }

    let char_offsets: Vec<(usize, char)> = haystack.char_indices().collect();
    let mut ranges = Vec::new();
    let mut i = 0;

    while i < char_offsets.len() {
        let mut matched = true;
        let mut h_idx = i;
        let mut n_idx = 0;

        while n_idx < needle_lower.len() {
            let Some((_, ch)) = char_offsets.get(h_idx) else {
                matched = false;
                break;
            };
            let lowered: Vec<char> = ch.to_lowercase().collect();
            if n_idx + lowered.len() > needle_lower.len()
                || needle_lower[n_idx..n_idx + lowered.len()] != lowered[..]
            {
                matched = false;
                break;
            }
            n_idx += lowered.len();
            h_idx += 1;
        }

        if matched {
            let start_b = char_offsets[i].0;
            let end_b = char_offsets
                .get(h_idx)
                .map(|(off, _)| *off)
                .unwrap_or(haystack.len());
            ranges.push((start_b, end_b));
            i = h_idx.max(i + 1);
        } else {
            i += 1;
        }
    }
    ranges
}

/// Wraps the selected range `[anchor..cursor]` (or inserts at `cursor`) with Markdown syntax,
/// returning `(updated_content, new_anchor_byte, new_cursor_byte)`.
pub fn format_selection_or_cursor(
    content: &str,
    kind: &str,
    raw_anchor: i32,
    raw_cursor: i32,
) -> (String, i32, i32) {
    let a = clamp_utf8_boundary(content, raw_anchor.max(0) as usize);
    let c = clamp_utf8_boundary(content, raw_cursor.max(0) as usize);
    let (start, end) = (a.min(c), a.max(c));
    let selected = &content[start..end];

    let wrap = |prefix: &str, fallback: &str, suffix: &str| -> (String, i32, i32) {
        let inner = if selected.is_empty() {
            fallback
        } else {
            selected
        };
        let mut out =
            String::with_capacity(content.len() + prefix.len() + inner.len() + suffix.len());
        out.push_str(&content[..start]);
        out.push_str(prefix);
        let sel_start = out.len();
        out.push_str(inner);
        let sel_end = out.len();
        out.push_str(suffix);
        out.push_str(&content[end..]);
        (out, sel_start as i32, sel_end as i32)
    };

    match kind {
        "bold" => wrap("**", "bold", "**"),
        "italic" => wrap("*", "italic", "*"),
        "code" => wrap("`", "code", "`"),
        "wikilink" => wrap("[[", "Note Title", "]]"),
        "link" => {
            let label = if selected.is_empty() {
                "Link"
            } else {
                selected
            };
            let url = "https://";
            let mut out = String::with_capacity(content.len() + label.len() + 16);
            out.push_str(&content[..start]);
            out.push('[');
            out.push_str(label);
            out.push_str("](");
            let url_start = out.len();
            out.push_str(url);
            let url_end = out.len();
            out.push(')');
            out.push_str(&content[end..]);
            (out, url_start as i32, url_end as i32)
        }
        "checklist" => {
            let line_start = content[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let mut out = String::with_capacity(content.len() + 8);
            out.push_str(&content[..line_start]);
            out.push_str("- [ ] ");
            out.push_str(&content[line_start..]);
            let next_pos = (end + 6) as i32;
            (out, next_pos, next_pos)
        }
        "table" => {
            let tpl = "\n| Column 1 | Column 2 |\n| --- | --- |\n| Value 1 | Value 2 |\n";
            let mut out = String::with_capacity(content.len() + tpl.len());
            out.push_str(&content[..end]);
            let ins_pos = out.len() + 3;
            out.push_str(tpl);
            out.push_str(&content[end..]);
            (out, ins_pos as i32, (ins_pos + 8) as i32)
        }
        _ => (content.to_string(), start as i32, end as i32),
    }
}

/// Detects an active unclosed `[[query` immediately preceding `raw_cursor` on the current line,
/// returning `(byte_offset_of_open_brackets, query_typed_so_far)`.
pub fn detect_inline_wiki_query(content: &str, raw_cursor: i32) -> Option<(usize, String)> {
    let cursor = clamp_utf8_boundary(content, raw_cursor.max(0) as usize);
    let before = &content[..cursor];
    let line_start = before.rfind('\n').map(|p| p + 1).unwrap_or(0);
    let line_slice = &before[line_start..];
    let rel_open = line_slice.rfind("[[")?;
    let after_open = &line_slice[rel_open + 2..];
    if after_open.contains("]]") || after_open.len() > 64 {
        return None;
    }
    Some((line_start + rel_open, after_open.to_string()))
}

/// Completes an unclosed `[[query` at `[open_byte..cursor]` with `[[chosen_title]]`,
/// returning `(updated_content, new_cursor_byte)`.
pub fn complete_inline_wiki_link(
    content: &str,
    open_byte: usize,
    raw_cursor: i32,
    chosen_title: &str,
) -> (String, i32) {
    let start = clamp_utf8_boundary(content, open_byte);
    let end = clamp_utf8_boundary(content, raw_cursor.max(0) as usize).max(start);
    let replacement = format!("[[{chosen_title}]]");
    let mut out = String::with_capacity(content.len() + replacement.len());
    out.push_str(&content[..start]);
    out.push_str(&replacement);
    let new_cursor = out.len() as i32;
    out.push_str(&content[end..]);
    (out, new_cursor)
}

pub fn count_task_items(content: &str) -> (usize, usize) {
    let mut done = 0usize;
    let mut total = 0usize;

    for event in Parser::new_ext(content, markdown_options()) {
        if let Event::TaskListMarker(checked) = event {
            total += 1;
            if checked {
                done += 1;
            }
        }
    }

    (done, total)
}

pub fn toggle_checklist_at_offset(content: &str, byte_offset: usize) -> String {
    let Some(slice) = content.get(byte_offset..byte_offset.saturating_add(3)) else {
        return content.to_string();
    };

    let replacement = match slice {
        "[ ]" => "[x]",
        "[x]" | "[X]" => "[ ]",
        _ => return content.to_string(),
    };

    let mut updated = String::with_capacity(content.len());
    updated.push_str(&content[..byte_offset]);
    updated.push_str(replacement);
    updated.push_str(&content[byte_offset + 3..]);
    updated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_inline_markdown_tables_and_wiki_links() {
        let md = "\
# Roadmap
Check **bold** and [[SQLite Architecture|Arch Doc]]!

- [ ] Task with `inline_code`

| Col A | Col B |
| --- | --- |
| 1 | 2 |
";
        let links = extract_wiki_links(md);
        assert_eq!(links, vec!["SQLite Architecture"]);

        let blocks = parse_markdown_blocks(md);
        assert_eq!(blocks[0].kind, ParsedKind::Heading(1));
        assert!(blocks[1].text.contains("**bold**"));
        assert!(blocks[1].text.contains("rnotes://note/"));
        assert_eq!(blocks[2].kind, ParsedKind::Checklist { checked: false });
        assert!(matches!(blocks[3].kind, ParsedKind::Table { .. }));

        // Verify checklist offset remains accurate even after wiki-link expansion above it!
        let toggled = toggle_checklist_at_offset(md, blocks[2].byte_offset);
        assert!(toggled.contains("- [x] Task with `inline_code`"));
    }

    #[test]
    fn smart_enter_continues_checklists_and_clears_empty_bullet() {
        let prev = "- [ ] Buy coffee";
        let edited = "- [ ] Buy coffee\n";
        assert_eq!(
            apply_markdown_smart_enter(prev, edited),
            Some("- [ ] Buy coffee\n- [ ] ".into())
        );

        let empty_prev = "- [ ] Buy coffee\n- [ ]";
        let empty_ed = "- [ ] Buy coffee\n- [ ]\n";
        assert_eq!(
            apply_markdown_smart_enter(empty_prev, empty_ed),
            Some("- [ ] Buy coffee\n\n".into())
        );
    }

    #[test]
    fn wraps_selection_finds_ranges_and_autocompletes_inline_wikilinks() {
        let src = "Hello Rust World";
        let (wrapped, a, c) = format_selection_or_cursor(src, "bold", 6, 10);
        assert_eq!(wrapped, "Hello **Rust** World");
        assert_eq!(&wrapped[a as usize..c as usize], "Rust");

        let ranges = find_match_ranges("Rust is fast, rust is safe", "RUST");
        assert_eq!(ranges, vec![(0, 4), (14, 18)]);

        let draft = "See [[SQL";
        let (open_off, query) = detect_inline_wiki_query(draft, draft.len() as i32).unwrap();
        assert_eq!(open_off, 4);
        assert_eq!(query, "SQL");
        let (completed, next_cur) =
            complete_inline_wiki_link(draft, open_off, draft.len() as i32, "SQLite Architecture");
        assert_eq!(completed, "See [[SQLite Architecture]]");
        assert_eq!(next_cur as usize, completed.len());
    }
}
