//! A light lexer for the module structure of a Rust source file: the inline `mod name { .. }` nesting at the start of
//! every line and the out-of-line `mod name;` declarations. Comments, string literals, raw strings and character
//! literals are skipped, so braces and keywords inside them do not count. It is not a parser: attribute arguments and
//! macro bodies are not understood, which is why `#[path = ".."]` is reported instead of followed.

/// What the lexer found in one source file.
pub struct Lexed {
    /// The inline module names enclosing the start of each line.
    pub chains: Vec<Vec<String>>,
    /// Every `mod name;` declaration with the inline modules around it.
    pub declarations: Vec<(Vec<String>, String)>,
    /// Every inline `mod name { .. }` with the inline modules around it.
    pub inline_modules: Vec<(Vec<String>, String)>,
    /// A `#[path = ".."]` attribute was seen: module files cannot be derived from the layout.
    pub path_attribute: bool,
    /// Whether each line starts inside a block comment, a string or a raw string, where `//` is not a comment.
    pub literal_start: Vec<bool>,
    /// Every function marked `#[test]` with the inline modules around it (cfg is not evaluated).
    pub test_functions: Vec<(Vec<String>, String)>,
}

pub fn lex(text: &str) -> Lexed {
    let mut chains = Vec::new();
    let mut declarations = Vec::new();
    let mut inline_modules = Vec::new();
    let mut literal_start = Vec::new();
    let mut path_attribute = false;
    let mut stack: Vec<(String, usize)> = Vec::new();
    let mut depth = 0usize;
    let mut block_comment = 0usize;
    let mut in_string = false;
    let mut raw_hashes: Option<usize> = None;
    for line in text.lines() {
        chains.push(stack.iter().map(|(n, _)| n.clone()).collect());
        literal_start.push(block_comment > 0 || in_string || raw_hashes.is_some());
        if !in_string
            && block_comment == 0
            && raw_hashes.is_none()
            && line.trim_start().starts_with("#[path")
        {
            path_attribute = true;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut code = String::new();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            if block_comment > 0 {
                if c == '*' && next == Some('/') {
                    block_comment -= 1;
                    i += 2;
                } else if c == '/' && next == Some('*') {
                    block_comment += 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(h) = raw_hashes {
                if c == '"' && chars.len() > i + h && chars[i + 1..=i + h].iter().all(|x| *x == '#')
                {
                    raw_hashes = None;
                    i += 1 + h;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if c == '\\' {
                    i += 2;
                } else {
                    if c == '"' {
                        in_string = false;
                    }
                    i += 1;
                }
                continue;
            }
            match c {
                '/' if next == Some('/') => break,
                '/' if next == Some('*') => {
                    block_comment = 1;
                    i += 2;
                    continue;
                }
                '"' => in_string = true,
                'r' | 'b' | 'c'
                    if i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_') =>
                {
                    let r_pos = if c == 'r' {
                        Some(i)
                    } else if next == Some('r') {
                        Some(i + 1)
                    } else {
                        None
                    };
                    if let Some(r_pos) = r_pos {
                        let hashes = chars[r_pos + 1..].iter().take_while(|x| **x == '#').count();
                        if chars.get(r_pos + 1 + hashes) == Some(&'"') {
                            raw_hashes = Some(hashes);
                            i = r_pos + 2 + hashes;
                            continue;
                        }
                    }
                    code.push(c);
                }
                '\'' => {
                    if next == Some('\\') {
                        // Skip the escaped char (`'\''`, `'\\'`, `'\n'`, `'\u{...}'`, ...) before scanning for `'`.
                        let mut j = i + 3;
                        while j < chars.len() && chars[j] != '\'' {
                            j += 1;
                        }
                        i = (j + 1).min(chars.len());
                        continue;
                    }
                    if chars.get(i + 2) == Some(&'\'') {
                        i += 3;
                        continue;
                    }
                }
                '{' => {
                    let words: Vec<&str> = code.split_whitespace().collect();
                    if let [.., "mod", name] = words.as_slice() {
                        inline_modules.push((
                            stack.iter().map(|(n, _)| n.clone()).collect(),
                            (*name).to_owned(),
                        ));
                        stack.push(((*name).to_owned(), depth));
                    }
                    depth += 1;
                    code.clear();
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    while stack.last().is_some_and(|(_, d)| *d == depth) {
                        stack.pop();
                    }
                    code.clear();
                }
                ';' => {
                    let words: Vec<&str> = code.split_whitespace().collect();
                    if let [.., "mod", name] = words.as_slice() {
                        declarations.push((
                            stack.iter().map(|(n, _)| n.clone()).collect(),
                            (*name).to_owned(),
                        ));
                    }
                    code.clear();
                }
                _ => code.push(c),
            }
            i += 1;
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    let test_functions = find_tests(&lines, &chains, &literal_start);
    Lexed {
        chains,
        declarations,
        inline_modules,
        path_attribute,
        literal_start,
        test_functions,
    }
}

pub(crate) fn is_test_attribute_inner(inner: &str) -> bool {
    let name = inner.split('(').next().unwrap_or("").trim();
    name == "test" || name.ends_with("::test")
}

/// Consumes one Rust attribute starting at the opening `[` at `(start_line, start_col)`, returning
/// `(end_line, col_after_closing_bracket, inner_text)`. Respects strings, raw strings (`r`, `br`, `cr`), char
/// literals and comments.
pub(crate) fn consume_attribute(
    lines: &[&str],
    start_line: usize,
    start_col: usize,
) -> Option<(usize, usize, String)> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut raw_hashes: Option<usize> = None;
    let mut block_comment = 0usize;
    let mut inner = String::new();

    for (line_idx, line) in lines.iter().enumerate().skip(start_line) {
        let bytes = line.as_bytes();
        let mut i = if line_idx == start_line { start_col } else { 0 };
        if line_idx > start_line && depth > 0 && block_comment == 0 {
            inner.push('\n');
        }
        while i < bytes.len() {
            if block_comment > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    block_comment += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    block_comment -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(hashes) = raw_hashes {
                if bytes[i] == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|b| *b == b'#'))
                {
                    raw_hashes = None;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    in_string = false;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = true;
                i += 1;
                continue;
            }
            let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
            let raw_r_pos = if bytes[i] == b'r' && (i == 0 || !is_ident_byte(bytes[i - 1])) {
                Some(i)
            } else if matches!(bytes[i], b'b' | b'c')
                && bytes.get(i + 1) == Some(&b'r')
                && (i == 0 || !is_ident_byte(bytes[i - 1]))
            {
                Some(i + 1)
            } else {
                None
            };
            if let Some(r_pos) = raw_r_pos {
                let mut h = 0usize;
                while bytes.get(r_pos + 1 + h) == Some(&b'#') {
                    h += 1;
                }
                if bytes.get(r_pos + 1 + h) == Some(&b'"') {
                    raw_hashes = Some(h);
                    i = r_pos + 2 + h;
                    continue;
                }
            }
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\\') {
                    let mut j = i + 3;
                    while j < bytes.len() && bytes[j] != b'\'' {
                        j += 1;
                    }
                    i = (j + 1).min(bytes.len());
                    continue;
                }
                if let Some(rest) = line.get(i + 1..)
                    && let Some(ch) = rest.chars().next()
                    && rest.as_bytes().get(ch.len_utf8()) == Some(&b'\'')
                {
                    i += 1 + ch.len_utf8() + 1;
                    continue;
                }
            }
            let ch = line[i..].chars().next()?;
            match ch {
                '[' => {
                    if depth > 0 {
                        inner.push(ch);
                    }
                    depth += 1;
                }
                ']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some((line_idx, i + 1, inner));
                    }
                    inner.push(ch);
                }
                _ => {
                    if depth > 0 {
                        inner.push(ch);
                    }
                }
            }
            i += ch.len_utf8();
        }
    }
    None
}

/// The name a line declares as a function, if it does.
pub(crate) fn fn_name(line: &str) -> Option<&str> {
    let mut s = line.trim_start();
    while let Some(rest) = [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "async ",
        "const ",
        "unsafe ",
    ]
    .iter()
    .find_map(|p| s.strip_prefix(p))
    {
        s = rest.trim_start();
    }
    let rest = s.strip_prefix("fn ")?.trim_start();
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// Every function a `#[test]` attribute marks, with the inline modules around it. Attributes (also over several
/// lines) and comments may sit between the attribute and the function. `#[cfg(..)]` is not evaluated, so a
/// cfg-disabled test is listed like an active one.
fn find_tests(
    lines: &[&str],
    chains: &[Vec<String>],
    literal_start: &[bool],
) -> Vec<(Vec<String>, String)> {
    let mut out = Vec::new();
    let mut pending = false;
    let mut i = 0usize;
    let mut col = 0usize;
    let mut block_comment = 0usize;
    while i < lines.len() {
        if col == 0 && block_comment == 0 && literal_start[i] {
            i += 1;
            continue;
        }
        let line = lines[i];
        let bytes = line.as_bytes();
        while col < bytes.len() {
            if block_comment > 0 {
                if bytes[col] == b'/' && bytes.get(col + 1) == Some(&b'*') {
                    block_comment += 1;
                    col += 2;
                } else if bytes[col] == b'*' && bytes.get(col + 1) == Some(&b'/') {
                    block_comment -= 1;
                    col += 2;
                } else {
                    col += 1;
                }
                continue;
            }
            if bytes[col].is_ascii_whitespace() {
                col += 1;
                continue;
            }
            if bytes[col] == b'/' && bytes.get(col + 1) == Some(&b'/') {
                col = bytes.len();
                break;
            }
            if bytes[col] == b'/' && bytes.get(col + 1) == Some(&b'*') {
                block_comment = 1;
                col += 2;
                continue;
            }
            break;
        }
        if col >= bytes.len() {
            i += 1;
            col = 0;
            continue;
        }
        let tail = &line[col..];
        if tail.starts_with("#[") {
            if let Some((end_line, after_bracket, inner)) = consume_attribute(lines, i, col + 1) {
                if is_test_attribute_inner(&inner) {
                    pending = true;
                }
                i = end_line;
                col = after_bracket;
                continue;
            }
            i += 1;
            col = 0;
            continue;
        }
        if pending && let Some(name) = fn_name(tail) {
            out.push((chains[i].clone(), name.to_owned()));
        }
        pending = false;
        i += 1;
        col = 0;
    }
    out
}
