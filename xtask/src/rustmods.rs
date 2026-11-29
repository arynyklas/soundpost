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
                'r' if i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_') => {
                    let hashes = chars[i + 1..].iter().take_while(|x| **x == '#').count();
                    if chars.get(i + 1 + hashes) == Some(&'"') {
                        raw_hashes = Some(hashes);
                        i += 2 + hashes;
                        continue;
                    }
                    code.push(c);
                }
                '\'' => {
                    if next == Some('\\') {
                        let mut j = i + 2;
                        while j < chars.len() && chars[j] != '\'' {
                            j += 1;
                        }
                        i = j + 1;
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

fn is_test_attribute(attr: &str) -> bool {
    let inner = attr.trim_start_matches("#[").trim_end_matches(']');
    let name = inner.split('(').next().unwrap_or("").trim();
    name == "test" || name.ends_with("::test")
}

/// The name a line declares as a function, if it does.
fn fn_name(line: &str) -> Option<&str> {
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
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if literal_start[i] || t.is_empty() || t.starts_with("//") {
            i += 1;
            continue;
        }
        if t.starts_with("#[") {
            if is_test_attribute(t) {
                pending = true;
            }
            while i < lines.len() && !lines[i].trim_end().ends_with(']') {
                i += 1;
            }
            i += 1;
            continue;
        }
        if pending && let Some(name) = fn_name(t) {
            out.push((chains[i].clone(), name.to_owned()));
        }
        pending = false;
        i += 1;
    }
    out
}
