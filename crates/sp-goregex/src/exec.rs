// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Linear-time PikeVM, OnePass, and bounded lazy-DFA execution engine with
//! Go `regexp` leftmost-first / leftmost-longest semantics, invalid-UTF8 byte
//! decoding, capture-group expansion, and cooperative cancellation.

use std::collections::HashMap;

use crate::prog::{Inst, Program};
use crate::syntax::EmptyOp;
use crate::unicode::{Edition, decode_rune_bytes, is_digit, is_letter};

const MAX_DFA_STATES: usize = 256;

/// Error returned during bounded regex execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecError {
    Cancelled,
}

#[inline]
fn is_word_char(r: Option<u32>) -> bool {
    match r {
        Some(c) if c < 128 => {
            let b = c as u8;
            b.is_ascii_alphanumeric() || b == b'_'
        }
        _ => false,
    }
}

#[inline]
fn check_empty(op: EmptyOp, prev: Option<u32>, next: Option<u32>) -> bool {
    match op {
        EmptyOp::BeginText => prev.is_none(),
        EmptyOp::EndText => next.is_none(),
        EmptyOp::BeginLine => prev.is_none() || prev == Some(b'\n' as u32),
        EmptyOp::EndLine => next.is_none() || next == Some(b'\n' as u32),
        EmptyOp::WordBoundary => is_word_char(prev) != is_word_char(next),
        EmptyOp::NoWordBoundary => is_word_char(prev) == is_word_char(next),
    }
}

/// Computes `prev_rune` at byte offset `start` inside `input` (for resuming `find_all` at `start > 0`).
fn prev_rune_before(input: &[u8], start: usize) -> Option<u32> {
    if start == 0 {
        return None;
    }
    // Walk back at most 4 bytes to find the start of the preceding UTF-8 rune, matching Go utf8.DecodeLastRune.
    let lo = start.saturating_sub(4);
    let mut p = lo;
    let mut last_r = 0xFFFDu32;
    while p < start {
        let (r, w) = decode_rune_bytes(&input[p..start]);
        last_r = r;
        p += w.max(1);
    }
    Some(last_r)
}

/// Fast boolean match using OnePass or bounded lazy DFA, falling back to PikeVM.
pub fn is_match_bytes(
    prog: &Program,
    input: &[u8],
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<bool, ExecError> {
    if prog.is_onepass {
        return Ok(onepass_exec(prog, input, 0, 0, cancel)?.is_some());
    }
    if !prog.has_empty_assertions
        && cancel.is_none()
        && let Some(res) = dfa_is_match(prog, input)
    {
        return Ok(res);
    }
    Ok(pikevm_exec(prog, input, 0, 0, false, cancel)?.is_some())
}

/// Bounded lazy DFA for boolean `is_match` on assertion-free programs.
/// Returns `None` if state cache exceeds `MAX_DFA_STATES` (caller falls back to PikeVM).
fn dfa_is_match(prog: &Program, input: &[u8]) -> Option<bool> {
    let n = prog.insts.len();
    let mut visited = vec![false; n];

    let closure = |seeds: &[usize], visited: &mut [bool]| -> (Vec<usize>, bool) {
        visited.fill(false);
        let mut stack: Vec<usize> = seeds.iter().rev().copied().collect();
        let mut out = Vec::new();
        let mut is_match = false;
        while let Some(pc) = stack.pop() {
            if visited[pc] {
                continue;
            }
            visited[pc] = true;
            match &prog.insts[pc] {
                Inst::Fail => {}
                Inst::Match => is_match = true,
                Inst::Nop { out: next } | Inst::Capture { out: next, .. } => {
                    stack.push(*next);
                }
                Inst::Alt { out: a, arg: b } => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Inst::EmptyWidth { .. } => {}
                _ => out.push(pc),
            }
        }
        out.sort_unstable();
        (out, is_match)
    };

    let (start_pcs, start_match) = closure(&[prog.start], &mut visited);
    if start_match {
        return Some(true);
    }

    let mut state_ids: HashMap<Vec<usize>, usize> = HashMap::new();
    let mut states: Vec<(Vec<usize>, bool)> = Vec::new();
    let mut transitions: Vec<HashMap<u32, usize>> = Vec::new();

    state_ids.insert(start_pcs.clone(), 0);
    states.push((start_pcs, false));
    transitions.push(HashMap::new());

    let mut cur_state = 0usize;
    let mut pos = 0usize;
    while pos < input.len() {
        let (r, w) = decode_rune_bytes(&input[pos..]);
        pos += w;

        let next_state = if let Some(&sid) = transitions[cur_state].get(&r) {
            sid
        } else {
            let mut next_seeds = Vec::new();
            for &pc in &states[cur_state].0 {
                if let Some(target) = prog.insts[pc].matches_rune(r) {
                    next_seeds.push(target);
                }
            }
            if !prog.anchored_start {
                next_seeds.push(prog.start);
            }
            let (next_pcs, matched) = closure(&next_seeds, &mut visited);
            if matched {
                return Some(true);
            }
            if let Some(&sid) = state_ids.get(&next_pcs) {
                transitions[cur_state].insert(r, sid);
                sid
            } else {
                if states.len() >= MAX_DFA_STATES {
                    return None;
                }
                let sid = states.len();
                state_ids.insert(next_pcs.clone(), sid);
                states.push((next_pcs, false));
                transitions.push(HashMap::new());
                transitions[cur_state].insert(r, sid);
                sid
            }
        };

        cur_state = next_state;
        if states[cur_state].1 {
            return Some(true);
        }
        if states[cur_state].0.is_empty() && prog.anchored_start {
            return Some(false);
        }
    }
    Some(states[cur_state].1)
}

/// Zero-branching linear OnePass execution for `Alt`-free programs.
fn onepass_exec(
    prog: &Program,
    input: &[u8],
    start_pos: usize,
    ncap: usize,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Option<Vec<isize>>, ExecError> {
    if let Some(c) = cancel
        && c()
    {
        return Err(ExecError::Cancelled);
    }
    if prog.anchored_start && start_pos > 0 {
        return Ok(None);
    }
    let mut try_pos = start_pos;
    let mut step_counter = 0u32;
    loop {
        if let Some(c) = cancel {
            step_counter = step_counter.wrapping_add(1);
            if (step_counter & 0x3FF) == 0 && c() {
                return Err(ExecError::Cancelled);
            }
        }
        let mut caps = vec![-1isize; ncap];
        let mut pos = try_pos;
        let mut prev = prev_rune_before(input, pos);
        let mut pc = prog.start;
        let mut ok = false;

        loop {
            match &prog.insts[pc] {
                Inst::Match => {
                    ok = true;
                    break;
                }
                Inst::Fail => break,
                Inst::Nop { out } => pc = *out,
                Inst::Capture { slot, out } => {
                    if *slot < ncap {
                        caps[*slot] = pos as isize;
                    }
                    pc = *out;
                }
                Inst::EmptyWidth { op, out } => {
                    let next = if pos < input.len() {
                        Some(decode_rune_bytes(&input[pos..]).0)
                    } else {
                        None
                    };
                    if check_empty(*op, prev, next) {
                        pc = *out;
                    } else {
                        break;
                    }
                }
                inst => {
                    if pos >= input.len() {
                        break;
                    }
                    let (r, w) = decode_rune_bytes(&input[pos..]);
                    if let Some(next_pc) = inst.matches_rune(r) {
                        prev = Some(r);
                        pos += w;
                        pc = next_pc;
                    } else {
                        break;
                    }
                }
            }
        }

        if ok {
            return Ok(Some(caps));
        }
        if prog.anchored_start || try_pos >= input.len() {
            return Ok(None);
        }
        let (_, w) = decode_rune_bytes(&input[try_pos..]);
        try_pos += w;
    }
}

struct Thread {
    pc: usize,
    caps: Vec<isize>,
}

/// Full linear-time PikeVM matching Go `regexp` leftmost-first (or leftmost-longest if `longest`).
///
/// Returns `Ok(Some(caps))` where `caps.len() == ncap` (unmatched slots are `-1`), or `Ok(None)`.
pub fn pikevm_exec(
    prog: &Program,
    input: &[u8],
    start_pos: usize,
    ncap: usize,
    longest: bool,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Option<Vec<isize>>, ExecError> {
    if prog.is_onepass && !longest {
        return onepass_exec(prog, input, start_pos, ncap, cancel);
    }

    if prog.anchored_start && start_pos > 0 {
        return Ok(None);
    }

    let n = prog.insts.len();
    let mut runq: Vec<Thread> = Vec::new();
    let mut nextq: Vec<Thread> = Vec::new();
    let mut generation: u32 = 1;
    let mut seen: Vec<u32> = vec![0; n];

    let mut matched = false;
    let mut best_caps: Vec<isize> = vec![-1; ncap];

    let mut pos = start_pos;
    let mut prev = prev_rune_before(input, start_pos);
    let mut step_counter: u32 = 0;

    loop {
        if let Some(c) = cancel {
            step_counter = step_counter.wrapping_add(1);
            if (step_counter & 0x3FF) == 0 && c() {
                return Err(ExecError::Cancelled);
            }
        }

        let (cur_rune, width) = if pos < input.len() {
            let (r, w) = decode_rune_bytes(&input[pos..]);
            (Some(r), w)
        } else {
            (None, 0)
        };

        // Add new start thread if still searching for earliest match start.
        if !matched && (!prog.anchored_start || pos == 0) {
            if runq.is_empty() {
                generation = generation.wrapping_add(1);
                if generation == 0 {
                    seen.fill(0);
                    generation = 1;
                }
            }
            let init_caps = vec![-1isize; ncap];
            add_thread(
                prog, prog.start, pos, prev, cur_rune, &init_caps, &mut runq, &mut seen, generation,
            );
        }

        if runq.is_empty() {
            if matched || prog.anchored_start || cur_rune.is_none() {
                break;
            }
            prev = cur_rune;
            pos += width;
            continue;
        }

        generation = generation.wrapping_add(1);
        if generation == 0 {
            seen.fill(0);
            generation = 1;
        }
        nextq.clear();

        let next_pos = pos + width;
        let next_rune = if cur_rune.is_some() && next_pos < input.len() {
            Some(decode_rune_bytes(&input[next_pos..]).0)
        } else {
            None
        };

        for t in runq.drain(..) {
            match &prog.insts[t.pc] {
                Inst::Match => {
                    if !longest {
                        // In leftmost-first mode, every surviving thread in `runq` has strictly
                        // higher priority than any previously recorded match, so update `best_caps`
                        // and discard all lower-priority threads remaining in `runq`.
                        matched = true;
                        best_caps = t.caps;
                        break;
                    }
                    if !matched {
                        matched = true;
                        best_caps = t.caps;
                    } else if ncap >= 2
                        && (t.caps[0] < best_caps[0]
                            || (t.caps[0] == best_caps[0] && t.caps[1] > best_caps[1]))
                    {
                        best_caps = t.caps;
                    }
                }
                inst => {
                    if let Some(r) = cur_rune
                        && let Some(target) = inst.matches_rune(r)
                    {
                        add_thread(
                            prog, target, next_pos, cur_rune, next_rune, &t.caps, &mut nextq,
                            &mut seen, generation,
                        );
                    }
                }
            }
        }

        std::mem::swap(&mut runq, &mut nextq);

        if cur_rune.is_none() {
            break;
        }
        prev = cur_rune;
        pos = next_pos;
    }

    if matched {
        Ok(Some(best_caps))
    } else {
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
fn add_thread(
    prog: &Program,
    start_pc: usize,
    pos: usize,
    prev: Option<u32>,
    next: Option<u32>,
    base_caps: &[isize],
    queue: &mut Vec<Thread>,
    seen: &mut [u32],
    generation: u32,
) {
    // Iterative DFS preserving exact leftmost-first priority order.
    enum Frame {
        Visit(usize),
        RestoreCap(usize, isize),
    }

    let mut caps = base_caps.to_vec();
    let mut stack = vec![Frame::Visit(start_pc)];

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::RestoreCap(slot, old) => {
                if slot < caps.len() {
                    caps[slot] = old;
                }
            }
            Frame::Visit(pc) => {
                if seen[pc] == generation {
                    continue;
                }
                seen[pc] = generation;
                match &prog.insts[pc] {
                    Inst::Fail => {}
                    Inst::Nop { out } => stack.push(Frame::Visit(*out)),
                    Inst::Alt { out, arg } => {
                        // Push arg first so out is popped and explored first.
                        stack.push(Frame::Visit(*arg));
                        stack.push(Frame::Visit(*out));
                    }
                    Inst::Capture { slot, out } => {
                        if *slot < caps.len() {
                            let old = caps[*slot];
                            caps[*slot] = pos as isize;
                            stack.push(Frame::RestoreCap(*slot, old));
                        }
                        stack.push(Frame::Visit(*out));
                    }
                    Inst::EmptyWidth { op, out } => {
                        if check_empty(*op, prev, next) {
                            stack.push(Frame::Visit(*out));
                        }
                    }
                    _ => {
                        queue.push(Thread {
                            pc,
                            caps: caps.clone(),
                        });
                    }
                }
            }
        }
    }
}

/// Finds up to `limit` non-overlapping submatch index vectors (`limit < 0` means all),
/// matching Go `Regexp.FindAllStringSubmatchIndex`.
pub fn find_all_submatch_bytes(
    prog: &Program,
    input: &[u8],
    limit: isize,
    longest: bool,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Vec<Vec<isize>>, ExecError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut pos: usize = 0;
    let mut last_end: isize = -1;

    while pos <= input.len() && (limit < 0 || (out.len() as isize) < limit) {
        let Some(m) = pikevm_exec(prog, input, pos, prog.num_cap, longest, cancel)? else {
            break;
        };
        let end = m[1] as usize;
        let accept;
        if end == pos {
            accept = m[0] != last_end;
            if pos == input.len() {
                pos += 1;
            } else {
                let (_, w) = decode_rune_bytes(&input[pos..]);
                pos += w.max(1);
            }
        } else {
            accept = true;
            pos = end;
        }
        last_end = end as isize;
        if accept {
            out.push(m);
        }
    }
    Ok(out)
}

/// Expands Go replacement `template` using submatch indices `match_idx` against `src` into `dst`.
pub fn expand_bytes(
    edition: Edition,
    subexp_names: &[String],
    dst: &mut Vec<u8>,
    template: &[u8],
    src: &[u8],
    match_idx: &[isize],
) {
    let mut i = 0usize;
    while i < template.len() {
        let Some(rel) = template[i..].iter().position(|&b| b == b'$') else {
            dst.extend_from_slice(&template[i..]);
            break;
        };
        dst.extend_from_slice(&template[i..i + rel]);
        i += rel;
        if i + 1 >= template.len() {
            dst.push(b'$');
            break;
        }
        if template[i + 1] == b'$' {
            dst.push(b'$');
            i += 2;
            continue;
        }
        if let Some((name, num, consumed)) = extract_expand_ref(edition, &template[i..]) {
            i += consumed;
            let group = if let Some(n) = num {
                Some(n)
            } else {
                subexp_names
                    .iter()
                    .enumerate()
                    .skip(1)
                    .find(|(idx, s)| {
                        s.as_bytes() == name
                            && idx * 2 + 1 < match_idx.len()
                            && match_idx[idx * 2] >= 0
                    })
                    .map(|(idx, _)| idx)
            };
            if let Some(g) = group
                && g * 2 + 1 < match_idx.len()
            {
                let lo = match_idx[g * 2];
                let hi = match_idx[g * 2 + 1];
                if lo >= 0 && hi >= lo && (hi as usize) <= src.len() {
                    dst.extend_from_slice(&src[lo as usize..hi as usize]);
                }
            }
        } else {
            dst.push(b'$');
            i += 1;
        }
    }
}

fn extract_expand_ref(edition: Edition, s: &[u8]) -> Option<(&[u8], Option<usize>, usize)> {
    // s[0] == b'$', s.len() >= 2
    if s[1] == b'{' {
        let close = s[2..].iter().position(|&b| b == b'}')?;
        let name = &s[2..2 + close];
        if name.is_empty() {
            return None;
        }
        let num = parse_nonneg_decimal(name);
        return Some((name, num, 2 + close + 1));
    }
    let mut end = 1usize;
    while end < s.len() {
        let (r, w) = decode_rune_bytes(&s[end..]);
        if r == b'_' as u32 || is_letter(edition, r) || is_digit(edition, r) {
            end += w;
        } else {
            break;
        }
    }
    if end == 1 {
        return None;
    }
    let name = &s[1..end];
    let num = parse_nonneg_decimal(name);
    Some((name, num, end))
}

fn parse_nonneg_decimal(b: &[u8]) -> Option<usize> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse::<usize>().ok()
}

/// Replaces all matches of `prog` in `input` with expanded `replacement`.
pub fn replace_all_bytes(
    prog: &Program,
    input: &[u8],
    replacement: &[u8],
    longest: bool,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Vec<u8>, ExecError> {
    let matches = find_all_submatch_bytes(prog, input, -1, longest, cancel)?;
    if matches.is_empty() {
        return Ok(input.to_vec());
    }
    let mut dst = Vec::with_capacity(input.len());
    let mut last = 0usize;
    for m in matches {
        let start = m[0] as usize;
        let end = m[1] as usize;
        dst.extend_from_slice(&input[last..start]);
        expand_bytes(
            prog.edition,
            &prog.subexp_names,
            &mut dst,
            replacement,
            input,
            &m,
        );
        last = end;
    }
    dst.extend_from_slice(&input[last..]);
    Ok(dst)
}

/// Replaces all matches of `prog` in `input` with literal `replacement` (no `$` expansion).
pub fn replace_all_literal_bytes(
    prog: &Program,
    input: &[u8],
    replacement: &[u8],
    longest: bool,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Vec<u8>, ExecError> {
    let matches = find_all_submatch_bytes(prog, input, -1, longest, cancel)?;
    if matches.is_empty() {
        return Ok(input.to_vec());
    }
    let mut dst = Vec::with_capacity(input.len());
    let mut last = 0usize;
    for m in matches {
        let start = m[0] as usize;
        let end = m[1] as usize;
        dst.extend_from_slice(&input[last..start]);
        dst.extend_from_slice(replacement);
        last = end;
    }
    dst.extend_from_slice(&input[last..]);
    Ok(dst)
}
