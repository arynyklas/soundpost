// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Thompson NFA bytecode compiler and OnePass / prefix analysis.

use crate::syntax::{EmptyOp, Expr};
use crate::unicode::{Edition, append_folded_range, clean_ranges, match_ranges};

/// Single Thompson NFA instruction.
#[derive(Clone, Debug)]
pub enum Inst {
    /// Non-deterministic branch: try `out` first, then `arg`.
    Alt { out: usize, arg: usize },
    /// Record capture slot `slot` (even = start, odd = end), then jump to `out`.
    Capture { slot: usize, out: usize },
    /// Assert zero-width condition `op`, then jump to `out`.
    EmptyWidth { op: EmptyOp, out: usize },
    /// Match succeeded.
    Match,
    /// Dead state.
    Fail,
    /// Unconditional epsilon jump to `out`.
    Nop { out: usize },
    /// Match exact rune `ch`, then jump to `out`.
    Rune1 { ch: u32, out: usize },
    /// Match rune in sorted disjoint inclusive `ranges`, then jump to `out`.
    Rune { ranges: Vec<(u32, u32)>, out: usize },
    /// Match any rune except `\n`, then jump to `out`.
    RuneAnyNotNL { out: usize },
    /// Match any rune (including `\n`), then jump to `out`.
    RuneAny { out: usize },
}

impl Inst {
    #[inline]
    pub fn matches_rune(&self, r: u32) -> Option<usize> {
        match self {
            Inst::Rune1 { ch, out } => {
                if r == *ch {
                    Some(*out)
                } else {
                    None
                }
            }
            Inst::Rune { ranges, out } => {
                if match_ranges(r, ranges) {
                    Some(*out)
                } else {
                    None
                }
            }
            Inst::RuneAnyNotNL { out } => {
                if r != b'\n' as u32 {
                    Some(*out)
                } else {
                    None
                }
            }
            Inst::RuneAny { out } => Some(*out),
            _ => None,
        }
    }
}

/// Compiled Thompson NFA program.
#[derive(Clone, Debug)]
pub struct Program {
    pub edition: Edition,
    pub insts: Vec<Inst>,
    pub start: usize,
    /// Total capture slots = `(num_subexp + 1) * 2`.
    pub num_cap: usize,
    pub subexp_names: Vec<String>,
    pub anchored_start: bool,
    pub has_empty_assertions: bool,
    pub is_onepass: bool,
    pub units: u64,
}

impl Program {
    /// Compiles a simplified [`Expr`] into a [`Program`].
    pub fn compile(
        edition: Edition,
        expr: &Expr,
        num_subexp: usize,
        cap_names: Vec<String>,
    ) -> Self {
        let mut c = Compiler {
            edition,
            insts: Vec::new(),
            has_empty_assertions: false,
        };
        let cap0_open = c.emit(Inst::Capture { slot: 0, out: 0 });
        let body = c.compile_expr(expr);
        let cap0_close = c.emit(Inst::Capture { slot: 1, out: 0 });
        let match_pc = c.emit(Inst::Match);

        c.patch_out(cap0_open, body.start);
        c.patch_list(&body.outs, cap0_close);
        c.patch_out(cap0_close, match_pc);

        let anchored_start = is_anchored_start(&c.insts, cap0_open);
        let is_onepass = check_onepass(&c.insts, cap0_open);
        let units = compute_units(&c.insts);

        Self {
            edition,
            insts: c.insts,
            start: cap0_open,
            num_cap: (num_subexp + 1) * 2,
            subexp_names: cap_names,
            anchored_start,
            has_empty_assertions: c.has_empty_assertions,
            is_onepass,
            units,
        }
    }
}

struct Frag {
    start: usize,
    outs: Vec<Patch>,
    nullable: bool,
}

#[derive(Clone, Copy)]
enum Patch {
    Out(usize),
    Arg(usize),
}

struct Compiler {
    edition: Edition,
    insts: Vec<Inst>,
    has_empty_assertions: bool,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> usize {
        let pc = self.insts.len();
        self.insts.push(inst);
        pc
    }

    fn patch_out(&mut self, pc: usize, target: usize) {
        match &mut self.insts[pc] {
            Inst::Alt { out, .. }
            | Inst::Capture { out, .. }
            | Inst::EmptyWidth { out, .. }
            | Inst::Nop { out }
            | Inst::Rune1 { out, .. }
            | Inst::Rune { out, .. }
            | Inst::RuneAnyNotNL { out }
            | Inst::RuneAny { out } => *out = target,
            Inst::Match | Inst::Fail => {}
        }
    }

    fn patch_arg(&mut self, pc: usize, target: usize) {
        if let Inst::Alt { arg, .. } = &mut self.insts[pc] {
            *arg = target;
        }
    }

    fn patch_list(&mut self, list: &[Patch], target: usize) {
        for &p in list {
            match p {
                Patch::Out(pc) => self.patch_out(pc, target),
                Patch::Arg(pc) => self.patch_arg(pc, target),
            }
        }
    }

    fn compile_expr(&mut self, expr: &Expr) -> Frag {
        match expr {
            Expr::EmptyMatch => {
                let pc = self.emit(Inst::Nop { out: 0 });
                Frag {
                    start: pc,
                    outs: vec![Patch::Out(pc)],
                    nullable: true,
                }
            }
            Expr::NoMatch => {
                let pc = self.emit(Inst::Fail);
                Frag {
                    start: pc,
                    outs: Vec::new(),
                    nullable: false,
                }
            }
            Expr::Literal { chars, fold_case } => {
                if chars.is_empty() {
                    let pc = self.emit(Inst::Nop { out: 0 });
                    return Frag {
                        start: pc,
                        outs: vec![Patch::Out(pc)],
                        nullable: true,
                    };
                }
                let mut frags = Vec::with_capacity(chars.len());
                for &ch in chars {
                    let pc = if *fold_case {
                        let mut ranges = Vec::new();
                        append_folded_range(self.edition, ch, ch, &mut ranges);
                        clean_ranges(&mut ranges);
                        if ranges.len() == 1 && ranges[0].0 == ranges[0].1 {
                            self.emit(Inst::Rune1 {
                                ch: ranges[0].0,
                                out: 0,
                            })
                        } else {
                            self.emit(Inst::Rune { ranges, out: 0 })
                        }
                    } else {
                        self.emit(Inst::Rune1 { ch, out: 0 })
                    };
                    frags.push(Frag {
                        start: pc,
                        outs: vec![Patch::Out(pc)],
                        nullable: false,
                    });
                }
                self.concat_frags(frags)
            }
            Expr::CharClass(ranges) => {
                if ranges.is_empty() {
                    let pc = self.emit(Inst::Fail);
                    return Frag {
                        start: pc,
                        outs: Vec::new(),
                        nullable: false,
                    };
                }
                let pc = if ranges.len() == 1 && ranges[0].0 == ranges[0].1 {
                    self.emit(Inst::Rune1 {
                        ch: ranges[0].0,
                        out: 0,
                    })
                } else {
                    self.emit(Inst::Rune {
                        ranges: ranges.clone(),
                        out: 0,
                    })
                };
                Frag {
                    start: pc,
                    outs: vec![Patch::Out(pc)],
                    nullable: false,
                }
            }
            Expr::AnyCharNotNL => {
                let pc = self.emit(Inst::RuneAnyNotNL { out: 0 });
                Frag {
                    start: pc,
                    outs: vec![Patch::Out(pc)],
                    nullable: false,
                }
            }
            Expr::AnyChar => {
                let pc = self.emit(Inst::RuneAny { out: 0 });
                Frag {
                    start: pc,
                    outs: vec![Patch::Out(pc)],
                    nullable: false,
                }
            }
            Expr::Empty(op) => {
                self.has_empty_assertions = true;
                let pc = self.emit(Inst::EmptyWidth { op: *op, out: 0 });
                Frag {
                    start: pc,
                    outs: vec![Patch::Out(pc)],
                    nullable: true,
                }
            }
            Expr::Capture { cap, sub, .. } => {
                let open = self.emit(Inst::Capture {
                    slot: cap * 2,
                    out: 0,
                });
                let body = self.compile_expr(sub);
                let close = self.emit(Inst::Capture {
                    slot: cap * 2 + 1,
                    out: 0,
                });
                self.patch_out(open, body.start);
                self.patch_list(&body.outs, close);
                Frag {
                    start: open,
                    outs: vec![Patch::Out(close)],
                    nullable: body.nullable,
                }
            }
            Expr::Concat(subs) => {
                if subs.is_empty() {
                    let pc = self.emit(Inst::Nop { out: 0 });
                    return Frag {
                        start: pc,
                        outs: vec![Patch::Out(pc)],
                        nullable: true,
                    };
                }
                let frags: Vec<Frag> = subs.iter().map(|s| self.compile_expr(s)).collect();
                self.concat_frags(frags)
            }
            Expr::Alternate(subs) => {
                if subs.is_empty() {
                    let pc = self.emit(Inst::Fail);
                    return Frag {
                        start: pc,
                        outs: Vec::new(),
                        nullable: false,
                    };
                }
                let mut frags: Vec<Frag> = subs.iter().map(|s| self.compile_expr(s)).collect();
                let mut acc = frags.pop().unwrap();
                while let Some(left) = frags.pop() {
                    let alt = self.emit(Inst::Alt {
                        out: left.start,
                        arg: acc.start,
                    });
                    let mut outs = left.outs;
                    outs.extend(acc.outs);
                    acc = Frag {
                        start: alt,
                        outs,
                        nullable: left.nullable || acc.nullable,
                    };
                }
                acc
            }
            Expr::Quest { sub, non_greedy } => {
                let body = self.compile_expr(sub);
                self.quest_frag(body, *non_greedy)
            }
            Expr::Star { sub, non_greedy } => {
                let body = self.compile_expr(sub);
                if body.nullable {
                    // Match Go regexp/syntax compile.go (golang.org/issue/46123):
                    // when f1 can match empty, compile f1* as (f1+)? for exact priority order.
                    let plus = self.plus_frag(body, *non_greedy);
                    self.quest_frag(plus, *non_greedy)
                } else {
                    self.loop_frag(body, *non_greedy, false)
                }
            }
            Expr::Plus { sub, non_greedy } => {
                let body = self.compile_expr(sub);
                self.plus_frag(body, *non_greedy)
            }
            Expr::Repeat { .. } => {
                let simplified = expr.simplify();
                self.compile_expr(&simplified)
            }
        }
    }

    fn quest_frag(&mut self, body: Frag, non_greedy: bool) -> Frag {
        let alt = if non_greedy {
            self.emit(Inst::Alt {
                out: 0,
                arg: body.start,
            })
        } else {
            self.emit(Inst::Alt {
                out: body.start,
                arg: 0,
            })
        };
        let mut outs = body.outs;
        outs.push(if non_greedy {
            Patch::Out(alt)
        } else {
            Patch::Arg(alt)
        });
        Frag {
            start: alt,
            outs,
            nullable: true,
        }
    }

    fn loop_frag(&mut self, body: Frag, non_greedy: bool, enter_body_first: bool) -> Frag {
        let alt = if non_greedy {
            self.emit(Inst::Alt {
                out: 0,
                arg: body.start,
            })
        } else {
            self.emit(Inst::Alt {
                out: body.start,
                arg: 0,
            })
        };
        self.patch_list(&body.outs, alt);
        Frag {
            start: if enter_body_first { body.start } else { alt },
            outs: vec![if non_greedy {
                Patch::Out(alt)
            } else {
                Patch::Arg(alt)
            }],
            nullable: if enter_body_first {
                body.nullable
            } else {
                true
            },
        }
    }

    fn plus_frag(&mut self, body: Frag, non_greedy: bool) -> Frag {
        self.loop_frag(body, non_greedy, true)
    }

    fn concat_frags(&mut self, mut frags: Vec<Frag>) -> Frag {
        let mut iter = frags.drain(..);
        let mut acc = iter.next().unwrap();
        for next in iter {
            self.patch_list(&acc.outs, next.start);
            acc.outs = next.outs;
            acc.nullable = acc.nullable && next.nullable;
        }
        acc
    }
}

fn is_anchored_start(insts: &[Inst], start: usize) -> bool {
    let mut visited = vec![false; insts.len()];
    let mut stack = vec![start];
    let mut saw_begin_text = false;
    while let Some(pc) = stack.pop() {
        if visited[pc] {
            continue;
        }
        visited[pc] = true;
        match &insts[pc] {
            Inst::Capture { out, .. } | Inst::Nop { out } => stack.push(*out),
            Inst::EmptyWidth {
                op: EmptyOp::BeginText,
                ..
            } => saw_begin_text = true,
            Inst::EmptyWidth { out, .. } => stack.push(*out),
            Inst::Alt { out, arg } => {
                stack.push(*out);
                stack.push(*arg);
            }
            _ => return false,
        }
    }
    saw_begin_text
}

/// Conservative OnePass check: true if the program has no `Alt` instructions at all
/// (pure linear chain of runes/captures/empty-width assertions).
fn check_onepass(insts: &[Inst], _start: usize) -> bool {
    !insts.iter().any(|i| matches!(i, Inst::Alt { .. }))
}

fn compute_units(insts: &[Inst]) -> u64 {
    let mut u = insts.len() as u64;
    for inst in insts {
        if let Inst::Rune { ranges, .. } = inst {
            u = u.saturating_add(ranges.len() as u64);
        }
    }
    u.max(1)
}
