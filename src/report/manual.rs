// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2021-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2021 Adam Russell (adam@thecliguy.co.uk)

//! Embedded built-in man page renderer (`-m`/`--manual`).

use std::sync::OnceLock;

use regex::Regex;

use crate::error::exitcodes;
use crate::report::output_buffer::OutputBuffer;

const EMBEDDED_MANUAL: &str = include_str!("../../data/manual.txt");

/// Strips ANSI CSI color codes when colors are disabled and emits the embedded man page.
pub fn render_builtin_manual(out: &mut OutputBuffer) -> i32 {
    static RX_ANSI: OnceLock<Option<Regex>> = OnceLock::new();
    let content = if !out.use_colors {
        match RX_ANSI
            .get_or_init(|| Regex::new(r"\x1b\[\d+?m").ok())
            .as_ref()
        {
            Some(rx) => rx.replace_all(EMBEDDED_MANUAL, "").into_owned(),
            None => EMBEDDED_MANUAL.to_owned(),
        }
    } else {
        EMBEDDED_MANUAL.to_owned()
    };
    out.info(&content, true, true);
    exitcodes::GOOD
}
