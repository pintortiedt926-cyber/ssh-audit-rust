// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2021 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Section-aware buffered output writer supporting severity levels, batch mode, and ANSI colors.

use std::io::{self, Write};
use std::sync::OnceLock;

/// Minimum output severity level controlled by `-l`/`--level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum OutputLevel {
    #[default]
    Info = 0,
    Warn = 1,
    Fail = 2,
}

impl OutputLevel {
    /// Parses a level name (`info`, `warn`, `fail`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "warn" => Some(Self::Warn),
            "fail" => Some(Self::Fail),
            _ => None,
        }
    }

    /// Upstream string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Head,
    Good,
    Info,
    Warn,
    Fail,
}

impl LineKind {
    fn rank(self) -> usize {
        match self {
            Self::Info | Self::Good => 0,
            Self::Warn => 1,
            Self::Fail => 2,
            Self::Head => usize::MAX,
        }
    }

    fn ansi_code(self) -> Option<u8> {
        #[cfg(windows)]
        {
            match self {
                Self::Head => Some(96),
                Self::Good => Some(92),
                Self::Warn => Some(93),
                Self::Fail => Some(91),
                Self::Info => None,
            }
        }
        #[cfg(not(windows))]
        {
            match self {
                Self::Head => Some(36),
                Self::Good => Some(32),
                Self::Warn => Some(33),
                Self::Fail => Some(31),
                Self::Info => None,
            }
        }
    }
}

fn detect_color_support() -> bool {
    static CELL: OnceLock<bool> = OnceLock::new();
    *CELL.get_or_init(|| {
        #[cfg(windows)]
        {
            enable_ansi_support::enable_ansi_support().is_ok()
        }
        #[cfg(not(windows))]
        {
            true
        }
    })
}

/// Buffered output accumulator mirroring upstream `OutputBuffer`.
#[derive(Debug, Clone)]
pub struct OutputBuffer {
    pub buffer_output: bool,
    buffer: Vec<String>,
    in_section: bool,
    section: Vec<String>,
    pub batch: bool,
    pub verbose: bool,
    pub debug: bool,
    pub use_colors: bool,
    pub json: bool,
    min_level: usize,
    colors_supported: bool,
    line_ended: bool,
}

impl Default for OutputBuffer {
    fn default() -> Self {
        Self::new(true)
    }
}

impl OutputBuffer {
    /// Creates a new `OutputBuffer`.
    #[must_use]
    pub fn new(buffer_output: bool) -> Self {
        Self {
            buffer_output,
            buffer: Vec::new(),
            in_section: false,
            section: Vec::new(),
            batch: false,
            verbose: false,
            debug: false,
            use_colors: true,
            json: false,
            min_level: 0,
            colors_supported: detect_color_support(),
            line_ended: true,
        }
    }

    /// Overrides detected terminal color support (useful for deterministic tests).
    pub fn set_colors_supported(&mut self, supported: bool) {
        self.colors_supported = supported;
    }

    /// Returns `true` if ANSI color sequences are supported on this platform/handle.
    #[must_use]
    pub fn colors_supported(&self) -> bool {
        self.colors_supported
    }

    /// Sets the minimum severity level to emit.
    pub fn set_level(&mut self, level: OutputLevel) {
        self.min_level = level as usize;
    }

    /// Returns the active minimum severity level.
    #[must_use]
    pub fn level(&self) -> OutputLevel {
        match self.min_level {
            0 => OutputLevel::Info,
            1 => OutputLevel::Warn,
            _ => OutputLevel::Fail,
        }
    }

    /// Begins routing output lines into a temporary section buffer.
    pub fn begin_section(&mut self) {
        self.in_section = true;
    }

    /// Stops routing output lines into the section buffer (without flushing it yet).
    pub fn end_section(&mut self) {
        self.in_section = false;
    }

    /// Returns `true` if no lines were emitted into the current section buffer.
    #[must_use]
    pub fn is_section_empty(&self) -> bool {
        self.section.is_empty()
    }

    /// Appends the section buffer (optionally sorted) into the main buffer and clears it.
    pub fn flush_section(&mut self, sort_section: bool) {
        if sort_section {
            self.section.sort();
        }
        self.buffer.append(&mut self.section);
    }

    /// Discards the pending section buffer without appending it to the main buffer.
    pub fn discard_section(&mut self) {
        self.section.clear();
    }

    /// Returns all buffered lines joined by `'\n'` and clears the buffer.
    pub fn take_buffer(&mut self) -> String {
        self.flush_section(false);
        let joined = self.buffer.join("\n");
        self.buffer.clear();
        self.line_ended = true;
        joined
    }

    /// Clears all buffered output (including any pending section).
    pub fn reset(&mut self) {
        self.section.clear();
        self.buffer.clear();
        self.in_section = false;
        self.line_ended = true;
    }

    /// Flushes buffered lines to `stdout` with a trailing newline (ignores broken pipe).
    pub fn write_stdout(&mut self) {
        let text = self.take_buffer();
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{text}");
        let _ = stdout.flush();
    }

    fn emit(&mut self, kind: LineKind, s: &str, line_ended: bool, always_print: bool) {
        if !always_print && kind.rank() < self.min_level {
            return;
        }

        let formatted = if self.use_colors && self.colors_supported && !s.is_empty() {
            match kind.ansi_code() {
                Some(code) => format!("\x1b[0;{code}m{s}\x1b[0m"),
                None => s.to_owned(),
            }
        } else {
            s.to_owned()
        };

        if self.buffer_output {
            let target = if self.in_section {
                &mut self.section
            } else {
                &mut self.buffer
            };
            if !self.line_ended {
                if let Some(last) = target.last_mut() {
                    last.push_str(&formatted);
                } else {
                    target.push(formatted);
                }
            } else {
                target.push(formatted);
            }
            self.line_ended = line_ended;
        } else {
            let mut stdout = io::stdout().lock();
            if line_ended {
                let _ = writeln!(stdout, "{formatted}");
            } else {
                let _ = write!(stdout, "{formatted}");
            }
            let _ = stdout.flush();
        }
    }

    pub fn head(&mut self, s: &str, line_ended: bool) {
        if !self.batch {
            self.emit(LineKind::Head, s, line_ended, false);
        }
    }

    pub fn good(&mut self, s: &str, line_ended: bool, always_print: bool) {
        self.emit(LineKind::Good, s, line_ended, always_print);
    }

    pub fn info(&mut self, s: &str, line_ended: bool, always_print: bool) {
        self.emit(LineKind::Info, s, line_ended, always_print);
    }

    pub fn warn(&mut self, s: &str, line_ended: bool, always_print: bool) {
        self.emit(LineKind::Warn, s, line_ended, always_print);
    }

    pub fn fail(&mut self, s: &str, line_ended: bool, write_now: bool, always_print: bool) {
        self.emit(LineKind::Fail, s, line_ended, always_print);
        if write_now {
            self.write_stdout();
        }
    }

    pub fn sep(&mut self) {
        if !self.batch {
            self.emit(LineKind::Info, "", true, false);
        }
    }

    /// Emits a line when verbose or debug logging is active.
    pub fn v(&mut self, s: &str, write_now: bool) {
        if self.verbose || self.debug {
            self.info(s, true, false);
            if write_now {
                self.write_stdout();
            }
        }
    }

    /// Emits a line when debug logging is active.
    pub fn d(&mut self, s: &str, write_now: bool) {
        if self.debug {
            self.info(s, true, false);
            if write_now {
                self.write_stdout();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_batch_filtering() {
        let mut out = OutputBuffer::new(true);
        out.use_colors = false;
        out.set_level(OutputLevel::Warn);
        out.info("info", true, false);
        out.head("head", true);
        out.good("good", true, false);
        out.warn("warn", true, false);
        out.fail("fail", true, false, false);
        assert_eq!(out.take_buffer(), "head\nwarn\nfail");

        out.set_level(OutputLevel::Info);
        out.batch = true;
        out.head("hidden", true);
        out.sep();
        out.good("shown", true, false);
        assert_eq!(out.take_buffer(), "shown");
    }

    #[test]
    fn ansi_colors_and_inline_append() {
        let mut out = OutputBuffer::new(true);
        out.set_colors_supported(true);
        out.use_colors = true;
        out.info("Result: ", false, false);
        out.good("Passed", true, false);
        let text = out.take_buffer();
        assert!(text.starts_with("Result: \x1b[0;"));
        assert!(text.ends_with("Passed\x1b[0m"));
    }
}
