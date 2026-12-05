// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2025-2026 Joe Testa (jtesta@positronsecurity.com)

//! Built-in SSH hardening guides (`--list-hardening-guides` and `--get-hardening-guide`).

use std::sync::OnceLock;

use serde::Deserialize;

use crate::algorithms::db::DatasetMetadata;
use crate::report::output_buffer::OutputBuffer;

const EMBEDDED_GUIDES_JSON: &str = include_str!("../../data/hardening_guides.json");
const INVALID_GUIDE_NAME_ERROR: &str =
    "Invalid guide name.  Run --list-hardening-guides to see list of valid guide names.";

/// Single shell step in a hardening guide.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct GuideCommand {
    pub heading: String,
    pub comment: String,
    pub command: String,
}

/// One versioned server or client hardening guide for a platform.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct HardeningGuide {
    pub server_guide: bool,
    pub version: u32,
    pub version_date: String,
    pub change_log: String,
    pub notes: String,
    pub commands: Vec<GuideCommand>,
}

/// Platform grouping in `data/hardening_guides.json`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PlatformGuides {
    pub platform: String,
    pub guides: Vec<HardeningGuide>,
}

/// Embedded hardening guide database.
#[derive(Debug, Clone, Deserialize)]
pub struct HardeningGuidesDb {
    pub metadata: DatasetMetadata,
    pub platforms: Vec<PlatformGuides>,
}

impl HardeningGuidesDb {
    /// Returns the global immutable hardening guides database compiled into the binary.
    pub fn master() -> Result<&'static Self, &'static str> {
        static CELL: OnceLock<Result<HardeningGuidesDb, String>> = OnceLock::new();
        CELL.get_or_init(|| {
            serde_json::from_str(EMBEDDED_GUIDES_JSON)
                .map_err(|e| format!("failed to parse embedded hardening_guides.json: {e}"))
        })
        .as_ref()
        .map_err(String::as_str)
    }

    /// Writes the list of server and client hardening guides matching upstream `Hardening_Guides.list_guides`.
    pub fn list_guides(&self, out: &mut OutputBuffer, verbose: bool) {
        let mut server_guide_names: Vec<String> = Vec::new();
        let mut client_guide_names: Vec<String> = Vec::new();

        for entry in &self.platforms {
            for guide in &entry.guides {
                let role = if guide.server_guide {
                    "Server"
                } else {
                    "Client"
                };
                let full_name = if verbose {
                    format!(
                        "{} {role} (version {}): {}: {}",
                        entry.platform, guide.version, guide.version_date, guide.change_log
                    )
                } else {
                    format!("{} {role}", entry.platform)
                };
                let target = if guide.server_guide {
                    &mut server_guide_names
                } else {
                    &mut client_guide_names
                };
                if !target.contains(&full_name) {
                    target.push(full_name);
                }
            }
        }

        server_guide_names.sort();
        client_guide_names.sort();

        out.head("\nServer hardening guides:\n", true);
        out.info(
            &format!("  * {}", server_guide_names.join("\n  * ")),
            true,
            false,
        );

        out.head("\nClient hardening guides:\n", true);
        out.info(
            &format!("  * {}", client_guide_names.join("\n  * ")),
            true,
            false,
        );
        out.info("\n", true, false);

        if !verbose {
            out.info(
                "Hint: add -v to --list-hardening-guides in order to see change log messages and prior versions.  Prior versions of hardening guides can be retrieved as well with --get-hardening-guide (i.e.: --get-hardening-guide \"Ubuntu 24.04 Server (version 1)\").\n",
                true,
                false,
            );
        }
    }

    /// Writes a single hardening guide matching upstream `Hardening_Guides.print_hardening_guide`.
    pub fn render_guide(&self, out: &mut OutputBuffer, platform_query: &str) -> bool {
        let mut platform = platform_query;
        let mut use_latest_version = true;
        let mut requested_version: u32 = 0;

        if let Some(pos) = platform.find(" (version ") {
            use_latest_version = false;
            let after = &platform[pos + 10..];
            let Some(rel_end) = after.find(')') else {
                out.fail(INVALID_GUIDE_NAME_ERROR, true, false, false);
                return false;
            };
            let Ok(ver) = after[..rel_end].parse::<u32>() else {
                out.fail(INVALID_GUIDE_NAME_ERROR, true, false, false);
                return false;
            };
            requested_version = ver;
            platform = &platform[..pos];
        }

        let Some(last_space) = platform.rfind(' ') else {
            out.fail(INVALID_GUIDE_NAME_ERROR, true, false, false);
            return false;
        };

        let os_name = &platform[..last_space];
        let last_word = &platform[last_space + 1..];
        let is_server = match last_word {
            "Server" => true,
            "Client" => false,
            _ => {
                out.fail(INVALID_GUIDE_NAME_ERROR, true, false, false);
                return false;
            }
        };

        let Some(platform_entry) = self.platforms.iter().find(|p| p.platform == os_name) else {
            out.fail(INVALID_GUIDE_NAME_ERROR, true, false, false);
            return false;
        };

        let mut selected: Option<&HardeningGuide> = None;
        let mut latest_version: u32 = 0;
        for guide in &platform_entry.guides {
            if guide.server_guide != is_server {
                continue;
            }
            if use_latest_version && guide.version > latest_version {
                selected = Some(guide);
                latest_version = guide.version;
            } else if !use_latest_version && guide.version == requested_version {
                selected = Some(guide);
            }
        }

        let Some(guide) = selected else {
            out.fail(INVALID_GUIDE_NAME_ERROR, true, false, false);
            return false;
        };

        let version_header = if use_latest_version {
            format!("\n#\n# Hardening guide for {platform_query} (version {latest_version})\n#\n")
        } else {
            format!("\n#\n# Hardening guide for {platform_query}\n#\n")
        };
        out.info(&version_header, true, false);

        for cmd in &guide.commands {
            if !cmd.heading.is_empty() {
                out.info(&format!("# {}", cmd.heading), true, false);
            }
            if !cmd.comment.is_empty() {
                out.info(&format!("# {}", cmd.comment), true, false);
            }
            out.info(&cmd.command, true, false);
            out.info("", true, false);
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_guides_consistency() {
        let db = HardeningGuidesDb::master().unwrap();
        assert_eq!(db.platforms.len(), 11);
        let total: usize = db.platforms.iter().map(|p| p.guides.len()).sum();
        assert_eq!(total, 33);

        for p in &db.platforms {
            for g in &p.guides {
                assert!(g.version > 0);
                assert!(!g.change_log.is_empty());
                let parts: Vec<&str> = g.version_date.split('-').collect();
                assert_eq!(parts.len(), 3);
                assert_eq!(parts[0].len(), 4);
                assert_eq!(parts[1].len(), 2);
                assert_eq!(parts[2].len(), 2);
                for c in &g.commands {
                    assert!(!c.heading.is_empty());
                    assert!(!c.command.is_empty());
                }
            }
        }
    }
}
