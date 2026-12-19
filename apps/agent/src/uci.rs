//! A reader of OpenWrt's UCI files (`/etc/config/<package>`): the agent's own config on OpenWrt and
//! the router settings the `router` module reports. It reads the committed files only, never
//! the uncommitted changes under `/tmp/.uci`, and starts no `uci` process.
//!
//! The grammar is libuci's: `config <type> [<name>]`, `option <key> <value>` and
//! `list <key> <value>`, words unquoted, in single quotes (taken as they are) or in double quotes
//! (with backslash escapes), adjacent quoted parts joined, `#` starting a comment.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// One `config` section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    /// The section type: `zone`, `host`, `dnsmasq`.
    pub kind: String,
    /// The section name, if it has one.
    pub name: Option<String>,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl Section {
    pub fn option(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }

    /// The values of `list <key>`, empty when there are none.
    pub fn list(&self, key: &str) -> &[String] {
        self.lists.get(key).map_or(&[], Vec::as_slice)
    }

    /// Whether `option <key>` is a UCI true (`1`, `yes`, `on`, `true`, `enabled`).
    pub fn enabled(&self, key: &str) -> Option<bool> {
        self.option(key).map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "yes" | "on" | "true" | "enabled"
            )
        })
    }
}

/// The sections of the UCI file at `path`, or `None` when it cannot be read or parsed.
pub fn load(path: &Path) -> Option<Vec<Section>> {
    parse(&fs::read_to_string(path).ok()?).ok()
}

/// The sections of a UCI file, or the number of the first line that does not parse.
pub fn parse(text: &str) -> Result<Vec<Section>, usize> {
    let mut sections: Vec<Section> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let words = words(line).ok_or(number + 1)?;
        let Some((keyword, rest)) = words.split_first() else {
            continue;
        };
        match (keyword.as_str(), rest) {
            ("package", [_]) => {}
            ("config", [kind]) => sections.push(Section {
                kind: kind.clone(),
                ..Section::default()
            }),
            ("config", [kind, name]) => sections.push(Section {
                kind: kind.clone(),
                name: Some(name.clone()),
                ..Section::default()
            }),
            ("option", [key, value]) => {
                let section = sections.last_mut().ok_or(number + 1)?;
                section.options.insert(key.clone(), value.clone());
            }
            ("list", [key, value]) => {
                let section = sections.last_mut().ok_or(number + 1)?;
                section
                    .lists
                    .entry(key.clone())
                    .or_default()
                    .push(value.clone());
            }
            _ => return Err(number + 1),
        }
    }
    Ok(sections)
}

/// The words of one line, quotes removed; `None` on an unterminated quote or a dangling escape.
fn words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        match chars.peek() {
            None | Some('#') => return Some(words),
            Some(_) => {}
        }
        let mut word = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                break;
            }
            chars.next();
            match c {
                '\'' => loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                },
                '"' => loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => word.push(chars.next()?),
                        c => word.push(c),
                    }
                },
                '\\' => word.push(chars.next()?),
                c => word.push(c),
            }
        }
        words.push(word);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_options_and_lists() {
        let text = "\
package firewall
# a comment
config defaults
\toption input\t\tREJECT

config zone 'lan'
\toption name\t\tlan
\tlist   network\t\t'lan'
\tlist   network\t\t\"guest\"  # trailing comment
\toption description 'it''s \"quoted\"'
\toption path \"a\\\"b\"

config host
\toption name 'printer'
";
        let sections = parse(text).expect("parses");
        assert_eq!(sections.len(), 3);
        assert_eq!(sections[0].kind, "defaults");
        assert_eq!(sections[0].option("input"), Some("REJECT"));
        let zone = &sections[1];
        assert_eq!(zone.name.as_deref(), Some("lan"));
        assert_eq!(zone.list("network"), ["lan", "guest"]);
        assert_eq!(zone.option("description"), Some("its \"quoted\""));
        assert_eq!(zone.option("path"), Some("a\"b"));
        assert!(zone.list("device").is_empty());
        assert_eq!(sections[2].option("name"), Some("printer"));
        assert_eq!(sections[2].name, None);
    }

    #[test]
    fn reads_booleans() {
        let sections =
            parse("config agent\n option a 1\n option b off\n option c Yes\n").expect("parses");
        assert_eq!(sections[0].enabled("a"), Some(true));
        assert_eq!(sections[0].enabled("b"), Some(false));
        assert_eq!(sections[0].enabled("c"), Some(true));
        assert_eq!(sections[0].enabled("d"), None);
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for (text, line) in [
            ("option name x\n", 1),
            ("config zone\n option name 'open\n", 2),
            ("config zone\n option name\n", 2),
            ("config zone\n bogus a b\n", 2),
            ("config zone a b\n", 1),
            ("config zone\n option a \"x\\", 2),
        ] {
            assert_eq!(parse(text), Err(line), "{text}");
        }
    }
}
