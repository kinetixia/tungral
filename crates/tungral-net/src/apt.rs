// SPDX-License-Identifier: MPL-2.0
//! Find enabled apt sources that need a port the firewall keeps closed.
use std::{fs, io::ErrorKind, path::Path};

fn plain_http(uri: &str) -> bool {
    let scheme = uri.split_once(':').map_or("", |(s, _)| s);
    scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("mirror+http")
}

/// The URIs of the enabled entries of a one-line style file.
fn list_uris(text: &str) -> Result<Vec<String>, String> {
    let mut uris = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let bad = || format!("line {} cannot be parsed", number + 1);
        let (kind, mut rest) = line.split_once(char::is_whitespace).ok_or_else(bad)?;
        if kind != "deb" && kind != "deb-src" {
            return Err(bad());
        }
        rest = rest.trim_start();
        if rest.starts_with('[') {
            rest = rest.split_once(']').ok_or_else(bad)?.1.trim_start();
        }
        let mut fields = rest.split_whitespace();
        let uri = fields.next().filter(|u| u.contains(':')).ok_or_else(bad)?;
        fields.next().ok_or_else(bad)?;
        uris.push(uri.to_owned());
    }
    Ok(uris)
}

/// The URIs of the enabled stanzas of a deb822 file.
fn deb822_uris(text: &str) -> Result<Vec<String>, String> {
    let mut uris = Vec::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    for (number, line) in text.lines().chain([""]).enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let bad = || format!("line {} cannot be parsed", number + 1);
        if line.trim().is_empty() {
            if fields.is_empty() {
                continue;
            }
            let field = |name: &str| {
                let found = fields.iter().find(|f| f.0 == name);
                found.map(|f| f.1.trim())
            };
            let disabled = field("enabled").is_some_and(|v| {
                ["no", "false", "0", "off", "disable", "without"]
                    .iter()
                    .any(|off| v.eq_ignore_ascii_case(off))
            });
            if !disabled {
                let (Some(found), Some(_), Some(_)) =
                    (field("uris"), field("types"), field("suites"))
                else {
                    return Err(format!(
                        "the stanza before line {} is incomplete",
                        number + 1
                    ));
                };
                uris.extend(found.split_whitespace().map(str::to_owned));
            }
            fields.clear();
        } else if line.starts_with([' ', '\t']) {
            let last = fields.last_mut().ok_or_else(bad)?;
            last.1.push(' ');
            last.1.push_str(line.trim());
        } else {
            let (name, value) = line.split_once(':').ok_or_else(bad)?;
            fields.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    Ok(uris)
}

/// A mirror list names further URIs, one at the start of each line.
fn mirrors(uri: &str) -> Result<Vec<String>, String> {
    let Some(path) = uri.strip_prefix("mirror+file:") else {
        return Ok(vec![uri.to_owned()]);
    };
    let text = fs::read_to_string(path).map_err(|e| format!("mirror list {path}: {e}"))?;
    let lines = text.lines().map(str::trim);
    Ok(lines
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect())
}

fn inspect(path: &Path, deb822: bool, findings: &mut Vec<String>) {
    let name = path.display();
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => return findings.push(format!("{name}: cannot be read: {e}")),
    };
    let parsed = if deb822 {
        deb822_uris(&text)
    } else {
        list_uris(&text)
    };
    let uris = parsed.and_then(|uris| {
        let all: Result<Vec<_>, _> = uris.iter().map(|u| mirrors(u)).collect();
        Ok(all?.concat())
    });
    match uris {
        Ok(uris) => findings.extend(
            uris.iter()
                .filter(|u| plain_http(u))
                .map(|u| format!("{name}: {u} uses plain HTTP")),
        ),
        Err(e) => findings.push(format!("{name}: {e}")),
    }
}

/// `root` is the apt configuration directory, normally /etc/apt.
pub fn findings(root: &Path) -> Vec<String> {
    let mut findings = Vec::new();
    let main = root.join("sources.list");
    if main.symlink_metadata().is_ok() {
        inspect(&main, false, &mut findings);
    }
    let parts = root.join("sources.list.d");
    let entries = fs::read_dir(&parts).and_then(|d| d.collect::<Result<Vec<_>, _>>());
    match entries {
        Ok(mut entries) => {
            entries.sort_by_key(fs::DirEntry::file_name);
            for entry in entries {
                let path = entry.path();
                match path.extension().and_then(|e| e.to_str()) {
                    Some("list") => inspect(&path, false, &mut findings),
                    Some("sources") => inspect(&path, true, &mut findings),
                    _ => {}
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => findings.push(format!("{}: cannot be read: {e}", parts.display())),
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_plain_http_sources_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("sources.list.d")).unwrap();
        let write = |name: &str, text: &str| fs::write(root.join(name), text).unwrap();
        write(
            "sources.list",
            "# deb http://old.example trixie main\ndeb https://a.example trixie main\n",
        );
        assert!(findings(root).is_empty());
        write(
            "sources.list.d/a.list",
            "deb [arch=amd64 signed-by=/k.gpg] http://b.example trixie main # c\n",
        );
        write(
            "sources.list.d/b.sources",
            "Types: deb\nURIs: https://c.example\n http://d.example\nSuites: trixie\n\n\
             Enabled: no\nTypes: deb\nURIs: http://off.example\nSuites: trixie\n",
        );
        write("sources.list.d/ignored.save", "deb http://e.example x y\n");
        let found = findings(root);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("a.list: http://b.example"));
        assert!(found[1].contains("b.sources: http://d.example"));
    }

    #[test]
    fn what_cannot_be_read_or_parsed_is_a_finding() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let parts = root.join("sources.list.d");
        fs::create_dir_all(parts.join("directory.list")).unwrap();
        for (name, text) in [
            ("a.list", "dep https://a.example trixie main\n"),
            ("b.sources", "URIs: https://a.example\n"),
            ("c.sources", "not a field\n"),
            (
                "d.list",
                "deb mirror+file:/nonexistent/mirrors trixie main\n",
            ),
        ] {
            fs::write(parts.join(name), text).unwrap();
        }
        assert_eq!(findings(root).len(), 5);
    }
}
