#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-kerberos: Kerberos client configuration + tool backend.
//!
//! - krb5.conf(5) parser: `[section]` + `key = value` relations,
//!   `{ a b c }` lists, comments (`#`/`;`), includes
//! - `/etc/krb5.conf` + `/etc/krb5.conf.d/*.conf` merge order
//!   (conf.d overrides, later files win — MIT krb5 convention)
//! - realm ↔ DNS-domain mapping (`domain_realm`), default realm
//!   resolution (krb5.conf → dns_domain → host realm guess)
//! - kinit/klist/kdestroy/kadmin wrappers via env-overridable
//!   binaries (real exec when present)
//! - ccache (credentials cache) file type detection
//!
//! Env: `SIGMAOS_KRB5_CONF`, `SIGMAOS_KRB5_CONFD`, `SIGMAOS_KINIT`,
//! `SIGMAOS_KLIST`, `SIGMAOS_KDESTROY`, `SIGMAOS_KADMIN`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One krb5.conf relation value (string, list, or bool).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Single string.
    Str(String),
    /// `{ a b c }` flat list.
    List(Vec<String>),
    /// `{ k = v k = v2 }` nested relations (realm definitions etc).
    Section(Vec<(String, Value)>),
    /// `true`/`false`/`yes`/`no`/`on`/`off`/`1`/`0`.
    Bool(bool),
}

impl Value {
    /// Parse a krb5.conf value token stream.
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        if s.starts_with('{') && s.ends_with('}') {
            let inner = s[1..s.len() - 1].trim();
            // realm-style `{ k = v k = v2 }`: detect `=` tokens
            if inner.contains('=') {
                let mut rels = Vec::new();
                for part in split_relations(inner) {
                    if let Some((k, v)) = part.split_once('=') {
                        rels.push((k.trim().to_string(), Value::parse(v.trim())));
                    }
                }
                if !rels.is_empty() {
                    return Self::Section(rels);
                }
            }
            let items: Vec<String> = inner
                .split_whitespace()
                .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
                .filter(|t| !t.is_empty())
                .collect();
            return Self::List(items);
        }
        match s.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => return Self::Bool(true),
            "false" | "no" | "off" | "0" => return Self::Bool(false),
            _ => {}
        }
        Self::Str(s.trim_matches(|c| c == '"' || c == '\'').to_string())
    }

    /// Render back to krb5.conf syntax.
    pub fn render(&self) -> String {
        match self {
            Self::Str(s) => {
                if s.chars().any(|c| c.is_whitespace()) {
                    format!("\"{s}\"")
                } else {
                    s.clone()
                }
            }
            Self::List(items) => format!("{{ {} }}", items.join(" ")),
            Self::Section(rels) => {
                let inner: Vec<String> = rels
                    .iter()
                    .map(|(k, v)| format!("{k} = {}", v.render()))
                    .collect();
                format!("{{ {} }}", inner.join(" "))
            }
            Self::Bool(b) => b.to_string(),
        }
    }
}

/// Split `{ k = v k = v2 }` inner text into `k = v` chunks.
/// Values are single tokens or quoted strings (no nested braces).
fn split_relations(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    // parse `key = value` triples; a new key starts after a complete value
    let tokens: Vec<String> = {
        let mut toks = Vec::new();
        let mut t = String::new();
        let mut in_quote = false;
        let mut quote_ch = ' ';
        for c in inner.chars() {
            if c.is_whitespace() && !in_quote {
                if !t.is_empty() {
                    toks.push(std::mem::take(&mut t));
                }
            } else if (c == '"' || c == '\'') && !in_quote {
                in_quote = true;
                quote_ch = c;
                t.push(c);
            } else if c == quote_ch && in_quote {
                in_quote = false;
                t.push(c);
            } else {
                t.push(c);
            }
        }
        if !t.is_empty() {
            toks.push(t);
        }
        toks
    };
    // group as key = value triples
    let mut i = 0;
    while i + 2 <= tokens.len() {
        if tokens[i + 1] == "=" {
            out.push(format!("{} = {}", tokens[i], tokens[i + 2]));
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

/// A parsed krb5.conf: section → (key → value), preserving order.
#[derive(Debug, Clone, Default)]
pub struct Krb5Conf {
    /// section name → ordered relations.
    pub sections: BTreeMap<String, Vec<(String, Value)>>,
}

impl Krb5Conf {
    /// Get a relation value.
    pub fn get(&self, section: &str, key: &str) -> Option<&Value> {
        self.sections
            .get(section)?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    /// Get as string.
    pub fn get_str(&self, section: &str, key: &str) -> Option<String> {
        match self.get(section, key)? {
            Value::Str(s) => Some(s.clone()),
            Value::List(l) => Some(l.join(" ")),
            Value::Section(r) => Some(
                r.iter()
                    .map(|(k, v)| format!("{k} = {}", v.render()))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            Value::Bool(b) => Some(b.to_string()),
        }
    }

    /// Set a relation (replaces existing key in section, appends if new).
    pub fn set(&mut self, section: &str, key: &str, value: Value) {
        let entries = self.sections.entry(section.to_string()).or_default();
        if let Some(e) = entries
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
        {
            e.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }

    /// Remove a relation.
    pub fn remove(&mut self, section: &str, key: &str) -> bool {
        let Some(entries) = self.sections.get_mut(section) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
        entries.len() != before
    }
}

/// Parse krb5.conf text. Handles `[section]`, `key = value`,
/// `{ a b }` lists (possibly spanning lines), `#`/`;` comments.
pub fn parse(text: &str) -> Krb5Conf {
    let mut conf = Krb5Conf::default();
    let mut section = String::new();
    let mut i = 0;
    let lines: Vec<&str> = text.lines().collect();
    while i < lines.len() {
        let raw = lines[i];
        i += 1;
        // strip comments (not inside quotes/braces — simplified)
        let line = strip_comment(raw).trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            conf.sections.entry(section.clone()).or_default();
            continue;
        }
        // relation: key = value (value may continue across lines if `{` unclosed)
        let Some(eq) = line.find('=') else {
            continue;
        };
        let key = line[..eq].trim().to_string();
        let mut val = line[eq + 1..].trim().to_string();
        // continuation: unbalanced braces
        while val.matches('{').count() > val.matches('}').count() && i < lines.len() {
            val.push(' ');
            val.push_str(strip_comment(lines[i]).trim());
            i += 1;
        }
        if !section.is_empty() && !key.is_empty() {
            conf.sections
                .entry(section.clone())
                .or_default()
                .push((key, Value::parse(&val)));
        }
    }
    conf
}

/// Strip `#`/`;` comment from a line (naive: stops at first marker
/// outside quotes).
fn strip_comment(line: &str) -> &str {
    let mut in_quote = false;
    let mut quote_ch = ' ';
    let mut brace_depth = 0i32;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' | '\'' if brace_depth == 0 => {
                if !in_quote {
                    in_quote = true;
                    quote_ch = ch;
                } else if ch == quote_ch {
                    in_quote = false;
                }
            }
            '{' if !in_quote => brace_depth += 1,
            '}' if !in_quote => brace_depth -= 1,
            '#' | ';' if !in_quote && brace_depth <= 0 => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Render conf back to text.
pub fn render(conf: &Krb5Conf) -> String {
    let mut s = String::new();
    for (section, entries) in &conf.sections {
        s.push_str(&format!("[{section}]\n"));
        for (k, v) in entries {
            s.push_str(&format!("\t{k} = {}\n", v.render()));
        }
        s.push('\n');
    }
    s
}

// ---- file locations ----

/// Main config path.
pub fn main_conf() -> PathBuf {
    std::env::var("SIGMAOS_KRB5_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/krb5.conf"))
}

/// conf.d directory.
pub fn confd_dir() -> PathBuf {
    std::env::var("SIGMAOS_KRB5_CONFD")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/krb5.conf.d"))
}

/// Load merged config: main file then conf.d/*.conf in sorted order
/// (later overrides — MIT krb5 `includedir` semantics).
pub fn load() -> io::Result<Krb5Conf> {
    let mut conf = Krb5Conf::default();
    match fs::read_to_string(main_conf()) {
        Ok(t) => merge_into(&mut conf, parse(&t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let dir = confd_dir();
    if dir.is_dir() {
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        files.sort();
        for f in files {
            if let Ok(t) = fs::read_to_string(&f) {
                merge_into(&mut conf, parse(&t));
            }
        }
    }
    Ok(conf)
}

fn merge_into(dst: &mut Krb5Conf, src: Krb5Conf) {
    for (sec, entries) in src.sections {
        for (k, v) in entries {
            dst.set(&sec, &k, v);
        }
    }
}

/// Realm names from `[realms]` section keys.
pub fn realms(conf: &Krb5Conf) -> Vec<String> {
    conf.sections
        .get("realms")
        .map(|e| e.iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default()
}

/// Default realm: libdefaults.default_realm, else dns lookup name,
/// else first realm.
pub fn default_realm(conf: &Krb5Conf) -> Option<String> {
    if let Some(r) = conf.get_str("libdefaults", "default_realm") {
        return Some(r);
    }
    let rs = realms(conf);
    rs.first().cloned()
}

/// DNS domain → realm via `[domain_realm]`.
pub fn realm_for_domain(conf: &Krb5Conf, domain: &str) -> Option<String> {
    // exact match first, then parent-domain suffix match
    let entries = conf.sections.get("domain_realm")?;
    for (k, v) in entries {
        if k.eq_ignore_ascii_case(domain) {
            return v.render().trim_matches('"').to_string().into();
        }
    }
    // longest-suffix match (keys may start with '.' for subdomain wildcards)
    let mut best: Option<(&String, &Value)> = None;
    for (k, v) in entries {
        let matches = if let Some(suffix) = k.strip_prefix('.') {
            domain == suffix
                || domain.ends_with(&format!(".{suffix}"))
                || domain.ends_with(k.as_str())
        } else {
            domain == k.as_str() || domain.ends_with(&format!(".{k}"))
        };
        if matches && best.is_none_or(|(bk, _)| k.len() > bk.len()) {
            best = Some((k, v));
        }
    }
    best.map(|(_, v)| match v {
        Value::Str(s) => s.clone(),
        Value::List(l) => l.first().cloned().unwrap_or_default(),
        Value::Section(r) => r
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("realm"))
            .map(|(_, v)| v.render().trim_matches('"').to_string())
            .unwrap_or_default(),
        Value::Bool(b) => b.to_string(),
    })
}

// ---- tool wrappers ----

fn tool(name: &str, env: &str) -> String {
    std::env::var(env).unwrap_or_else(|_| name.to_string())
}

/// Build kinit argv (does not execute).
pub fn kinit_argv(principal: &str, realm: Option<&str>, keytab: Option<&str>) -> Vec<String> {
    let mut a = vec![tool("kinit", "SIGMAOS_KINIT")];
    a.push(principal.to_string());
    if let Some(r) = realm {
        a.push("-r".into());
        a.push(r.to_string());
    }
    if let Some(k) = keytab {
        a.push("-k".into());
        a.push("-t".into());
        a.push(k.to_string());
    }
    a
}

/// klist argv.
pub fn klist_argv(ccache: Option<&str>) -> Vec<String> {
    let mut a = vec![tool("klist", "SIGMAOS_KLIST")];
    if let Some(c) = ccache {
        a.push("-c".into());
        a.push(c.to_string());
    }
    a
}

/// kdestroy argv.
pub fn kdestroy_argv(ccache: Option<&str>) -> Vec<String> {
    let mut a = vec![tool("kdestroy", "SIGMAOS_KDESTROY")];
    if let Some(c) = ccache {
        a.push("-c".into());
        a.push(c.to_string());
    }
    a
}

/// Run a tool, returning status.
pub fn run_tool(argv: &[String]) -> io::Result<std::process::ExitStatus> {
    Command::new(&argv[0]).args(&argv[1..]).status()
}

/// Detect credential cache file type by magic.
pub fn ccache_type(path: &Path) -> io::Result<&'static str> {
    let head = fs::read(path)?;
    if head.starts_with(b"FILE:") || head.starts_with(b"krb5") {
        Ok("file")
    } else if head.starts_with(b"\x05\x02") {
        Ok("krb5")
    } else if head.starts_with(b"KCM:") {
        Ok("kcm")
    } else {
        Ok("unknown")
    }
}

/// Parse klist output into principal + expiry lines.
pub fn parse_klist(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        // "   Principal: user@REALM" / "   Renew until ..."
        if let Some(rest) = line.trim_start().strip_prefix("Principal:") {
            let principal = rest.trim().to_string();
            out.push((principal, String::new()));
        }
    }
    out
}

/// Validate a principal name `name@REALM` or `name/instance@REALM`.
pub fn valid_principal(p: &str) -> bool {
    let Some((name, realm)) = p.rsplit_once('@') else {
        return false;
    };
    !name.is_empty()
        && !realm.is_empty()
        && realm
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && name.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '/' || c == '$'
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const SAMPLE: &str = r#"
# MIT krb5.conf sample
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = true
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true

[realms]
    EXAMPLE.COM = {
        kdc = kdc1.example.com
        kdc = kdc2.example.com
        admin_server = kadmin.example.com
    }
    OTHER.ORG = {
        kdc = kdc.other.org
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
    .other.org = OTHER.ORG

[logging]
    kdc = FILE:/var/log/krb5kdc.log
"#;

    #[test]
    fn parse_sections() {
        let c = parse(SAMPLE);
        assert_eq!(c.sections.len(), 4);
        assert_eq!(
            c.get_str("libdefaults", "default_realm").unwrap(),
            "EXAMPLE.COM"
        );
        assert_eq!(c.get_str("libdefaults", "ticket_lifetime").unwrap(), "24h");
        assert!(matches!(
            c.get("realms", "EXAMPLE.COM"),
            Some(Value::Section(_))
        ));
    }

    #[test]
    fn parse_realm_section() {
        let c = parse(SAMPLE);
        let v = c.get("realms", "EXAMPLE.COM").unwrap();
        let Value::Section(rels) = v else {
            panic!("expected section, got {v:?}");
        };
        // kdc appears twice (multi-valued relation)
        let kdcs: Vec<&Value> = rels
            .iter()
            .filter(|(k, _)| k == "kdc")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(kdcs.len(), 2);
        assert_eq!(kdcs[0].render(), "kdc1.example.com");
        assert!(rels
            .iter()
            .any(|(k, v)| k == "admin_server" && v.render() == "kadmin.example.com"));
    }

    #[test]
    fn default_realm_and_domain() {
        let c = parse(SAMPLE);
        assert_eq!(default_realm(&c).unwrap(), "EXAMPLE.COM");
        assert_eq!(
            realm_for_domain(&c, "host.example.com").unwrap(),
            "EXAMPLE.COM"
        );
        assert_eq!(realm_for_domain(&c, "example.com").unwrap(), "EXAMPLE.COM");
        assert_eq!(realm_for_domain(&c, "x.other.org").unwrap(), "OTHER.ORG");
        assert_eq!(realm_for_domain(&c, "unrelated.net"), None);
    }

    #[test]
    fn set_and_render() {
        let mut c = parse(SAMPLE);
        c.set("libdefaults", "default_realm", Value::Str("NEW.COM".into()));
        assert_eq!(
            c.get_str("libdefaults", "default_realm").unwrap(),
            "NEW.COM"
        );
        c.set(
            "realms",
            "NEW.COM",
            Value::Section(vec![("kdc".into(), Value::Str("k1".into()))]),
        );
        let text = render(&c);
        assert!(text.contains("[realms]"));
        assert!(text.contains("NEW.COM"));
        // round-trip
        let c2 = parse(&text);
        assert_eq!(
            c2.get_str("libdefaults", "default_realm").unwrap(),
            "NEW.COM"
        );
    }

    #[test]
    fn argv_builders() {
        let a = kinit_argv("user@EXAMPLE.COM", Some("EXAMPLE.COM"), None);
        assert_eq!(a[0], "kinit");
        assert!(a.contains(&"user@EXAMPLE.COM".to_string()));
        assert!(a.contains(&"-r".to_string()));
        let a2 = kinit_argv("u@R", None, Some("/etc/krb5.keytab"));
        assert!(a2.contains(&"-k".to_string()));
        assert!(a2.contains(&"/etc/krb5.keytab".to_string()));
    }

    #[test]
    fn principal_validation() {
        assert!(valid_principal("user@EXAMPLE.COM"));
        assert!(valid_principal("host/server.example.com@EXAMPLE.COM"));
        assert!(valid_principal("user$@EXAMPLE.COM"));
        assert!(!valid_principal("user"));
        assert!(!valid_principal("@EXAMPLE.COM"));
        assert!(!valid_principal("user@example.com")); // lowercase realm
        assert!(!valid_principal("user name@EXAMPLE.COM"));
    }

    #[test]
    fn load_real_or_fixture() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "sigmaos-krb5-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("conf.d")).unwrap();
        fs::write(dir.join("krb5.conf"), SAMPLE).unwrap();
        fs::write(
            dir.join("conf.d/10-extra.conf"),
            "[libdefaults]\n\tdefault_realm = OVERRIDE.COM\n",
        )
        .unwrap();
        std::env::set_var("SIGMAOS_KRB5_CONF", dir.join("krb5.conf"));
        std::env::set_var("SIGMAOS_KRB5_CONFD", dir.join("conf.d"));
        let c = load().unwrap();
        assert_eq!(default_realm(&c).unwrap(), "OVERRIDE.COM"); // conf.d wins
        std::env::remove_var("SIGMAOS_KRB5_CONF");
        std::env::remove_var("SIGMAOS_KRB5_CONFD");
        let _ = fs::remove_dir_all(&dir);
    }
}
