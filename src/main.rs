#![forbid(unsafe_code)]
//! SigmaOS-kerberos — krb5 client CLI.
//!
//! Commands:
//!   parse [file]                  parse + summarize a krb5.conf
//!   show [SECTION [KEY]]          show config (merged /etc + conf.d)
//!   get <SECTION> <KEY>           one value
//!   set <SECTION> <KEY> <VALUE>   update main krb5.conf (atomic+.bak)
//!   realms                        list [realms] entries
//!   default-realm                 effective default realm
//!   domain-realm <domain>         DNS domain → realm lookup
//!   kinit <principal> [opts]      run kinit (-r realm, -k keytab, -t keytab)
//!   klist [-c ccache]             run klist
//!   kdestroy [-c ccache]          run kdestroy
//!   principal <name@REALM>        validate principal syntax
//!
//! Env: SIGMAOS_KRB5_CONF, SIGMAOS_KRB5_CONFD, SIGMAOS_KINIT/KLIST/KDESTROY.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use kerberos::{
    ccache_type, default_realm, kdestroy_argv, kinit_argv, klist_argv, load, parse,
    realm_for_domain, realms, render, run_tool, valid_principal, Krb5Conf, Value,
};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-krb5: {msg}");
    ExitCode::from(1)
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: sigmaos-krb5 <parse|show|get|set|realms|default-realm|domain-realm|kinit|klist|kdestroy|principal> ..."
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    match cmd.as_str() {
        "parse" => {
            let path = args
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(kerberos::main_conf);
            match fs::read_to_string(&path) {
                Ok(t) => {
                    let c = parse(&t);
                    println!("{}: {} sections", path.display(), c.sections.len());
                    for (sec, entries) in &c.sections {
                        println!("  [{sec}] {} relations", entries.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("read {}: {e}", path.display())),
            }
        }
        "show" => match load() {
            Ok(c) => {
                let sec = args.get(1);
                let key = args.get(2);
                match (sec, key) {
                    (None, _) => {
                        for (s, entries) in &c.sections {
                            println!("[{s}]");
                            for (k, v) in entries {
                                println!("\t{k} = {}", v.render());
                            }
                            println!();
                        }
                    }
                    (Some(s), None) => {
                        if let Some(entries) = c.sections.get(s) {
                            for (k, v) in entries {
                                println!("{k} = {}", v.render());
                            }
                        } else {
                            return fail(format!("no section [{s}]"));
                        }
                    }
                    (Some(s), Some(k)) => match c.get(s, k) {
                        Some(v) => println!("{}", v.render()),
                        None => return fail(format!("no {s}.{k}")),
                    },
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("load: {e}")),
        },
        "get" => {
            let (Some(s), Some(k)) = (args.get(1), args.get(2)) else {
                return usage();
            };
            match load() {
                Ok(c) => match c.get(s, k) {
                    Some(v) => {
                        println!("{}", v.render());
                        ExitCode::SUCCESS
                    }
                    None => fail(format!("no {s}.{k}")),
                },
                Err(e) => fail(format!("load: {e}")),
            }
        }
        "set" => {
            let (Some(s), Some(k), Some(v)) = (args.get(1), args.get(2), args.get(3)) else {
                return usage();
            };
            let path = kerberos::main_conf();
            let mut c: Krb5Conf = match fs::read_to_string(&path) {
                Ok(t) => parse(&t),
                Err(_) => Krb5Conf::default(),
            };
            c.set(s, k, Value::parse(v));
            // atomic write + backup
            if path.exists() {
                let _ = fs::copy(&path, path.with_extension("bak"));
            }
            let tmp = path.with_extension("tmp");
            match fs::write(&tmp, render(&c)).and_then(|_| fs::rename(&tmp, &path)) {
                Ok(()) => {
                    println!("set {s}.{k} = {v}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("write: {e}")),
            }
        }
        "realms" => match load() {
            Ok(c) => {
                for r in realms(&c) {
                    println!("{r}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("load: {e}")),
        },
        "default-realm" => match load() {
            Ok(c) => match default_realm(&c) {
                Some(r) => {
                    println!("{r}");
                    ExitCode::SUCCESS
                }
                None => fail("no default realm configured"),
            },
            Err(e) => fail(format!("load: {e}")),
        },
        "domain-realm" => {
            let Some(d) = args.get(1) else {
                return usage();
            };
            match load() {
                Ok(c) => match realm_for_domain(&c, d) {
                    Some(r) => {
                        println!("{r}");
                        ExitCode::SUCCESS
                    }
                    None => fail(format!("no realm for domain {d}")),
                },
                Err(e) => fail(format!("load: {e}")),
            }
        }
        "kinit" => {
            let Some(p) = args.get(1) else {
                return usage();
            };
            if !valid_principal(p) {
                return fail(format!("bad principal: {p}"));
            }
            let mut realm = None;
            let mut keytab = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "-r" => {
                        realm = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "-k" | "--keytab" => {
                        keytab = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "-t" => {
                        keytab = args.get(i + 1).cloned();
                        i += 2;
                    }
                    other => return fail(format!("unknown kinit opt: {other}")),
                }
            }
            let argv = kinit_argv(p, realm.as_deref(), keytab.as_deref());
            println!("$ {}", argv.join(" "));
            match run_tool(&argv) {
                Ok(st) => {
                    if st.success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(st.code().unwrap_or(1) as u8)
                    }
                }
                Err(e) => fail(format!("kinit: {e}")),
            }
        }
        "klist" | "kdestroy" => {
            let mut ccache = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "-c" {
                    ccache = args.get(i + 1).cloned();
                    i += 2;
                } else {
                    return fail(format!("unknown opt: {}", args[i]));
                }
            }
            if let Some(c) = &ccache {
                match ccache_type(std::path::Path::new(c)) {
                    Ok(t) => println!("ccache type: {t}"),
                    Err(e) => eprintln!("warn: cannot read ccache: {e}"),
                }
            }
            let argv = if cmd == "klist" {
                klist_argv(ccache.as_deref())
            } else {
                kdestroy_argv(ccache.as_deref())
            };
            println!("$ {}", argv.join(" "));
            match run_tool(&argv) {
                Ok(st) => {
                    if st.success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(st.code().unwrap_or(1) as u8)
                    }
                }
                Err(e) => fail(format!("{cmd}: {e}")),
            }
        }
        "principal" => {
            let Some(p) = args.get(1) else {
                return usage();
            };
            if valid_principal(p) {
                println!("OK: {p}");
                ExitCode::SUCCESS
            } else {
                fail(format!("invalid principal: {p}"))
            }
        }
        _ => usage(),
    }
}
