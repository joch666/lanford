use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::{Decision, Target, router::Router};

const MAX_CONFIG: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub enum Inbound {
    Mixed,
    Http,
    Socks5,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct FileConfig {
    mixed_port: Option<u16>,
    port: Option<u16>,
    socks_port: Option<u16>,
    #[serde(default)]
    allow_lan: bool,
    mode: Option<String>,
    #[serde(default)]
    proxies: Vec<Node>,
    #[serde(default)]
    proxy_groups: Vec<Group>,
    rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Node {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    proxies: Vec<String>,
    #[serde(rename = "default-selected")]
    default_selected: Option<String>,
}

pub struct Config {
    pub(crate) listeners: Vec<(Inbound, u16)>,
    pub(crate) nodes: HashMap<String, Node>,
    selections: HashMap<String, String>,
    router: Router,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && !name.contains(',')
        && !name.contains(char::is_control)
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut text = String::new();
        std::fs::File::open(path)
            .with_context(|| format!("cannot open {}", path.display()))?
            .take(MAX_CONFIG as u64 + 1)
            .read_to_string(&mut text)?;
        Self::from_yaml(&text).with_context(|| path.display().to_string())
    }

    pub fn from_yaml(text: &str) -> Result<Self> {
        ensure!(text.len() <= MAX_CONFIG, "configuration exceeds 16 MiB");
        let raw: FileConfig = serde_yaml_ng::from_str(text)?;
        ensure!(!raw.allow_lan, "allow-lan must be false");
        ensure!(
            matches!(raw.mode.as_deref(), None | Some("rule")),
            "only rule mode is supported"
        );
        let mut listeners = Vec::new();
        for (kind, port) in [
            (Inbound::Mixed, raw.mixed_port),
            (Inbound::Http, raw.port),
            (Inbound::Socks5, raw.socks_port),
        ] {
            if let Some(port) = port {
                ensure!(
                    port > 0 && !listeners.iter().any(|&(_, other)| other == port),
                    "invalid or duplicate port {port}"
                );
                listeners.push((kind, port));
            }
        }
        ensure!(!listeners.is_empty(), "set mixed-port, port or socks-port");

        let mut names = HashSet::from(["DIRECT".to_owned(), "REJECT".to_owned()]);
        let mut nodes = HashMap::new();
        for (i, node) in raw.proxies.into_iter().enumerate() {
            ensure!(
                valid_name(&node.name) && names.insert(node.name.clone()),
                "proxies[{i}]: invalid or duplicate name"
            );
            ensure!(node.kind == "socks5", "proxies[{i}]: expected socks5");
            Target::new(&node.server, node.port).with_context(|| format!("proxies[{i}]"))?;
            ensure!(
                match (&node.username, &node.password) {
                    (None, None) => true,
                    (Some(u), Some(p)) =>
                        (1..=255).contains(&u.len()) && (1..=255).contains(&p.len()),
                    _ => false,
                },
                "proxies[{i}]: supply both username and password (1..255 bytes)"
            );
            nodes.insert(node.name.clone(), node);
        }

        let mut groups = HashMap::new();
        for (i, mut group) in raw.proxy_groups.into_iter().enumerate() {
            ensure!(
                valid_name(&group.name) && names.insert(group.name.clone()),
                "proxy-groups[{i}]: invalid or duplicate name"
            );
            ensure!(
                group.kind == "select" && !group.proxies.is_empty(),
                "proxy-groups[{i}]: expected a non-empty select group"
            );
            if let Some(member) = group.default_selected {
                let index = group
                    .proxies
                    .iter()
                    .position(|p| p == &member)
                    .with_context(|| {
                        format!("proxy-groups[{i}]: default-selected must be a member")
                    })?;
                group.proxies.swap(0, index);
            }
            groups.insert(group.name, group.proxies);
        }
        let mut selections = HashMap::new();
        for name in groups.keys() {
            resolve_group(name, &groups, &names, &mut selections, &mut Vec::new())?;
        }
        let router = Router::compile(&raw.rules, |name| names.contains(name))?;
        Ok(Self {
            listeners,
            nodes,
            selections,
            router,
        })
    }

    /// A supplied answer is consumed only when an earlier rule triggers DNS.
    /// This function performs no I/O and is shared by previews and live traffic.
    pub fn decide(&self, target: &Target, answer: Option<IpAddr>) -> Decision<'_> {
        match self.router.lookup(target, answer) {
            Err(rule_index) => Decision::NeedsDns { rule_index },
            Ok((rule_index, dns_rule_index)) => {
                let policy = self.router.policy(rule_index);
                let outbound = self.selections.get(policy).map_or(policy, String::as_str);
                Decision::Matched {
                    rule_index,
                    policy,
                    outbound,
                    dns_rule_index,
                }
            }
        }
    }
}

// Validate even the non-selected branches, then flatten the first member for lookup.
fn resolve_group<'a>(
    name: &'a str,
    groups: &'a HashMap<String, Vec<String>>,
    names: &HashSet<String>,
    selected: &mut HashMap<String, String>,
    path: &mut Vec<&'a str>,
) -> Result<()> {
    if selected.contains_key(name) {
        return Ok(());
    }
    ensure!(!path.contains(&name), "proxy group cycle at {name}");
    ensure!(path.len() < 64, "too many nested groups at {name}");
    path.push(name);
    let members = &groups[name];
    for member in members {
        ensure!(names.contains(member), "unknown member {member} in {name}");
        if groups.contains_key(member) {
            resolve_group(member, groups, names, selected, path)?;
        }
    }
    path.pop();
    let first = &members[0];
    selected.insert(
        name.to_owned(),
        selected.get(first).unwrap_or(first).clone(),
    );
    Ok(())
}
