use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{Decision, Target, router::Router};

const MAX_CONFIG: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inbound {
    Mixed,
    Http,
    Socks5,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Level {
    Debug,
    #[default]
    Info,
    Warning,
    Error,
    Silent,
}

#[derive(PartialEq, Eq)]
pub(crate) struct Controller {
    pub address: SocketAddr,
    pub secret: String,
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
    external_controller: Option<SocketAddr>,
    secret: Option<String>,
    #[serde(default)]
    log_level: Level,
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
pub(crate) struct Group {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    pub proxies: Vec<String>,
    #[serde(rename = "default-selected")]
    default_selected: Option<String>,
}

#[derive(Clone)]
pub struct Config {
    pub(crate) listeners: Vec<(Inbound, u16)>,
    pub(crate) nodes: Arc<HashMap<String, Node>>,
    pub(crate) controller: Option<Arc<Controller>>,
    pub(crate) log_level: Level,
    pub(crate) groups: Arc<HashMap<String, Group>>,
    pub(crate) rules: Arc<Vec<String>>,
    overrides: HashMap<String, String>,
    selections: HashMap<String, String>,
    router: Arc<Router>,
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
        let controller = match (raw.external_controller, raw.secret) {
            (None, None) => None,
            (Some(address), Some(secret)) => {
                ensure!(
                    address.ip().is_loopback() && address.port() != 0,
                    "external-controller must use a loopback address and a nonzero port"
                );
                ensure!(
                    !listeners.iter().any(|(_, p)| *p == address.port()),
                    "external-controller port conflicts with a proxy port"
                );
                ensure!(
                    (1..=1024).contains(&secret.len())
                        && secret.bytes().all(|b| b.is_ascii_graphic()),
                    "secret must contain 1..1024 visible ASCII characters"
                );
                Some(Arc::new(Controller { address, secret }))
            }
            _ => anyhow::bail!("external-controller and secret must be provided together"),
        };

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
        for (i, group) in raw.proxy_groups.into_iter().enumerate() {
            ensure!(
                valid_name(&group.name) && names.insert(group.name.clone()),
                "proxy-groups[{i}]: invalid or duplicate name"
            );
            ensure!(
                group.kind == "select" && !group.proxies.is_empty(),
                "proxy-groups[{i}]: expected a non-empty select group"
            );
            if let Some(member) = &group.default_selected {
                ensure!(
                    group.proxies.contains(member),
                    "proxy-groups[{i}]: default-selected must be a member"
                );
            }
            groups.insert(group.name.clone(), group);
        }
        let mut depths = HashMap::new();
        for name in groups.keys() {
            validate_group(name, &groups, &names, &mut depths, &mut Vec::new())?;
        }
        let router = Router::compile(&raw.rules, |name| names.contains(name))?;
        let mut config = Self {
            listeners,
            nodes: Arc::new(nodes),
            log_level: raw.log_level,
            rules: Arc::new(if controller.is_some() {
                raw.rules
            } else {
                Vec::new()
            }),
            controller,
            groups: Arc::new(groups),
            overrides: HashMap::new(),
            selections: HashMap::new(),
            router: Arc::new(router),
        };
        config.flatten();
        Ok(config)
    }

    pub(crate) fn selected(&self, name: &str) -> Option<&str> {
        let group = self.groups.get(name)?;
        Some(
            self.overrides
                .get(name)
                .or(group.default_selected.as_ref())
                .unwrap_or(&group.proxies[0]),
        )
    }

    pub(crate) fn select(&mut self, name: &str, member: &str) -> Result<()> {
        ensure!(
            self.groups
                .get(name)
                .is_some_and(|g| g.proxies.iter().any(|p| p == member)),
            "unknown group member"
        );
        self.overrides.insert(name.to_owned(), member.to_owned());
        self.flatten();
        Ok(())
    }

    pub(crate) fn inherit_choices(&mut self, old: &Self) {
        for (name, member) in &old.overrides {
            if self
                .groups
                .get(name)
                .is_some_and(|g| g.proxies.contains(member))
            {
                self.overrides.insert(name.clone(), member.clone());
            }
        }
        self.flatten();
    }

    fn flatten(&mut self) {
        // Group references are acyclic and depth-limited before any selection is applied.
        self.selections = self
            .groups
            .keys()
            .map(|name| {
                let mut current = name.as_str();
                while let Some(next) = self.selected(current) {
                    current = next;
                }
                (name.clone(), current.to_owned())
            })
            .collect();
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

// Check unselected branches too. Cached depths include the entire subtree.
fn validate_group<'a>(
    name: &'a str,
    groups: &'a HashMap<String, Group>,
    names: &HashSet<String>,
    depths: &mut HashMap<&'a str, usize>,
    path: &mut Vec<&'a str>,
) -> Result<usize> {
    if let Some(&depth) = depths.get(name) {
        return Ok(depth);
    }
    ensure!(!path.contains(&name), "proxy group cycle at {name}");
    ensure!(path.len() < 64, "too many nested groups at {name}");
    path.push(name);
    let mut depth = 1;
    for member in &groups[name].proxies {
        ensure!(names.contains(member), "unknown member {member} in {name}");
        if groups.contains_key(member) {
            depth = depth.max(1 + validate_group(member, groups, names, depths, path)?);
        }
    }
    path.pop();
    ensure!(depth <= 64, "too many nested groups at {name}");
    depths.insert(name, depth);
    Ok(depth)
}
