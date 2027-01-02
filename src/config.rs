use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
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
    proxies: Vec<RawNode>,
    #[serde(default)]
    proxy_providers: HashMap<String, FileProvider>,
    #[serde(default)]
    proxy_groups: Vec<Group>,
    rules: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileProvider {
    #[serde(rename = "type")]
    kind: String,
    path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeList {
    proxies: Vec<RawNode>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    cipher: Option<String>,
    #[serde(default)]
    udp: bool,
}

pub(crate) struct Node {
    pub udp: bool,
    pub protocol: Protocol,
}

pub(crate) enum Protocol {
    Socks5(SocksNode),
    Shadowsocks(Box<shadowsocks::ServerConfig>),
}

pub(crate) struct SocksNode {
    pub endpoint: Target,
    pub credentials: Option<(String, String)>,
}

impl RawNode {
    fn compile(self) -> Result<(String, Node)> {
        let endpoint = Target::new(&self.server, self.port)?;
        let node = match self.kind.as_str() {
            "socks5" => {
                ensure!(self.cipher.is_none(), "unexpected cipher for socks5");
                let credentials = match (self.username, self.password) {
                    (None, None) => None,
                    (Some(u), Some(p))
                        if (1..=255).contains(&u.len()) && (1..=255).contains(&p.len()) =>
                    {
                        Some((u, p))
                    }
                    _ => anyhow::bail!("supply both username and password (1..255 bytes)"),
                };
                Protocol::Socks5(SocksNode {
                    endpoint,
                    credentials,
                })
            }
            "ss" => {
                ensure!(self.username.is_none(), "unexpected username for ss");
                let cipher = self.cipher.context("missing ss cipher")?;
                let password = self
                    .password
                    .filter(|p| !p.is_empty())
                    .context("missing ss password")?;
                Protocol::Shadowsocks(Box::new(crate::ss::server(endpoint, &cipher, password)?))
            }
            _ => anyhow::bail!("expected socks5 or ss"),
        };
        Ok((
            self.name,
            Node {
                udp: self.udp,
                protocol: node,
            },
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Group {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default, rename = "use")]
    providers: Vec<String>,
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
        let text = read_file(path, MAX_CONFIG)?;
        Self::compile(&text, None, |_, relative, limit| {
            let parent = path.parent().unwrap_or(Path::new(""));
            let file = parent.join(relative).canonicalize()?;
            let base = parent.join(".").canonicalize()?;
            ensure!(
                file.starts_with(&base),
                "provider outside configuration directory"
            );
            read_file(&file, limit)
        })
        .with_context(|| path.display().to_string())
    }

    pub fn from_yaml(text: &str) -> Result<Self> {
        Self::from_bundle(text, HashMap::new(), None)
    }

    // Control requests only consume the supplied bundle. A remote path must
    // never cause a filesystem read during validation, preview or reload.
    pub(crate) fn from_bundle(
        text: &str,
        mut providers: HashMap<String, String>,
        previous: Option<&Config>,
    ) -> Result<Self> {
        let next = Self::compile(text, previous, |name, _, _| {
            providers.remove(name).context("missing provider payload")
        })?;
        ensure!(providers.is_empty(), "undeclared provider payload");
        Ok(next)
    }

    fn compile(
        text: &str,
        previous: Option<&Config>,
        mut load: impl FnMut(&str, &Path, usize) -> Result<String>,
    ) -> Result<Self> {
        ensure!(text.len() <= MAX_CONFIG, "configuration exceeds 16 MiB");
        let mut raw: FileConfig = serde_yaml_ng::from_str(text)?;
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

        let mut remaining = MAX_CONFIG - text.len();
        let mut members = HashMap::new();
        for (name, provider) in raw.proxy_providers {
            ensure!(
                valid_name(&name) && provider.kind == "file",
                "expected a named file provider"
            );
            ensure!(
                !provider.path.as_os_str().is_empty()
                    && provider
                        .path
                        .components()
                        .all(|p| matches!(p, Component::Normal(_) | Component::CurDir)),
                "expected a relative provider path"
            );
            let body = load(&name, &provider.path, remaining)
                .with_context(|| format!("provider {name}"))?;
            remaining = remaining
                .checked_sub(body.len())
                .context("configuration and providers exceed 16 MiB")?;
            let list: NodeList = serde_yaml_ng::from_str(&body)
                .map_err(|_| anyhow::anyhow!("invalid node list in provider {name}"))?;
            ensure!(!list.proxies.is_empty(), "empty provider {name}");
            let start = raw.proxies.len();
            raw.proxies.extend(list.proxies);
            members.insert(name, start..raw.proxies.len());
        }
        let mut member_budget = MAX_CONFIG;
        for group in &mut raw.proxy_groups {
            let mut seen = HashSet::new();
            for provider in &group.providers {
                ensure!(seen.insert(provider), "duplicate group provider");
                let range = members.get(provider).context("unknown group provider")?;
                for node in &raw.proxies[range.clone()] {
                    member_budget = member_budget
                        .checked_sub(size_of::<String>() + node.name.len())
                        .context("expanded provider memberships exceed 16 MiB")?;
                    group.proxies.push(node.name.clone());
                }
            }
        }
        let mut names = HashSet::from(["DIRECT".to_owned(), "REJECT".to_owned()]);
        let mut nodes = HashMap::new();
        for (i, node) in raw.proxies.into_iter().enumerate() {
            ensure!(
                valid_name(&node.name) && names.insert(node.name.clone()),
                "proxies[{i}]: invalid or duplicate name"
            );
            let (name, compiled) = node.compile().with_context(|| format!("proxies[{i}]"))?;
            nodes.insert(name, compiled);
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
        let known = |name: &str| names.contains(name);
        let (router, rules) = if let Some(old) =
            previous.filter(|old| !raw.rules.is_empty() && raw.rules == *old.rules)
        {
            old.router.validate_policies(known)?;
            (old.router.clone(), old.rules.clone())
        } else {
            let router = Arc::new(Router::compile(&raw.rules, known)?);
            let rules = if controller.is_some() {
                raw.rules
            } else {
                Vec::new()
            };
            (router, Arc::new(rules))
        };
        let mut config = Self {
            listeners,
            nodes: Arc::new(nodes),
            log_level: raw.log_level,
            rules,
            controller,
            groups: Arc::new(groups),
            overrides: HashMap::new(),
            selections: HashMap::new(),
            router,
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

    pub(crate) fn udp_enabled(&self, name: &str) -> bool {
        let outbound = self.selections.get(name).map_or(name, String::as_str);
        outbound == "DIRECT" || self.nodes.get(outbound).is_some_and(|node| node.udp)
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

fn read_file(path: &Path, max: usize) -> Result<String> {
    ensure!(
        path.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    let mut text = String::new();
    std::fs::File::open(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .take(max as u64 + 1)
        .read_to_string(&mut text)?;
    ensure!(
        text.len() <= max,
        "configuration and providers exceed 16 MiB"
    );
    Ok(text)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_indexes_only_for_identical_rules_with_valid_policies() {
        let text = "mixed-port: 7890\nexternal-controller: 127.0.0.1:9090\nsecret: test-only\nproxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - MATCH,n";
        let original = Config::from_yaml(text).unwrap();
        let compile = |yaml: &str| Config::from_bundle(yaml, HashMap::new(), Some(&original));
        let changed = compile(&text.replace("1080", "1081")).unwrap();
        assert!(Arc::ptr_eq(&original.router, &changed.router));
        assert!(Arc::ptr_eq(&original.rules, &changed.rules));
        assert!(compile(&text.replace("name: n", "name: m")).is_err());
        let rerouted = compile(&text.replace("MATCH,n", "MATCH,REJECT")).unwrap();
        assert!(!Arc::ptr_eq(&original.router, &rerouted.router));
    }

    #[test]
    fn provider_paths_are_relative_and_only_loaded_for_file_configs() {
        let yaml = include_str!("../examples/provider.yaml");
        let config = Config::load("examples/provider.yaml").unwrap();
        assert_eq!(config.selected("exit"), Some("local-ss"));
        assert!(Config::from_yaml(yaml).is_err());
        for path in ["../nodes.yaml", "/nodes.yaml", "sub/../../nodes.yaml"] {
            let providers = HashMap::from([(
                "local".to_owned(),
                include_str!("../examples/nodes.yaml").to_owned(),
            )]);
            assert!(
                Config::from_bundle(&yaml.replace("nodes.yaml", path), providers, None).is_err()
            );
        }
    }
}
