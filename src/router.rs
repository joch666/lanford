use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::Serialize;

use crate::target::{Host, Target};

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Decision<'a> {
    NeedsDns {
        rule_index: usize,
    },
    Matched {
        rule_index: usize,
        policy: &'a str,
        outbound: &'a str,
        dns_rule_index: Option<usize>,
    },
}

#[derive(Default)]
struct Prefixes {
    // For a specific network keep the first match both for a literal IP and
    // for a domain resolved at the first DNS-dependent rule.
    by_mask: Vec<(u128, HashMap<u128, [usize; 2]>)>,
}

impl Prefixes {
    fn insert(&mut self, net: IpNet, index: usize, after_dns: bool) {
        let mask = bits(net.netmask());
        let pos = self
            .by_mask
            .iter()
            .position(|(m, _)| *m == mask)
            .unwrap_or_else(|| {
                self.by_mask.push((mask, HashMap::new()));
                self.by_mask.len() - 1
            });
        let hits = self.by_mask[pos]
            .1
            .entry(bits(net.network()))
            .or_insert([index, usize::MAX]);
        if after_dns {
            hits[1] = hits[1].min(index);
        }
    }

    fn lookup(&self, addr: IpAddr, after_dns: bool) -> usize {
        let addr = bits(addr);
        self.by_mask
            .iter()
            .filter_map(|(mask, map)| map.get(&(addr & mask)))
            .map(|hits| hits[usize::from(after_dns)])
            .min()
            .unwrap_or(usize::MAX)
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4).into(),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

pub(crate) struct Router {
    domains: HashMap<String, usize>,
    suffixes: HashMap<String, usize>,
    ports: HashMap<u16, usize>,
    v4: Prefixes,
    v6: Prefixes,
    first_dns: usize,
    policies: Vec<Arc<str>>,
}

impl Router {
    pub fn compile(lines: &[String], known: impl Fn(&str) -> bool) -> Result<Self> {
        let mut router = Self {
            domains: HashMap::new(),
            suffixes: HashMap::new(),
            ports: HashMap::new(),
            v4: Prefixes::default(),
            v6: Prefixes::default(),
            first_dns: usize::MAX,
            policies: Vec::with_capacity(lines.len()),
        };
        ensure!(!lines.is_empty(), "rules must end with MATCH");
        // Large rule sets tend to repeat just a few policy names.
        let mut policies = HashMap::<&str, Arc<str>>::new();
        for (i, line) in lines.iter().enumerate() {
            let policy = router
                .insert(line, i, i + 1 == lines.len())
                .with_context(|| format!("rules[{i}]"))?;
            ensure!(known(policy), "rules[{i}]: unknown policy {policy}");
            let name = policies.entry(policy).or_insert_with(|| Arc::from(policy));
            router.policies.push(Arc::clone(name));
        }
        Ok(router)
    }

    fn insert<'a>(&mut self, line: &'a str, i: usize, last: bool) -> Result<&'a str> {
        let fields: Vec<_> = line.split(',').map(str::trim).collect();
        ensure!(!fields.contains(&""), "empty rule field");
        ensure!(
            last == (fields[0] == "MATCH"),
            "MATCH must appear exactly once, at the end"
        );
        match fields.as_slice() {
            ["MATCH", policy] => Ok(policy),
            ["DOMAIN", name, policy] => {
                self.domains.entry(Target::domain(name)?).or_insert(i);
                Ok(policy)
            }
            ["DOMAIN-SUFFIX", name, policy] => {
                self.suffixes.entry(Target::domain(name)?).or_insert(i);
                Ok(policy)
            }
            ["DST-PORT", port, policy] => {
                let port = port.parse()?;
                ensure!(port != 0, "invalid port");
                self.ports.entry(port).or_insert(i);
                Ok(policy)
            }
            [kind @ ("IP-CIDR" | "IP-CIDR6"), cidr, policy, options @ ..] => {
                ensure!(
                    matches!(options, [] | ["no-resolve"]),
                    "invalid IP rule option"
                );
                let net: IpNet = cidr.parse()?;
                let index = match (*kind, net) {
                    ("IP-CIDR", IpNet::V4(_)) => &mut self.v4,
                    ("IP-CIDR6", IpNet::V6(_)) => &mut self.v6,
                    _ => bail!("address family does not match {kind}"),
                };
                if options.is_empty() {
                    self.first_dns = self.first_dns.min(i);
                }
                index.insert(net, i, i >= self.first_dns);
                Ok(policy)
            }
            _ => bail!("unsupported or malformed rule"),
        }
    }

    pub fn lookup(
        &self,
        target: &Target,
        answer: Option<IpAddr>,
    ) -> Result<(usize, Option<usize>), usize> {
        let mut hit = self.policies.len() - 1;
        if let Some(&pos) = self.ports.get(&target.port) {
            hit = hit.min(pos);
        }
        let (ip, dns) = match &target.host {
            Host::Ip(ip) => (*ip, None),
            Host::Domain(name) => {
                if let Some(&pos) = self.domains.get(name) {
                    hit = hit.min(pos);
                }
                let mut suffix = name.as_str();
                while !self.suffixes.is_empty() {
                    if let Some(&pos) = self.suffixes.get(suffix) {
                        hit = hit.min(pos);
                    }
                    let Some((_, rest)) = suffix.split_once('.') else {
                        break;
                    };
                    suffix = rest;
                }
                if hit < self.first_dns {
                    return Ok((hit, None));
                }
                let ip = answer.ok_or(self.first_dns)?;
                (ip.to_canonical(), Some(self.first_dns))
            }
        };
        let index = if ip.is_ipv4() { &self.v4 } else { &self.v6 };
        Ok((hit.min(index.lookup(ip, dns.is_some())), dns))
    }

    pub fn policy(&self, index: usize) -> &str {
        &self.policies[index]
    }
}
