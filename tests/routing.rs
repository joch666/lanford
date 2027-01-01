use lanford::{Config, Decision, Target};

fn config(rules: &str) -> Config {
    Config::from_yaml(&format!(
        "mixed-port: 7890\nrules:\n{rules}\n  - MATCH,DIRECT"
    ))
    .unwrap()
}

#[test]
fn earliest_matching_rule_wins_across_indexes() {
    let cfg = config(
        "  - DOMAIN-SUFFIX,Example.Org,REJECT\n  - DOMAIN,api.example.org,DIRECT\n  - DST-PORT,80,REJECT\n  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve\n  - IP-CIDR,10.1.0.0/16,DIRECT,no-resolve",
    );
    for (input, expected) in [
        ("API.example.ORG.:443", 0),
        ("example.org:443", 0),
        ("badexample.org:443", 5),
        ("10.1.1.1:80", 2),
        ("10.1.1.1:443", 3),
        ("[::ffff:10.1.1.1]:443", 3),
    ] {
        let target = input.parse().unwrap();
        assert!(
            matches!(cfg.decide(&target,None),Decision::Matched{rule_index,..} if rule_index==expected),
            "{input}"
        );
    }
}

#[test]
fn resolution_never_revives_an_earlier_skipped_rule() {
    let cfg = config(
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - DOMAIN,skip.test,REJECT\n  - IP-CIDR6,2001:db8::/32,REJECT\n  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve",
    );
    let target = "app.test:443".parse().unwrap();
    let ip = Some("10.1.2.3".parse().unwrap());
    assert_eq!(
        cfg.decide(&target, None),
        Decision::NeedsDns { rule_index: 2 }
    );
    assert_eq!(
        cfg.decide(&target, ip),
        Decision::Matched {
            rule_index: 3,
            policy: "REJECT",
            outbound: "REJECT",
            dns_rule_index: Some(2)
        }
    );
    assert!(matches!(
        cfg.decide(&"skip.test:443".parse().unwrap(), ip),
        Decision::Matched {
            rule_index: 1,
            dns_rule_index: None,
            ..
        }
    ));
    assert!(matches!(
        cfg.decide(&"[2001:db8::1]:443".parse().unwrap(), None),
        Decision::Matched {
            rule_index: 2,
            dns_rule_index: None,
            ..
        }
    ));
}

#[test]
fn reject_bad_config_and_unselected_cycles() {
    for extra in [
        "allow-lan: true",
        "socks-port: 7890",
        "unknown: false",
        "proxy-groups:\n  - {name: A, type: select, proxies: [DIRECT, A]}",
        "proxy-groups:\n  - {name: A, type: select, proxies: [DIRECT, B]}",
    ] {
        assert!(
            Config::from_yaml(&format!(
                "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n{extra}"
            ))
            .is_err(),
            "{extra}"
        );
    }
    for rule in [
        "DOMAIN,x.test,DIRECT",
        "MATCH,Missing",
        "DOMAIN,,REJECT\n  - MATCH,DIRECT",
        "MATCH,DIRECT\n  - MATCH,REJECT",
    ] {
        assert!(
            Config::from_yaml(&format!("mixed-port: 7890\nrules:\n  - {rule}")).is_err(),
            "{rule}"
        );
    }
}

#[test]
fn reject_invalid_targets() {
    for raw in [
        "host",
        "host:0",
        "127.1:80",
        "a..b:80",
        "bad host:80",
        ":80",
        "::1:443",
        "[example.org]:443",
        "host:65536",
    ] {
        assert!(raw.parse::<Target>().is_err(), "{raw}");
    }
}

#[test]
fn nested_groups_honor_explicit_selection() {
    let yaml = "port: 7890
proxy-groups:
  - {name: a, type: select, proxies: [DIRECT, b], default-selected: b}
  - {name: b, type: select, proxies: [REJECT, DIRECT]}
rules:
  - MATCH,a";
    let cfg = Config::from_yaml(yaml).unwrap();
    assert!(matches!(
        cfg.decide(&"unit.test:443".parse().unwrap(), None),
        Decision::Matched {
            policy: "a",
            outbound: "REJECT",
            ..
        }
    ));
    assert!(
        Config::from_yaml(&yaml.replace("default-selected: b", "default-selected: REJECT"))
            .is_err()
    );
}

#[test]
fn indexed_decisions_agree_with_sequential_evaluation() {
    // Shuffle a short overlapping rule set. The reference evaluator only
    // knows how each individual predicate applies to this specific request.
    let mut rules = [
        "DOMAIN,api.test,REJECT",
        "DOMAIN-SUFFIX,test,DIRECT",
        "DST-PORT,443,REJECT",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/16,REJECT",
        "IP-CIDR6,2001:db8::/32,DIRECT",
        "DOMAIN-SUFFIX,api.test,REJECT",
        "DST-PORT,80,DIRECT",
    ];
    let mut seed = 42u64;
    for _ in 0..200 {
        for i in (1..rules.len()).rev() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            rules.swap(i, (seed >> 32) as usize % (i + 1));
        }
        let cfg = config(&format!("  - {}", rules.join("\n  - ")));
        for (name, port) in [
            ("api.test", 443),
            ("example.test", 8080),
            ("other.invalid", 8080),
        ] {
            let target = Target::new(name, port).unwrap();
            for answer in [
                None,
                Some("10.0.1.2"),
                Some("10.1.1.1"),
                Some("2001:db8::1"),
                Some("192.0.2.5"),
            ] {
                let mut resolved = None;
                let mut expected = None;
                for (idx, line) in rules.iter().enumerate() {
                    let fields: Vec<_> = line.split(',').collect();
                    let matched = match fields[0] {
                        "DOMAIN" => name == fields[1],
                        "DOMAIN-SUFFIX" => {
                            name == fields[1] || name.ends_with(&format!(".{}", fields[1]))
                        }
                        "DST-PORT" => port == fields[1].parse::<u16>().unwrap(),
                        _ => {
                            if resolved.is_none() {
                                if fields.get(3) == Some(&"no-resolve") {
                                    continue;
                                }
                                if answer.is_none() {
                                    expected = Some(Decision::NeedsDns { rule_index: idx });
                                    break;
                                }
                                resolved = Some(idx);
                            }
                            fields[1]
                                .parse::<ipnet::IpNet>()
                                .unwrap()
                                .contains(&answer.unwrap().parse::<std::net::IpAddr>().unwrap())
                        }
                    };
                    if matched {
                        expected = Some(Decision::Matched {
                            rule_index: idx,
                            policy: fields[2],
                            outbound: fields[2],
                            dns_rule_index: resolved,
                        });
                        break;
                    }
                }
                let expected = expected.unwrap_or(Decision::Matched {
                    rule_index: rules.len(),
                    policy: "DIRECT",
                    outbound: "DIRECT",
                    dns_rule_index: resolved,
                });
                assert_eq!(
                    cfg.decide(&target, answer.map(|s| s.parse().unwrap())),
                    expected,
                    "{rules:?}"
                );
            }
        }
    }
}
