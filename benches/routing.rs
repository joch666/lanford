use std::fmt::Write;
use std::hint::black_box;
use std::time::Instant;

use lanford::{Config, Decision, Target};

const QUERIES: usize = 1_000_000;

fn rules() -> String {
    let mut yaml = String::from("mixed-port: 7890\nrules:\n");
    for i in 0..10_000 {
        for n in 0..4 {
            writeln!(yaml, "  - DOMAIN,d{n}-{i}.test,REJECT").unwrap();
        }
        for n in 0..3 {
            writeln!(yaml, "  - DOMAIN-SUFFIX,s{n}-{i}.test,REJECT").unwrap();
        }
        for n in [2 * i, 2 * i + 1] {
            writeln!(
                yaml,
                "  - IP-CIDR,10.{}.{}.0/24,REJECT,no-resolve",
                n / 256,
                n % 256
            )
            .unwrap();
        }
        if i < 9_999 {
            writeln!(yaml, "  - IP-CIDR6,2001:db8:{i:x}::/48,REJECT,no-resolve").unwrap();
        }
    }
    yaml.push_str("  - MATCH,DIRECT\n");
    yaml
}

// Deterministic equal shares of early, middle, late and fallback hits.
fn sample(id: usize) -> (Target, usize) {
    let section = id % 4;
    if section == 3 {
        return (
            Target::new(&format!("miss-{id}.test"), 443).unwrap(),
            99_999,
        );
    }
    let i = section * 3333 + (id / 4 * 7919) % 3333;
    let slot = (id / 4) % 10;
    let host = match slot {
        0..=3 => format!("d{slot}-{i}.test"),
        4..=6 => format!("api.s{}-{i}.test", slot - 4),
        7..=8 => {
            let n = 2 * i + slot - 7;
            format!("10.{}.{}.1", n / 256, n % 256)
        }
        _ => format!("2001:db8:{i:x}::1"),
    };
    (Target::new(&host, 443).unwrap(), i * 10 + slot)
}

fn main() {
    let yaml = rules();
    let start = Instant::now();
    let cfg = Config::from_yaml(&yaml).unwrap();
    println!("100000 rules, YAML parse + index: {:?}", start.elapsed());
    let queries: Vec<_> = (0..QUERIES).map(sample).collect();
    for (target, expected) in &queries {
        let Decision::Matched { rule_index, .. } = cfg.decide(target, None) else {
            panic!("unexpected DNS")
        };
        assert_eq!(rule_index, *expected);
    }
    let mut timings = Vec::with_capacity(QUERIES);
    for (target, _) in queries.iter() {
        let start = Instant::now();
        black_box(cfg.decide(black_box(target), None));
        timings.push(start.elapsed().as_nanos());
    }
    timings.sort_unstable();
    for p in [50, 95, 99] {
        println!(
            "{QUERIES} offline lookups, p{p}: {} ns",
            timings[p * QUERIES / 100 - 1]
        );
    }
}
