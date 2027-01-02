use arc_swap::ArcSwap;
use tokio::sync::broadcast;

use crate::{Config, config::Level, connections::Registry};

pub(crate) struct Snapshot {
    pub number: u64,
    pub config: Config,
}

pub(crate) struct Runtime {
    pub active: ArcSwap<Snapshot>,
    pub connections: Registry,
    pub udp: crate::udp::Limits,
    pub logs: broadcast::Sender<(Level, &'static str)>,
}

impl Runtime {
    pub fn new(config: Config) -> Self {
        Self {
            active: ArcSwap::from_pointee(Snapshot { number: 1, config }),
            connections: Registry::default(),
            udp: crate::udp::Limits::default(),
            logs: broadcast::channel(256).0,
        }
    }

    // Events never include target names, configuration values or credentials.
    pub fn log(&self, level: Level, message: &'static str) {
        if self.logs.receiver_count() != 0 && level >= self.active.load().config.log_level {
            let _ = self.logs.send((level, message));
        }
    }
}
