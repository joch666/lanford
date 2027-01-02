//! Keep each session's sockets, timers and buffer cache on one I/O driver.
//! Only Proxy::run creates workers. Proxy::serve uses the caller's runtime.
use std::{
    io,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    thread::available_parallelism,
};
use tokio::{
    net::TcpStream,
    runtime::{Builder, Handle, Runtime},
};

pub(super) struct Workers {
    next: AtomicUsize,
    drivers: Vec<Runtime>,
}

impl Workers {
    pub(super) fn new() -> io::Result<Self> {
        let cpus = available_parallelism().map_or(1, usize::from);
        let count = cpus.div_ceil(2).min(6);
        let mut workers = Self {
            next: AtomicUsize::new(0),
            drivers: Vec::with_capacity(count),
        };
        for _ in 0..count {
            workers.drivers.push(
                Builder::new_multi_thread()
                    .worker_threads(1)
                    .max_blocking_threads(512 / count)
                    .thread_name("lanford-io")
                    .enable_all()
                    .build()?,
            );
        }
        Ok(workers)
    }

    pub(super) fn attach(&self, client: TcpStream) -> io::Result<(TcpStream, &Handle)> {
        let index = self.next.fetch_add(1, Relaxed) % self.drivers.len();
        let handle = self.drivers[index].handle();
        // Moving a Tokio stream alone would leave readiness on the listener's
        // driver. Deregister it first, then register on the session's driver.
        let socket = client.into_std()?;
        let _guard = handle.enter();
        Ok((TcpStream::from_std(socket)?, handle))
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        // The listener owns and drains its JoinSet. Shutdown must also be
        // safe inside async code on partial startup or cancelled run futures.
        for worker in self.drivers.drain(..) {
            worker.shutdown_background();
        }
    }
}
