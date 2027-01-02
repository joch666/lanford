//! A pending receive returns its buffer immediately. A pending write owns
//! the bytes it still needs, even when the task migrates between workers.
use std::cell::RefCell;

const SIZE: usize = 65535 + 262; // Largest datagram with space for a SOCKS5 header.
const CACHE_LIMIT: usize = 4;

thread_local! {
    static CACHE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct Buffer(pub Vec<u8>);

impl Buffer {
    pub fn take() -> Self {
        Self(
            CACHE
                .with_borrow_mut(Vec::pop)
                .unwrap_or_else(|| vec![0; SIZE]),
        )
    }

    // Do not pin a large allocation for a stalled small write.
    pub fn tail(self, start: usize, end: usize) -> (Self, std::ops::Range<usize>) {
        if end - start < 16 * 1024 {
            (Self(self.0[start..end].to_vec()), 0..end - start)
        } else {
            (self, start..end)
        }
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        if self.0.len() == SIZE {
            CACHE.with_borrow_mut(|cache| {
                if cache.len() < CACHE_LIMIT {
                    cache.push(std::mem::take(&mut self.0));
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_write_preserves_only_valid_bytes_and_releases_small_buffers() {
        for size in [1, 16383, 16384, 65535] {
            let mut block = Buffer::take();
            let original = block.0.as_ptr();
            block.0[1..=size].fill(0x51);
            let (pending, range) = block.tail(1, size + 1);
            let mut next = Buffer::take();
            next.0.fill(0);
            assert!(pending.0[range].iter().all(|&b| b == 0x51));
            assert_eq!(pending.0.as_ptr() == original, size >= 16384);
            assert_eq!(next.0.len(), SIZE);
        }
        let blocks: Vec<_> = (0..CACHE_LIMIT + 3).map(|_| Buffer::take()).collect();
        drop(blocks);
        assert_eq!(CACHE.with_borrow(Vec::len), CACHE_LIMIT);
    }
}
