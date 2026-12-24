//! An amount that many threads share. What does not fit waits until others gave their part back.
use std::sync::{Condvar, Mutex, PoisonError};

pub struct Share {
    whole: u64,
    free: Mutex<u64>,
    returned: Condvar,
}

/// Goes back to the others when it is dropped.
pub struct Part {
    share: &'static Share,
    size: u64,
}

impl Share {
    pub const fn new(whole: u64) -> Share {
        Share { whole, free: Mutex::new(whole), returned: Condvar::new() }
    }

    /// Waits for this much. A thread that already holds a part must not ask the same share again:
    /// it could wait for itself.
    pub fn take(&'static self, size: u64) -> Part {
        let size = size.min(self.whole);
        let free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        let mut free = self.returned.wait_while(free, |free| *free < size).unwrap_or_else(PoisonError::into_inner);
        *free -= size;
        Part { share: self, size }
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        *self.share.free.lock().unwrap_or_else(PoisonError::into_inner) += self.size;
        self.share.returned.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

    #[test]
    fn the_parts_never_exceed_the_whole_and_all_come_back() {
        static SHARE: Share = Share::new(10);
        static HELD: AtomicU64 = AtomicU64::new(0);
        std::thread::scope(|threads| {
            for size in [1, 4, 7, 10, 25, 3, 6, 10] {
                threads.spawn(move || {
                    for _ in 0..200 {
                        let part = SHARE.take(size);
                        assert!(HELD.fetch_add(part.size, SeqCst) + part.size <= 10);
                        HELD.fetch_sub(part.size, SeqCst);
                    }
                });
            }
        });
        // A thread that crashed gave its part back too.
        let crashed = std::thread::spawn(|| {
            let _part = SHARE.take(10);
            panic!("on purpose");
        });
        assert!(crashed.join().is_err());
        assert_eq!(SHARE.take(10).size, 10);
    }
}
