use std::time::{Duration, Instant};

/// Jeda bertingkat lokal untuk percobaan password gagal: 1, 2, 4, ... 60 detik.
#[derive(Debug, Default)]
pub struct UnlockThrottle {
    failures: u32,
    until: Option<Instant>,
}

impl UnlockThrottle {
    pub fn new() -> Self {
        Self::default()
    }
    /// Sisa waktu tunggu sebelum percobaan berikutnya diizinkan.
    pub fn remaining(&self) -> Option<Duration> {
        let u = self.until?;
        let now = Instant::now();
        (u > now).then(|| u - now)
    }
    pub fn failures(&self) -> u32 {
        self.failures
    }
    pub fn record_failure(&mut self) -> Duration {
        self.failures += 1;
        let secs = 1u64.checked_shl(self.failures - 1).unwrap_or(60).min(60);
        let d = Duration::from_secs(secs);
        self.until = Some(Instant::now() + d);
        d
    }
    pub fn record_success(&mut self) {
        self.failures = 0;
        self.until = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backoff_doubles_and_caps() {
        let mut t = UnlockThrottle::new();
        let secs: Vec<u64> = (0..9).map(|_| t.record_failure().as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert!(t.remaining().is_some());
        t.record_success();
        assert!(t.remaining().is_none());
        assert_eq!(t.failures(), 0);
    }
}
