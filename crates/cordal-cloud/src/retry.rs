use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryPolicy {
    base_delay_ms: u64,
    max_delay_ms: u64,
    jitter_max_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryDelay {
    pub base_ms: u64,
    pub jitter_ms: u64,
    pub total_ms: u64,
}

impl RetryPolicy {
    pub fn new(base_delay_ms: u64, max_delay_ms: u64, jitter_max_ms: u64) -> Self {
        Self {
            base_delay_ms,
            max_delay_ms,
            jitter_max_ms,
        }
    }

    pub fn production_default() -> Self {
        Self::new(500, 30_000, 250)
    }

    pub fn delay_for_attempt(&self, operation_key: &str, attempt: u32) -> RetryDelay {
        let effective_attempt = attempt.max(1);
        let exponent = effective_attempt.saturating_sub(1).min(31);
        let multiplier = 1_u64.checked_shl(exponent).unwrap_or(u64::MAX);
        let base_ms = self
            .base_delay_ms
            .saturating_mul(multiplier)
            .min(self.max_delay_ms);
        let jitter_ms = self.jitter_for(operation_key, effective_attempt);

        RetryDelay {
            base_ms,
            jitter_ms,
            total_ms: base_ms.saturating_add(jitter_ms),
        }
    }

    fn jitter_for(&self, operation_key: &str, attempt: u32) -> u64 {
        if self.jitter_max_ms == 0 {
            return 0;
        }

        let mut hasher = DefaultHasher::new();
        operation_key.hash(&mut hasher);
        attempt.hash(&mut hasher);
        hasher.finish() % (self.jitter_max_ms + 1)
    }
}
