use std::fs;

fn constrained(cpu: &str, memory: &str) -> bool {
    let mut fields = cpu.split_ascii_whitespace();
    let quota = fields.next().and_then(|v| v.parse::<u64>().ok());
    let period = fields.next().and_then(|v| v.parse::<u64>().ok());
    let limited_cpu = matches!((quota, period), (Some(q), Some(p)) if q > 0 && q <= p / 2)
        && fields.next().is_none();
    limited_cpu
        || memory
            .trim()
            .parse::<u64>()
            .is_ok_and(|n| (1..=268_435_456).contains(&n))
}

fn own_group() -> bool {
    cfg!(target_os = "linux")
        && fs::read_to_string("/proc/self/cgroup")
            .is_ok_and(|v| v.lines().any(|line| line == "0::/"))
}

pub(crate) fn detect() -> bool {
    own_group()
        && constrained(
            &fs::read_to_string("/sys/fs/cgroup/cpu.max").unwrap_or_default(),
            &fs::read_to_string("/sys/fs/cgroup/memory.max").unwrap_or_default(),
        )
}

fn counter(stats: &str, key: &str) -> Option<u64> {
    stats.lines().find_map(|line| {
        let mut pair = line.split_ascii_whitespace();
        if pair.next()? != key {
            return None;
        }
        pair.next()?.parse().ok()
    })
}

#[derive(Default)]
pub(crate) struct Pressure {
    throttled: Option<u64>,
    kills: Option<u64>,
}

impl Pressure {
    pub(crate) fn sample(&mut self) {
        if !own_group() {
            return;
        }
        let cpu = fs::read_to_string("/sys/fs/cgroup/cpu.stat").unwrap_or_default();
        let memory = fs::read_to_string("/sys/fs/cgroup/memory.events").unwrap_or_default();
        if let Some(current) = counter(&cpu, "nr_throttled")
            && let Some(previous) = self.throttled.replace(current)
            && current > previous
        {
            tracing::warn!(
                periods = current - previous,
                "Container CPU throttled since last sample"
            );
        }
        if let Some(current) = counter(&memory, "oom_kill")
            && current > self.kills.replace(current).unwrap_or_default()
        {
            tracing::warn!(total = current, "Container recorded out-of-memory kills");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_finite_small_limits() {
        assert!(constrained("25000 100000\n", "max"));
        assert!(constrained("50000 100000", ""));
        assert!(constrained("max 100000", "209715200\n"));
        assert!(constrained("", "268435456"));
        for cpu in [
            "max 100000",
            "",
            "10 0",
            "0 100",
            "1 2 3",
            "50001 100000",
            "bogus",
        ] {
            assert!(!constrained(cpu, "max"));
            assert!(!constrained(cpu, "268435457"));
        }
    }

    #[test]
    fn pressure_uses_only_matching_numeric_fields() {
        let stats = "oom 2\noom_kill 3\noom_group_kill 1\n";
        assert_eq!(counter(stats, "oom_kill"), Some(3));
        assert_eq!(counter(stats, "nr_throttled"), None);
        assert_eq!(counter("nr_throttled -5", "nr_throttled"), None);
    }
}
