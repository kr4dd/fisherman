// src/timing.rs
//! Timing-based hypervisor detection.
//!
//! CPUID is an unconditionally intercepted instruction under hardware
//! virtualization: every execution causes a VM exit. On bare metal it costs
//! roughly 100-200 cycles; inside a VM it usually costs several hundred to
//! several thousand. We measure it with serialized RDTSC reads, subtract the
//! cost of the RDTSC pair itself, and compare the median to a threshold.

use crate::report::{CheckOutput, Strength};

const TITLE: &str = "Checking CPUID timing (VM exit latency)";

/// Number of samples taken per measurement.
pub const SAMPLES: usize = 1000;

/// Median CPUID cost (in TSC ticks, after overhead subtraction) above which
/// the environment is considered suspicious.
pub const THRESHOLD_TICKS: u64 = 500;

/// Median of a slice. Returns 0 for an empty slice.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn median(values: &mut [u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    values[values.len() / 2]
}

/// Measure the median CPUID cost in TSC ticks (overhead subtracted).
#[cfg(target_arch = "x86_64")]
pub fn measure_cpuid_ticks() -> u64 {
    use std::arch::x86_64::{__cpuid, _mm_lfence, _rdtsc};
    use std::hint::black_box;

    let mut overhead = Vec::with_capacity(SAMPLES);
    let mut cpuid_cost = Vec::with_capacity(SAMPLES);

    for _ in 0..SAMPLES {
        // SAFETY: RDTSC, LFENCE and CPUID are available on every x86_64 CPU.
        unsafe {
            // Cost of the RDTSC pair alone.
            _mm_lfence();
            let t0 = _rdtsc();
            _mm_lfence();
            let t1 = _rdtsc();
            overhead.push(t1.wrapping_sub(t0));

            // Cost of RDTSC + CPUID + RDTSC.
            _mm_lfence();
            let start = _rdtsc();
            _mm_lfence();
            black_box(__cpuid(0));
            _mm_lfence();
            let end = _rdtsc();
            cpuid_cost.push(end.wrapping_sub(start));
        }
    }

    median(&mut cpuid_cost).saturating_sub(median(&mut overhead))
}

/// Turn a measured median into a check output. A slow CPUID is medium
/// evidence: it depends on the CPU and the host load.
pub fn build_output(ticks: u64) -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    if ticks > THRESHOLD_TICKS {
        out.vm(
            "CPUID timing",
            Strength::Medium,
            format!(
                "CPUID timing suspicious: median {} ticks (threshold {})",
                ticks, THRESHOLD_TICKS
            ),
        );
    } else {
        out.note(format!(
            "CPUID timing looks like bare metal: median {} ticks (threshold {})",
            ticks, THRESHOLD_TICKS
        ));
    }
    out
}

/// Detect a hypervisor by measuring CPUID latency.
#[cfg(target_arch = "x86_64")]
pub fn collect_cpuid_timing() -> CheckOutput {
    build_output(measure_cpuid_ticks())
}

/// CPUID timing is only implemented for x86_64.
#[cfg(not(target_arch = "x86_64"))]
pub fn collect_cpuid_timing() -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    out.note("CPUID timing not supported on this architecture");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

    #[test]
    fn median_of_empty_slice_is_zero() {
        assert_eq!(median(&mut []), 0);
    }

    #[test]
    fn median_picks_the_middle_value() {
        assert_eq!(median(&mut [5, 1, 9]), 5);
        assert_eq!(median(&mut [7]), 7);
    }

    #[test]
    fn slow_cpuid_is_a_medium_vm_finding() {
        let out = build_output(THRESHOLD_TICKS + 1);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "CPUID timing");
        assert_eq!(out.findings[0].strength, Strength::Medium);
        assert_eq!(out.findings[0].kind, Kind::Vm);
        assert!(out.notes.is_empty());
    }

    #[test]
    fn threshold_is_exclusive() {
        assert!(build_output(THRESHOLD_TICKS).findings.is_empty());
        assert_eq!(build_output(THRESHOLD_TICKS + 1).findings.len(), 1);
    }

    #[test]
    fn fast_cpuid_only_adds_a_note() {
        let out = build_output(150);
        assert!(out.findings.is_empty());
        assert_eq!(out.notes.len(), 1);
        assert!(out.notes[0].contains("bare metal"));
        assert!(out.notes[0].contains("150"));
    }
}
