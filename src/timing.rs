// src/timing.rs
//! Timing-based hypervisor detection.
//!
//! CPUID is an unconditionally intercepted instruction under hardware
//! virtualization: every execution causes a VM exit. On bare metal it costs
//! roughly 100-200 cycles; inside a VM it usually costs several hundred to
//! several thousand. We measure it with serialized RDTSC reads, subtract the
//! cost of the RDTSC pair itself, and compare the median to a threshold.

/// Number of samples taken per measurement.
pub const SAMPLES: usize = 1000;

/// Median CPUID cost (in TSC ticks, after overhead subtraction) above which
/// the environment is considered suspicious.
pub const THRESHOLD_TICKS: u64 = 500;

/// Median of a slice. Returns 0 for an empty slice.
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

/// Detect a hypervisor by measuring CPUID latency.
#[cfg(target_arch = "x86_64")]
pub fn detect_cpuid_timing() {
    let ticks = measure_cpuid_ticks();

    if ticks > THRESHOLD_TICKS {
        println!(
            "[*] CPUID timing suspicious: median {} ticks (threshold {})",
            ticks, THRESHOLD_TICKS
        );
    } else {
        println!(
            "[*] CPUID timing looks like bare metal: median {} ticks (threshold {})",
            ticks, THRESHOLD_TICKS
        );
    }
}

/// CPUID timing is only implemented for x86_64.
#[cfg(not(target_arch = "x86_64"))]
pub fn detect_cpuid_timing() {
    println!("[*] CPUID timing not supported on this architecture");
}
