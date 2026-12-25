// src/operations.rs
use fisherman::OSContext;

/// Run every check and print the report as text or JSON. Returns the process
/// exit code: 1 when the verdict is Detected, 0 otherwise.
pub fn run_os_specific_operations(json: bool) -> i32 {
    let context = OSContext::new();
    let report = context.run_all();

    if json {
        println!("{}", report.to_json());
    } else {
        println!("=== fisherman ===");
        println!("=== {} - Operations ===\n", context.get_current_os());
        print!("{}", report.render_text());
    }

    report.exit_code()
}
