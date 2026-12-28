// src/operations.rs
use fisherman::cli::Selection;
use fisherman::OSContext;

/// Run the selected checks and print the report as text or JSON. Returns the
/// process exit code: 1 when the verdict is Detected, 0 otherwise.
pub fn run_os_specific_operations(json: bool, selection: &Selection) -> i32 {
    let context = OSContext::new();
    let report = context.run(selection);

    if json {
        println!("{}", report.to_json());
    } else {
        println!("=== fisherman ===");
        println!("=== {} - Operations ===", context.get_current_os());
        if !selection.is_all() {
            println!("=== Checks: {} ===", selection.names().join(", "));
        }
        println!();
        print!("{}", report.render_text());
    }

    report.exit_code()
}
