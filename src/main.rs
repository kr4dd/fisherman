// src/main.rs
pub mod operations;

const USAGE: &str = "Usage: fisherman [--json]\n\n  --json        print the report as JSON\n  -h, --help    show this help\n\nThe exit code is 1 when a virtual machine is detected and 0 otherwise.";

fn main() {
    let mut json = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => {
                println!("{}", USAGE);
                return;
            }
            other => {
                eprintln!("Unknown argument: {}\n\n{}", other, USAGE);
                std::process::exit(2);
            }
        }
    }

    std::process::exit(operations::run_os_specific_operations(json));
}
