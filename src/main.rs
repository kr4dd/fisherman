// src/main.rs
pub mod operations;

use fisherman::cli::{self, Command};

fn main() {
    match cli::parse_args(std::env::args().skip(1)) {
        Ok(Command::Run { json, selection }) => {
            std::process::exit(operations::run_os_specific_operations(json, &selection));
        }
        Ok(Command::List) => print!("{}", cli::list_text()),
        Ok(Command::Help) => println!("{}", cli::USAGE),
        Err(message) => {
            eprintln!("{}\n\n{}", message, cli::USAGE);
            std::process::exit(2);
        }
    }
}
