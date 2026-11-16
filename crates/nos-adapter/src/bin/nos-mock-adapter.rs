//! Scripted `nos.adapter.v1` test adapter binary (`nos-mock-adapter`).
//!
//! Reads `NOS_ADAPTER_SOCKET`, `NOS_ADAPTER_TOKEN`, `NOS_ADAPTER_NAME`, and `--script <path>`,
//! serves `nos.adapter.v1` over the Unix socket, and exits when its parent process terminates.

fn main() {
    eprintln!("nos-mock-adapter: stub (WP1103)");
    std::process::exit(1);
}
