#[cfg(windows)]
fn main() {
    if let Err(error) = auvpn::guard_scm::dispatch() {
        eprintln!("SCM dispatcher failed: {error}");
        std::process::exit(1);
    }
}
#[cfg(not(windows))]
fn main() { eprintln!("guard_service requires Windows SCM"); std::process::exit(1); }
