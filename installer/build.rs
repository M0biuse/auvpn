fn main() {
    slint_build::compile("ui.slint").expect("installer UI");
    println!("cargo:rerun-if-env-changed=AUVPN_PAYLOAD");
    match std::env::var("AUVPN_PAYLOAD") {
        Ok(path) => println!("cargo:rerun-if-changed={path}"),
        Err(_) => panic!(
            "AUVPN_PAYLOAD is not set. Build the installer through scripts/package.ps1, \
             which stages the payload and sets this variable."
        ),
    }
}
