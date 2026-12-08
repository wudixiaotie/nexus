fn main() {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("cargo:rustc-env=NEXUS_BUILD_UNIX={unix}");
    println!("cargo:rerun-if-changed=build.rs");
}
