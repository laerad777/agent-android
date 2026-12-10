fn main() {
    // Windows defaults the main-thread stack to 1 MiB, which debug builds with large async
    // state machines (Tokio futures / QuickJS) can overflow before entering worker threads.
    // Match Linux/macOS with an 8 MiB stack on Windows targets.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => println!("cargo:rustc-link-arg=/STACK:8388608"),
            Ok("gnu") => println!("cargo:rustc-link-arg=-Wl,--stack,8388608"),
            _ => {}
        }
    }
}
