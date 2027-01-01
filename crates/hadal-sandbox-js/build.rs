// Link only the system frameworks JavaScriptCore itself loads at dlopen time,
// keeping startup fast without pulling in unrelated frameworks.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        for fw in ["CoreFoundation", "Foundation"] {
            println!("cargo:rustc-link-arg=-framework");
            println!("cargo:rustc-link-arg={fw}");
        }
        println!("cargo:rustc-link-arg=-lobjc");
        println!("cargo:rustc-link-arg=-liconv");
    }
}
