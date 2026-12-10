// Link only the system frameworks JavaScriptCore itself loads at dlopen time,
// keeping startup fast without pulling in unrelated frameworks.
fn main() {
    for fw in ["CoreFoundation", "Foundation"] {
        println!("cargo:rustc-link-arg=-framework");
        println!("cargo:rustc-link-arg={fw}");
    }
    println!("cargo:rustc-link-arg=-lobjc");
    println!("cargo:rustc-link-arg=-liconv");
}
