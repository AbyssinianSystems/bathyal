// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Add kernel32's forwarded exports (forwards.def) to the link.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // x64 and x86 forward different exception functions.
    let file = if std::env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "x86" { "forwards-x86.def" } else { "forwards.def" };
    println!("cargo:rerun-if-changed={file}");
    if std::path::Path::new(&dir).join(file).exists() {
        println!("cargo:rustc-cdylib-link-arg={dir}/{file}");
    }
}
