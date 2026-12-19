// SPDX-License-Identifier: GPL-3.0-or-later
//! Add kernel32's forwarded exports (forwards.def) to the link.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rerun-if-changed=forwards.def");
    println!("cargo:rustc-cdylib-link-arg={dir}/forwards.def");
}
