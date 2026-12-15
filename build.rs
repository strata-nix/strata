fn main() {
    println!("cargo:rerun-if-changed=src/bridge.rs");
    println!("cargo:rerun-if-changed=include/callbacks.hh");
    cxx_build::bridge("src/bridge.rs")
        .std("c++17")
        .pic(true)
        .compile("strata-bridge");
}
