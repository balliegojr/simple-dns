use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let bind9_dir = manifest_dir
        .join("../bind9")
        .canonicalize()
        .expect("bind9 directory not found — ensure the submodule is initialized");
    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap()).join("bindings.rs");

    // Meson build directory, holds both the shared libraries and the generated headers
    let build_dir = bind9_dir.join("build");

    println!("cargo:rustc-link-search=native={}", build_dir.display());
    println!("cargo:rustc-link-lib={}", library_name(&build_dir, "dns"));
    println!("cargo:rustc-link-lib={}", library_name(&build_dir, "isc"));
    println!("cargo:rustc-link-lib=atomic");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", build_dir.display());

    let bindings = bindgen::Builder::default()
        .header("wrapper.h")
        .clang_args(
            [&bind9_dir, &build_dir]
                .iter()
                .flat_map(|root| ["lib/dns/include", "lib/isc/include"].map(|dir| root.join(dir)))
                .map(|include| format!("-I{}", include.display())),
        )
        // bind9 headers use the C23 `constexpr` keyword, which not every libclang supports.
        // This is the same fallback bind9's own build applies for older compilers.
        .clang_arg("-Dconstexpr=static const")
        // Only generate what the tests use, bindgen can't represent every item in bind9 headers
        .allowlist_function("dns_(rdata|rdatacallbacks|compress)_.*|isc__mem_create|isc_lex_.*")
        .allowlist_function("dns_message_(create|detach|parse|getopt|setopt)")
        .allowlist_function("dns_message_(ednsinit|ednsaddopt|renderbegin|renderend)")
        .allowlist_function("dns_rdataset_(first|current)")
        .allowlist_type("dns_decompress_.*|dns_message_t|dns_message_intent_t|dns_ednsopt_t")
        .allowlist_var("dns_rootname|ISC_BUFFER_MAGIC")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("Failed to generate bindings");

    bindings
        .write_to_file(out_path)
        .expect("Couldn't write bindings");
}

/// Meson includes the version in the library file name, e.g. `libdns-9.21.29.so`
fn library_name(build_dir: &Path, name: &str) -> String {
    let prefix = format!("lib{name}-");
    fs::read_dir(build_dir)
        .expect("bind9 build directory not found — build bind9 with meson first")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .find_map(|file| {
            let version = file.strip_prefix(&prefix)?.strip_suffix(".so")?;
            Some(format!("{name}-{version}"))
        })
        .unwrap_or_else(|| panic!("lib{name} not found — build bind9 with meson first"))
}
