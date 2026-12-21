use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/nesca.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let object = out_dir.join("nesca_icon.o");
    let windres = ["x86_64-w64-mingw32-windres", "windres"]
        .into_iter()
        .find(|tool| Command::new(tool).arg("--version").output().is_ok());
    let Some(tool) = windres else {
        println!("cargo:warning=windres not found; Windows exe icon skipped");
        return;
    };
    let status = Command::new(tool)
        .args(["--include-dir", "assets", "-i", "assets/nesca.rc", "-O", "coff", "-o"])
        .arg(&object)
        .status()
        .expect("run windres");
    assert!(status.success(), "windres failed for assets/nesca.rc");
    println!("cargo:rustc-link-arg={}", object.display());
}
