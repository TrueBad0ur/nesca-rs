#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

use nesca_rs::app::AppState;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "nesca-rs {} — a Rust port of the original NESCA 3 network scanner",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "nesca-rs {} — port of the original NESCA 3 network scanner to Rust\n\n\
             UI:      nesca-rs\n\
             Version: nesca-rs --version\n\n\
             Environment:\n\
               NESCA_DATA_DIR      working directory for lists, restore.json and negatives (default: cwd)\n\
               NESCA_OUTPUT_DIR    results directory (default: data dir)\n\
               NESCA_GEOIP_DB      path to GeoLite2-Country.mmdb\n\
               NESCA_GEO_API_URL   geo API base URL (default: https://api.country.is/{{ip}}; built-in fallbacks)\n\
               NESCA_GEO_LOOKUP    set 0/false to disable geolocation lookups\n",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    let data_dir = std::env::var_os("NESCA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    let output_dir = std::env::var_os("NESCA_OUTPUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.clone());
    let state = AppState::with_dirs(data_dir, output_dir)?;
    nesca_rs::ui::run(state)?;
    Ok(())
}
