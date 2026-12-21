//! Port list parsing and defaults, matching the original NESCA 3 PORTSET.

/// Default port list shown in the original UI, extended with common
/// SSH/Telnet/HTTPS ports so hosts that only expose remote administration are
/// still discovered.
pub const DEFAULT_PORTS: &str = "22,23,443,80,81,88,8080,8081,60001,60002,8008,8888,554,9000,3536,21";

#[derive(Debug, Clone, Copy)]
pub struct ServicePreset {
    pub id: &'static str,
    pub label: &'static str,
    pub ports: &'static str,
}

/// Selectable service presets for the scan tab. `ports` are merged, deduplicated
/// and written into the active PORTS field when a preset is toggled.
pub const SERVICE_PRESETS: &[ServicePreset] = &[
    ServicePreset { id: "all", label: "All", ports: DEFAULT_PORTS },
    ServicePreset {
        id: "cameras",
        label: "Cameras",
        ports: "80,443,554,8000,8080,8081,8082,8443,34567,37777,9000",
    },
    ServicePreset { id: "ssh", label: "SSH", ports: "22" },
    ServicePreset { id: "ftp", label: "FTP", ports: "21" },
    ServicePreset { id: "telnet", label: "Telnet", ports: "23" },
    ServicePreset {
        id: "http",
        label: "HTTP",
        ports: "80,443,8080,8081,8443,8008,8888",
    },
    ServicePreset { id: "rtsp", label: "RTSP", ports: "554" },
];

/// Returns the comma-separated union of ports for the selected preset ids.
pub fn ports_for_presets(ids: &[String]) -> String {
    if ids.iter().any(|id| id == "all") {
        return DEFAULT_PORTS.to_string();
    }
    let mut ports: Vec<u16> = Vec::new();
    for preset in SERVICE_PRESETS {
        if ids.iter().any(|id| id == preset.id) {
            if let Ok(items) = parse_ports(preset.ports) {
                for port in items {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
    }
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Parses a comma-separated port list. Whitespace around items is ignored,
/// duplicates are removed and the original order is preserved.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for piece in input.split(',') {
        let token = piece.trim();
        if token.is_empty() {
            continue;
        }
        let port: u16 = token
            .parse()
            .map_err(|_| format!("Malformed port: {token}"))?;
        if port == 0 {
            return Err("Malformed input: check your ports (port 0 is invalid)".to_string());
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err("No ports specified!".to_string());
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ports_parse() {
        let ports = parse_ports(DEFAULT_PORTS).unwrap();
        assert_eq!(
            ports,
            vec![
                22, 23, 443, 80, 81, 88, 8080, 8081, 60001, 60002, 8008, 8888, 554, 9000,
                3536, 21
            ]
        );
    }

    #[test]
    fn parses_spaces_and_deduplicates() {
        assert_eq!(parse_ports(" 80, 443,80 ,22 ").unwrap(), vec![80, 443, 22]);
    }

    #[test]
    fn service_presets_merge_ports() {
        assert_eq!(ports_for_presets(&["all".to_string()]), DEFAULT_PORTS);
        assert_eq!(
            ports_for_presets(&["ssh".to_string(), "ftp".to_string()]),
            "22,21"
        );
        let cameras = ports_for_presets(&["cameras".to_string()]);
        assert!(cameras.split(',').any(|p| p == "554"));
        assert!(cameras.split(',').any(|p| p == "8000"));
        assert!(cameras.split(',').any(|p| p == "8082"));
        let camera_http = ports_for_presets(&["cameras".to_string(), "http".to_string()]);
        let parsed = parse_ports(&camera_http).unwrap();
        assert_eq!(parsed.iter().filter(|p| **p == 80).count(), 1);
        assert!(parsed.contains(&554));
        assert!(parsed.contains(&8443));
    }

    #[test]
    fn rejects_invalid_ports() {
        assert!(parse_ports("").is_err());
        assert!(parse_ports("80,abc").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("65536").is_err());
    }
}
