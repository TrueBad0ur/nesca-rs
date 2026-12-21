//! Port list parsing and defaults, matching the original NESCA 3 PORTSET.

/// Default port list shown in the original UI, extended with common
/// SSH/Telnet/HTTPS ports so hosts that only expose remote administration are
/// still discovered.
pub const DEFAULT_PORTS: &str = "22,23,443,80,81,88,8080,8081,60001,60002,8008,8888,554,9000,3536,21";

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
    fn rejects_invalid_ports() {
        assert!(parse_ports("").is_err());
        assert!(parse_ports("80,abc").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("65536").is_err());
    }
}
