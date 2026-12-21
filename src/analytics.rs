//! Service/country frequency aggregation and an offline world map built from
//! Natural Earth 110m country polygons (public domain, embedded GeoJSON).

use crate::fingerprint::Category;
use crate::model::FoundRecord;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MapService {
    All,
    Camera,
    BasicAuth,
    Other,
    Ftp,
    Ssh,
    Telnet,
}

impl MapService {
    pub const ALL: [MapService; 7] = [
        MapService::All,
        MapService::Camera,
        MapService::BasicAuth,
        MapService::Other,
        MapService::Ftp,
        MapService::Ssh,
        MapService::Telnet,
    ];

    pub fn label(self) -> &'static str {
        match self {
            MapService::All => "All",
            MapService::Camera => "Cameras",
            MapService::BasicAuth => "BasicAuth",
            MapService::Other => "Other",
            MapService::Ftp => "FTP",
            MapService::Ssh => "SSH",
            MapService::Telnet => "Telnet",
        }
    }

    pub fn category(self) -> Option<Category> {
        match self {
            MapService::All => None,
            MapService::Camera => Some(Category::Camera),
            MapService::BasicAuth => Some(Category::BasicAuth),
            MapService::Other => Some(Category::Other),
            MapService::Ftp => Some(Category::Ftp),
            MapService::Ssh => Some(Category::Ssh),
            MapService::Telnet => Some(Category::Telnet),
        }
    }

    pub fn matches(self, record: &FoundRecord) -> bool {
        match self.category() {
            None => true,
            Some(cat) => record.category == cat,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryCount {
    pub code: String,
    pub name: String,
    pub count: usize,
}

/// Aggregates findings by country for a selected service, sorted by frequency
/// (descending) then country name.
pub fn country_counts(found: &[FoundRecord], service: MapService) -> Vec<CountryCount> {
    let mut totals: HashMap<String, CountryCount> = HashMap::new();
    for record in found.iter().filter(|r| service.matches(r)) {
        let code = if record.country_code.is_empty() {
            "ZZ".to_string()
        } else {
            record.country_code.to_ascii_uppercase()
        };
        let name = if record.country_name.is_empty() {
            "Unknown".to_string()
        } else {
            record.country_name.clone()
        };
        totals
            .entry(code.clone())
            .and_modify(|c| c.count += 1)
            .or_insert(CountryCount {
                code,
                name,
                count: 1,
            });
    }
    let mut list: Vec<CountryCount> = totals.into_values().collect();
    list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    list
}

pub fn country_count_map(found: &[FoundRecord], service: MapService) -> HashMap<String, usize> {
    country_counts(found, service)
        .into_iter()
        .map(|c| (c.code, c.count))
        .collect()
}

/// Filters findings for the map detail table (service + optional country).
pub fn filter_records<'a>(
    found: &'a [FoundRecord],
    service: MapService,
    country_code: Option<&str>,
) -> Vec<&'a FoundRecord> {
    let wanted = country_code.map(|c| c.to_ascii_uppercase());
    found
        .iter()
        .filter(|r| service.matches(r))
        .filter(|r| match &wanted {
            None => true,
            Some(code) => r.country_code.eq_ignore_ascii_case(code),
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct CountryShape {
    pub code: String,
    pub name: String,
    pub polygons: Vec<Vec<(f32, f32)>>,
    pub min_lon: f32,
    pub max_lon: f32,
    pub min_lat: f32,
    pub max_lat: f32,
    pub centroid_lon: f32,
    pub centroid_lat: f32,
}

pub struct WorldMap {
    pub countries: Vec<CountryShape>,
}

static WORLD_MAP: LazyLock<WorldMap> = LazyLock::new(|| WorldMap::parse(include_str!("../assets/countries.geojson")));

pub fn world_map() -> &'static WorldMap {
    &WORLD_MAP
}

impl WorldMap {
    fn parse(geojson: &str) -> Self {
        let root: Value = serde_json::from_str(geojson).unwrap_or(Value::Null);
        let mut countries = Vec::new();
        let Some(features) = root.get("features").and_then(|f| f.as_array()) else {
            return Self { countries };
        };
        for feature in features {
            let Some(props) = feature.get("properties") else {
                continue;
            };
            let code = ["ISO_A2_EH", "ISO_A2", "POSTAL"]
                .iter()
                .find_map(|key| props.get(*key).and_then(|v| v.as_str()))
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if code.is_empty() || code == "-99" || code.len() != 2 {
                continue;
            }
            let name = props
                .get("ADMIN")
                .or_else(|| props.get("NAME"))
                .and_then(|v| v.as_str())
                .unwrap_or(&code)
                .to_string();
            let Some(geom) = feature.get("geometry") else {
                continue;
            };
            let Some(kind) = geom.get("type").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(coords) = geom.get("coordinates") else {
                continue;
            };
            let mut polygons = Vec::new();
            match kind {
                "Polygon" => {
                    if let Some(poly) = parse_polygon(coords) {
                        polygons.push(poly);
                    }
                }
                "MultiPolygon" => {
                    if let Some(parts) = coords.as_array() {
                        for part in parts {
                            if let Some(poly) = parse_polygon(part) {
                                polygons.push(poly);
                            }
                        }
                    }
                }
                _ => {}
            }
            if polygons.is_empty() {
                continue;
            }
            let mut min_lon = f32::MAX;
            let mut max_lon = f32::MIN;
            let mut min_lat = f32::MAX;
            let mut max_lat = f32::MIN;
            let mut sum_lon = 0.0f32;
            let mut sum_lat = 0.0f32;
            let mut points = 0usize;
            for polygon in &polygons {
                for &(lon, lat) in polygon {
                    min_lon = min_lon.min(lon);
                    max_lon = max_lon.max(lon);
                    min_lat = min_lat.min(lat);
                    max_lat = max_lat.max(lat);
                    sum_lon += lon;
                    sum_lat += lat;
                    points += 1;
                }
            }
            countries.push(CountryShape {
                code,
                name,
                polygons,
                min_lon,
                max_lon,
                min_lat,
                max_lat,
                centroid_lon: if points > 0 { sum_lon / points as f32 } else { 0.0 },
                centroid_lat: if points > 0 { sum_lat / points as f32 } else { 0.0 },
            });
        }
        Self { countries }
    }

    pub fn by_code(&self, code: &str) -> Option<&CountryShape> {
        self.countries
            .iter()
            .find(|c| c.code.eq_ignore_ascii_case(code))
    }

    pub fn country_at(&self, lon: f32, lat: f32) -> Option<&CountryShape> {
        self.countries.iter().find(|country| {
            lon >= country.min_lon
                && lon <= country.max_lon
                && lat >= country.min_lat
                && lat <= country.max_lat
                && country
                    .polygons
                    .iter()
                    .any(|poly| point_in_polygon(lon, lat, poly))
        })
    }
}

fn parse_polygon(coords: &Value) -> Option<Vec<(f32, f32)>> {
    // Polygon coordinates: [ring][point][lon, lat]. Use the outer ring.
    let ring = coords.as_array()?.first()?.as_array()?;
    let mut out = Vec::with_capacity(ring.len());
    for point in ring {
        let pair = point.as_array()?;
        let lon = pair.first()?.as_f64()? as f32;
        let lat = pair.get(1)?.as_f64()? as f32;
        out.push((lon, lat));
    }
    if out.len() >= 3 { Some(out) } else { None }
}

pub fn point_in_polygon(lon: f32, lat: f32, polygon: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = polygon.len().saturating_sub(1);
    for i in 0..polygon.len() {
        let (xi, yi) = polygon[i];
        let (xj, yj) = polygon[j];
        let intersects = ((yi > lat) != (yj > lat))
            && (lon < (xj - xi) * (lat - yi) / (yj - yi) + xi);
        if intersects {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Projects lon/lat into a rectangle using equirectangular projection.
pub fn project_lonlat(lon: f32, lat: f32, rect_x: f32, rect_y: f32, rect_w: f32, rect_h: f32) -> (f32, f32) {
    let x = rect_x + (lon + 180.0) / 360.0 * rect_w;
    let y = rect_y + (90.0 - lat) / 180.0 * rect_h;
    (x, y)
}

pub fn unproject(x: f32, y: f32, rect_x: f32, rect_y: f32, rect_w: f32, rect_h: f32) -> (f32, f32) {
    let lon = (x - rect_x) / rect_w.max(f32::EPSILON) * 360.0 - 180.0;
    let lat = 90.0 - (y - rect_y) / rect_h.max(f32::EPSILON) * 180.0;
    (lon, lat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FoundRecord;

    fn rec(category: Category, code: &str, name: &str) -> FoundRecord {
        FoundRecord {
            timestamp: String::new(),
            target: String::new(),
            ip: String::new(),
            port: 0,
            category,
            title: String::new(),
            summary: String::new(),
            detail: String::new(),
            login: None,
            password: None,
            url: None,
            size: 0,
            encoding: String::new(),
            mode: String::new(),
            country_code: code.to_string(),
            country_name: name.to_string(),
            city: None,
        }
    }

    #[test]
    fn aggs_by_service_and_sorts_by_frequency() {
        let found = vec![
            rec(Category::Ssh, "RU", "Russia"),
            rec(Category::Ssh, "RU", "Russia"),
            rec(Category::Ssh, "DE", "Germany"),
            rec(Category::Camera, "US", "United States"),
            rec(Category::Telnet, "DE", "Germany"),
        ];
        let ssh = country_counts(&found, MapService::Ssh);
        assert_eq!(ssh.len(), 2);
        assert_eq!(ssh[0], CountryCount { code: "RU".into(), name: "Russia".into(), count: 2 });
        assert_eq!(ssh[1].code, "DE");
        let all = country_counts(&found, MapService::All);
        assert_eq!(all.iter().map(|c| c.count).sum::<usize>(), 5);
        assert_eq!(country_count_map(&found, MapService::Camera).get("US"), Some(&1));
        assert!(country_counts(&found, MapService::Ftp).is_empty());
        let filtered = filter_records(&found, MapService::Ssh, Some("DE"));
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn world_map_contains_countries_and_point_lookup() {
        let map = world_map();
        assert!(map.countries.len() > 150, "countries: {}", map.countries.len());
        assert!(map.by_code("RU").is_some());
        assert!(map.by_code("US").is_some());
        assert!(map.by_code("BR").is_some());
        // Moscow and New York lookup.
        let ru = map.country_at(37.62, 55.75).map(|c| c.code.as_str());
        assert_eq!(ru, Some("RU"));
        let us = map.country_at(-75.0, 40.0).map(|c| c.code.as_str());
        assert_eq!(us, Some("US"));
        // Middle of the ocean has no country.
        assert!(map.country_at(-30.0, 0.0).is_none());
    }

    #[test]
    fn projection_roundtrip() {
        let (x, y) = project_lonlat(0.0, 0.0, 10.0, 20.0, 360.0, 180.0);
        assert_eq!((x, y), (190.0, 110.0));
        let (lon, lat) = unproject(x, y, 10.0, 20.0, 360.0, 180.0);
        assert!((lon - 0.0).abs() < 1e-4);
        assert!((lat - 0.0).abs() < 1e-4);
    }

    #[test]
    fn point_in_polygon_basic() {
        let square = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        assert!(point_in_polygon(5.0, 5.0, &square));
        assert!(!point_in_polygon(15.0, 5.0, &square));
        assert!(!point_in_polygon(5.0, -1.0, &square));
    }
}
