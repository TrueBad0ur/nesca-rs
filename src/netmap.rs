//! Live network topology graph: a force-directed "spiderweb" of the scanned
//! internet (root -> services/countries/subnets -> hosts -> findings).
//!
//! The module is UI-independent so layout and aggregation are unit-testable.

use crate::fingerprint::Category;
use crate::ip::{format_ip, IpVersion};
use crate::model::{FoundRecord, JobContract, ScanStats};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphNodeKind {
    Internet,
    Service,
    Country,
    Subnet,
    Host,
}

impl GraphNodeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Internet => "INTERNET",
            Self::Service => "SERVICE",
            Self::Country => "COUNTRY",
            Self::Subnet => "SUBNET",
            Self::Host => "HOST",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GraphEdgeKind {
    Backbone,
    Geo,
    Service,
    Host,
}

#[derive(Clone, Debug)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub kind: GraphNodeKind,
    pub category: Option<Category>,
    pub count: u64,
    pub weight: f32,
    pub x: f32,
    pub y: f32,
    pub vx: f32,
    pub vy: f32,
}

#[derive(Clone, Debug)]
pub struct GraphEdge {
    pub from: usize,
    pub to: usize,
    pub weight: f32,
    pub kind: GraphEdgeKind,
}

#[derive(Clone, Debug)]
pub struct NetworkGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub ticks: u32,
}

fn hash_id(text: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

pub fn category_name(category: Category) -> &'static str {
    match category {
        Category::Camera => "Cameras",
        Category::BasicAuth => "Basic Auth",
        Category::Other => "Other",
        Category::Ftp => "FTP",
        Category::Ssh => "SSH",
        Category::Telnet => "Telnet",
    }
}

/// Aggregates a target IP into a visual subnet bucket (/24 IPv4, /48 IPv6).
pub fn subnet_bucket(target: &str) -> String {
    match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let raw = u128::from(v6);
            let masked = (raw >> 80) << 80;
            format!("{}/48", format_ip(masked, IpVersion::V6))
        }
        Err(_) => "DNS / hostnames".to_string(),
    }
}

fn subnet_from_job(job: &JobContract) -> String {
    subnet_bucket(&job.start_ip)
}

fn add_edge(
    edges: &mut Vec<GraphEdge>,
    index: &mut HashMap<(usize, usize, GraphEdgeKind), usize>,
    from: usize,
    to: usize,
    kind: GraphEdgeKind,
    weight: f32,
) {
    if from == to || edges.len() > 900 {
        return;
    }
    let key = if from < to { (from, to, kind) } else { (to, from, kind) };
    if let Some(&idx) = index.get(&key) {
        edges[idx].weight += weight;
    } else {
        index.insert(key, edges.len());
        edges.push(GraphEdge { from, to, weight, kind });
    }
}

fn initial_position(kind: GraphNodeKind, id: &str, index: usize) -> (f32, f32) {
    if kind == GraphNodeKind::Internet {
        return (0.0, 0.0);
    }
    let h = splitmix(hash_id(id) ^ (index as u64).wrapping_mul(0x9e3779b97f4a7c15));
    let angle = (h as f64 / u64::MAX as f64) as f32 * std::f32::consts::TAU;
    let (base_radius, jitter) = match kind {
        GraphNodeKind::Internet => (0.0, 0.0),
        GraphNodeKind::Service => (72.0, 18.0),
        GraphNodeKind::Country => (126.0, 26.0),
        GraphNodeKind::Subnet => (182.0, 28.0),
        GraphNodeKind::Host => (238.0, 42.0),
    };
    let r = base_radius + ((h >> 32) as f32 / u32::MAX as f32 - 0.5) * 2.0 * jitter;
    (angle.cos() * r, angle.sin() * r)
}

/// Builds a bounded graph (default `max_nodes` around 180) from scan results.
pub fn build_network_graph(
    found: &[FoundRecord],
    jobs: &[JobContract],
    stats: &ScanStats,
    max_nodes: usize,
) -> NetworkGraph {
    let max_nodes = max_nodes.max(16);
    let max_hosts = max_nodes.saturating_sub(60).clamp(24, 96);
    let root_label = if stats.total_targets > 0 {
        format!(
            "INTERNET :: {}/{} scanned",
            stats.processed_targets, stats.total_targets
        )
    } else {
        "INTERNET".to_string()
    };
    let mut nodes = vec![GraphNode {
        id: "root".to_string(),
        label: root_label,
        kind: GraphNodeKind::Internet,
        category: None,
        count: stats.total_targets.max(found.len() as u64),
        weight: 1.0,
        x: 0.0,
        y: 0.0,
        vx: 0.0,
        vy: 0.0,
    }];

    let mut category_counts: HashMap<Category, u64> = HashMap::new();
    let mut country_counts: HashMap<String, (String, u64)> = HashMap::new();
    let mut category_country: HashMap<(Category, String), f32> = HashMap::new();
    let mut host_counts: HashMap<String, u64> = HashMap::new();
    let mut subnet_counts: HashMap<String, u64> = HashMap::new();

    for rec in found {
        *category_counts.entry(rec.category).or_default() += 1;
        let code = if rec.country_code.is_empty() {
            "ZZ".to_string()
        } else {
            rec.country_code.clone()
        };
        let entry = country_counts
            .entry(code.clone())
            .or_insert_with(|| (rec.country_name.clone(), 0));
        entry.1 += 1;
        if entry.0.is_empty() && !rec.country_name.is_empty() {
            entry.0 = rec.country_name.clone();
        }
        *category_country.entry((rec.category, code)).or_default() += 1.0;
        *host_counts.entry(rec.target.clone()).or_default() += 1;
        *subnet_counts.entry(subnet_bucket(&rec.target)).or_default() += 1;
    }
    for job in jobs.iter().take(48) {
        let bucket = subnet_from_job(job);
        *subnet_counts.entry(bucket).or_default() += job.count;
    }

    // Service nodes (all known categories when idle so the web always has structure).
    let mut service_index: HashMap<Category, usize> = HashMap::new();
    let mut cats: Vec<(Category, u64)> = category_counts.into_iter().collect();
    cats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| category_name(a.0).cmp(category_name(b.0))));
    if cats.is_empty() {
        cats = vec![
            (Category::Camera, 0),
            (Category::BasicAuth, 0),
            (Category::Other, 0),
            (Category::Ftp, 0),
            (Category::Ssh, 0),
            (Category::Telnet, 0),
        ];
    }
    for (category, count) in cats {
        let idx = nodes.len();
        service_index.insert(category, idx);
        nodes.push(GraphNode {
            id: format!("svc:{}", category_name(category)),
            label: format!("{} ({})", category_name(category), count),
            kind: GraphNodeKind::Service,
            category: Some(category),
            count,
            weight: 1.0,
            x: 0.0,
            y: 0.0,
            vx: 0.0,
            vy: 0.0,
        });
    }

    // Country nodes (top by frequency).
    let mut countries: Vec<(String, String, u64)> = country_counts
        .into_iter()
        .map(|(code, (name, count))| (code, name, count))
        .collect();
    countries.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    countries.truncate(max_nodes.saturating_sub(nodes.len() + 60).max(8));
    let mut country_index: HashMap<String, usize> = HashMap::new();
    for (code, name, count) in &countries {
        let idx = nodes.len();
        country_index.insert(code.clone(), idx);
        nodes.push(GraphNode {
            id: format!("cc:{code}"),
            label: format!("{} ({})", name, count),
            kind: GraphNodeKind::Country,
            category: None,
            count: *count,
            weight: 1.0,
            x: 0.0,
            y: 0.0,
            vx: 0.0,
            vy: 0.0,
        });
    }

    // Subnet nodes.
    let mut subnets: Vec<(String, u64)> = subnet_counts.into_iter().collect();
    subnets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let remaining_after_hosts = max_nodes.saturating_sub(nodes.len() + 8);
    subnets.truncate(remaining_after_hosts.clamp(8, 48));
    let mut subnet_index: HashMap<String, usize> = HashMap::new();
    for (bucket, count) in &subnets {
        let idx = nodes.len();
        subnet_index.insert(bucket.clone(), idx);
        nodes.push(GraphNode {
            id: format!("net:{bucket}"),
            label: format!("{bucket} ({count})"),
            kind: GraphNodeKind::Subnet,
            category: None,
            count: *count,
            weight: 1.0,
            x: 0.0,
            y: 0.0,
            vx: 0.0,
            vy: 0.0,
        });
    }

    // Host nodes (top by finding count).
    let mut hosts: Vec<(String, u64)> = host_counts.into_iter().collect();
    hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let host_budget = max_hosts.min(max_nodes.saturating_sub(nodes.len()));
    hosts.truncate(host_budget);
    let mut host_index: HashMap<String, usize> = HashMap::new();
    for (target, count) in &hosts {
        let idx = nodes.len();
        host_index.insert(target.clone(), idx);
        nodes.push(GraphNode {
            id: format!("host:{target}"),
            label: target.clone(),
            kind: GraphNodeKind::Host,
            category: None,
            count: *count,
            weight: 1.0,
            x: 0.0,
            y: 0.0,
            vx: 0.0,
            vy: 0.0,
        });
    }

    let mut edges = Vec::new();
    let mut edge_index = HashMap::new();

    // Root backbone.
    let services: Vec<(usize, u64)> = service_index.values().map(|&i| (i, nodes[i].count)).collect();
    for (idx, count) in services {
        add_edge(&mut edges, &mut edge_index, 0, idx, GraphEdgeKind::Backbone, 1.0 + count as f32);
    }
    for idx in country_index.values() {
        add_edge(&mut edges, &mut edge_index, 0, *idx, GraphEdgeKind::Geo, nodes[*idx].count.max(1) as f32);
    }
    for idx in subnet_index.values() {
        add_edge(&mut edges, &mut edge_index, 0, *idx, GraphEdgeKind::Backbone, 1.0);
    }

    // Host connections.
    for rec in found {
        let Some(&host_idx) = host_index.get(&rec.target) else {
            continue;
        };
        if let Some(&subnet_idx) = subnet_index.get(&subnet_bucket(&rec.target)) {
            add_edge(&mut edges, &mut edge_index, host_idx, subnet_idx, GraphEdgeKind::Host, 1.0);
        }
        let code = if rec.country_code.is_empty() {
            "ZZ"
        } else {
            rec.country_code.as_str()
        };
        if let Some(&country_idx) = country_index.get(code) {
            add_edge(&mut edges, &mut edge_index, host_idx, country_idx, GraphEdgeKind::Geo, 1.0);
        }
        if let Some(&service_idx) = service_index.get(&rec.category) {
            add_edge(&mut edges, &mut edge_index, host_idx, service_idx, GraphEdgeKind::Service, 1.0);
        }
    }

    // Service <-> country frequency web.
    let mut sc: Vec<((Category, String), f32)> = category_country.into_iter().collect();
    sc.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    for ((category, code), weight) in sc.into_iter().take(180) {
        if let (Some(&s), Some(&c)) = (service_index.get(&category), country_index.get(&code)) {
            add_edge(&mut edges, &mut edge_index, s, c, GraphEdgeKind::Geo, weight);
        }
    }

    // Node weights from degree + count.
    let mut degrees = vec![0f32; nodes.len()];
    for edge in &edges {
        let w = edge.weight.min(8.0);
        degrees[edge.from] += w;
        degrees[edge.to] += w;
    }
    for (idx, node) in nodes.iter_mut().enumerate() {
        let count_part = (node.count.max(1) as f32).log2();
        node.weight = if node.kind == GraphNodeKind::Internet {
            1.0
        } else {
            (0.45 + degrees[idx].sqrt() * 0.55 + count_part * 0.25).clamp(0.5, 4.5)
        };
        let (x, y) = initial_position(node.kind, &node.id, idx);
        node.x = x;
        node.y = y;
    }

    NetworkGraph { nodes, edges, ticks: 0 }
}

impl NetworkGraph {
    /// Advances the force-directed layout a number of iterations.
    pub fn step(&mut self, iterations: usize) {
        let n = self.nodes.len();
        if n < 2 {
            return;
        }
        let mut fx = vec![0.0f32; n];
        let mut fy = vec![0.0f32; n];
        for _ in 0..iterations {
            fx.fill(0.0);
            fy.fill(0.0);
            // Repulsion keeps the web readable; O(n^2) is fine for <= ~200 nodes.
            for i in 0..n {
                for j in (i + 1)..n {
                    let dx = self.nodes[i].x - self.nodes[j].x;
                    let dy = self.nodes[i].y - self.nodes[j].y;
                    let d2 = (dx * dx + dy * dy).max(16.0);
                    let d = d2.sqrt();
                    let rep = 1400.0 / d2;
                    let ux = dx / d;
                    let uy = dy / d;
                    fx[i] += ux * rep;
                    fy[i] += uy * rep;
                    fx[j] -= ux * rep;
                    fy[j] -= uy * rep;
                }
            }
            // Edge springs.
            for edge in &self.edges {
                let (a, b) = (edge.from, edge.to);
                if a >= n || b >= n {
                    continue;
                }
                let ideal = match edge.kind {
                    GraphEdgeKind::Backbone => 132.0,
                    GraphEdgeKind::Geo => 118.0,
                    GraphEdgeKind::Service => 104.0,
                    GraphEdgeKind::Host => 66.0,
                };
                let dx = self.nodes[b].x - self.nodes[a].x;
                let dy = self.nodes[b].y - self.nodes[a].y;
                let d = (dx * dx + dy * dy).sqrt().max(0.5);
                let pull = (d - ideal) * 0.012 * edge.weight.min(4.0);
                let ux = dx / d;
                let uy = dy / d;
                fx[a] += ux * pull;
                fy[a] += uy * pull;
                fx[b] -= ux * pull;
                fy[b] -= uy * pull;
            }
            // Soft gravity toward the root + damping.
            for i in 1..n {
                fx[i] -= self.nodes[i].x * 0.0025;
                fy[i] -= self.nodes[i].y * 0.0025;
                self.nodes[i].vx = (self.nodes[i].vx + fx[i] * 0.12) * 0.80;
                self.nodes[i].vy = (self.nodes[i].vy + fy[i] * 0.12) * 0.80;
                let speed = (self.nodes[i].vx * self.nodes[i].vx + self.nodes[i].vy * self.nodes[i].vy).sqrt();
                if speed > 26.0 {
                    let s = 26.0 / speed;
                    self.nodes[i].vx *= s;
                    self.nodes[i].vy *= s;
                }
                self.nodes[i].x = (self.nodes[i].x + self.nodes[i].vx).clamp(-1800.0, 1800.0);
                self.nodes[i].y = (self.nodes[i].y + self.nodes[i].vy).clamp(-1800.0, 1800.0);
            }
            // Root stays pinned at the center of the web.
            self.nodes[0].x = 0.0;
            self.nodes[0].y = 0.0;
            self.nodes[0].vx = 0.0;
            self.nodes[0].vy = 0.0;
            self.ticks = self.ticks.wrapping_add(1);
        }
    }

    pub fn neighbors(&self, idx: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for edge in &self.edges {
            if edge.from == idx && !out.contains(&edge.to) {
                out.push(edge.to);
            } else if edge.to == idx && !out.contains(&edge.from) {
                out.push(edge.from);
            }
        }
        out
    }

    pub fn node(&self, id: &str) -> Option<&GraphNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn node_mut(&mut self, id: &str) -> Option<&mut GraphNode> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SessionData;
    use crate::model::FoundRecord;

    fn rec(category: Category, target: &str, country: &str, name: &str) -> FoundRecord {
        FoundRecord {
            timestamp: String::new(),
            target: target.to_string(),
            ip: target.to_string(),
            port: 80,
            category,
            title: String::new(),
            summary: String::new(),
            detail: String::new(),
            login: None,
            password: None,
            url: None,
            size: 0,
            encoding: String::new(),
            mode: "IP".to_string(),
            country_code: country.to_string(),
            country_name: name.to_string(),
            city: None,
        }
    }

    #[test]
    fn subnet_buckets_cover_v4_v6_and_dns() {
        assert_eq!(subnet_bucket("192.168.1.77"), "192.168.1.0/24");
        assert_eq!(subnet_bucket("127.0.0.1"), "127.0.0.0/24");
        let v6 = subnet_bucket("2001:db8:abcd:1234::1");
        assert_eq!(v6, "2001:db8:abcd::/48");
        assert_eq!(subnet_bucket("example.com"), "DNS / hostnames");
    }

    #[test]
    fn builds_web_with_root_services_countries_subnets_hosts() {
        let found = vec![
            rec(Category::Camera, "192.168.1.10", "RU", "Russia"),
            rec(Category::Camera, "192.168.1.10", "RU", "Russia"),
            rec(Category::Ssh, "10.0.0.5", "DE", "Germany"),
            rec(Category::Telnet, "2001:db8:abcd:1234::1", "US", "United States"),
        ];
        let mut stats = ScanStats::default();
        stats.total_targets = 100;
        stats.processed_targets = 42;
        let jobs = vec![JobContract {
            index: 0,
            start_ip: "2001:db8:abcd::1".into(),
            end_ip: "2001:db8:abcd::ff".into(),
            count: 255,
            status: "DONE".into(),
        }];
        let graph = build_network_graph(&found, &jobs, &stats, 180);
        assert_eq!(graph.nodes[0].kind, GraphNodeKind::Internet);
        assert!(graph.nodes[0].label.contains("42/100"));
        assert!(graph.node("svc:Cameras").is_some());
        assert_eq!(graph.node("svc:Cameras").unwrap().count, 2);
        assert!(graph.node("cc:RU").is_some());
        assert!(graph.node("net:192.168.1.0/24").is_some());
        assert!(graph.node("net:2001:db8:abcd::/48").is_some());
        assert!(graph.node("host:192.168.1.10").is_some());
        assert!(graph.node("host:10.0.0.5").is_some());
        assert!(graph.node("host:2001:db8:abcd:1234::1").is_some());
        assert!(graph.edges.len() > 8);
        let host_idx = graph.nodes.iter().position(|n| n.id == "host:192.168.1.10").unwrap();
        let neighbors = graph.neighbors(host_idx);
        let labels: Vec<&str> = neighbors.iter().map(|i| graph.nodes[*i].label.as_str()).collect();
        assert!(labels.iter().any(|l| l.starts_with("Cameras")));
        assert!(labels.iter().any(|l| l.starts_with("Russia")));
        assert!(labels.iter().any(|l| l.starts_with("192.168.1.0/24")));
        let cam_idx = graph.nodes.iter().position(|n| n.id == "svc:Cameras").unwrap();
        assert!(graph.neighbors(cam_idx).iter().any(|i| graph.nodes[*i].id == "cc:RU"));
    }

    #[test]
    fn node_cap_and_layout_stay_bounded_and_deterministic() {
        let mut found = Vec::new();
        for i in 0..500u32 {
            let a = (i / 256) + 1;
            let b = i % 256;
            found.push(rec(
                if i % 3 == 0 { Category::Camera } else { Category::Other },
                &format!("10.{a}.0.{b}"),
                if i % 2 == 0 { "RU" } else { "US" },
                if i % 2 == 0 { "Russia" } else { "United States" },
            ));
        }
        let graph = build_network_graph(&found, &[], &ScanStats::default(), 120);
        assert!(graph.nodes.len() <= 120);
        assert!(graph.edges.len() <= 900);
        let mut g1 = graph.clone();
        let mut g2 = graph.clone();
        for _ in 0..10 {
            g1.step(1);
            g2.step(1);
        }
        assert!(g1.nodes.iter().all(|n| n.x.is_finite() && n.y.is_finite()));
        assert!((g1.nodes[0].x).abs() < f32::EPSILON && (g1.nodes[0].y).abs() < f32::EPSILON);
        for (a, b) in g1.nodes.iter().zip(g2.nodes.iter()) {
            assert!((a.x - b.x).abs() < 0.001 && (a.y - b.y).abs() < 0.001);
        }
        assert!(g1.nodes.iter().any(|n| n.x.abs() > 20.0 || n.y.abs() > 20.0));
        // Keep the config dependency referenced (tests link SessionData too).
        let _ = SessionData::default();
    }

    #[test]
    fn empty_scan_still_has_root_and_services_web() {
        let graph = build_network_graph(&[], &[], &ScanStats::default(), 180);
        assert_eq!(graph.nodes[0].kind, GraphNodeKind::Internet);
        let services = graph
            .nodes
            .iter()
            .filter(|n| n.kind == GraphNodeKind::Service)
            .count();
        assert_eq!(services, 6);
        assert_eq!(graph.edges.len(), 6);
    }
}
