//! Shared application data types. Platform collection, policy, and the UI
//! exchange these values without owning each other's implementation details.

use std::collections::VecDeque;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Medium => "Medium",
            Severity::High => "High",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Clone)]
pub struct Conn {
    pub protocol: TransportProtocol,
    pub pid: u32,
    pub process: String,
    pub exe: String,
    pub start_time: u64,
    pub local: String,
    pub local_port: u16,
    pub open_to_network: bool,
    pub remote: String,
    pub remote_ip: Option<IpAddr>,
    pub flag: Option<(Severity, String)>,
    pub contain_exe: bool,
}

#[derive(Clone)]
pub struct Alert {
    pub time: String,
    pub sev: Severity,
    pub title: String,
    pub detail: String,
    pub pid: u32,
    pub exe: String,
    pub start_time: u64,
}

#[derive(Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe: String,
    pub start_time: u64,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub tcp_connections: usize,
    pub tcp_listeners: usize,
    pub udp_listeners: usize,
    pub remote_endpoints: Vec<String>,
    pub risk: Option<(Severity, String)>,
    pub can_terminate: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub enum NetworkStatus {
    Checking,
    Internet,
    LocalOnly,
    Offline,
    #[default]
    Unknown,
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub ready: bool,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub total_rx: u64,
    pub total_tx: u64,
    pub rx_hist: VecDeque<f32>,
    pub tx_hist: VecDeque<f32>,
    pub conns: Vec<Conn>,
    pub listeners: Vec<Conn>,
    pub udp_listeners: Vec<Conn>,
    pub processes: Vec<ProcessInfo>,
    pub network_status: NetworkStatus,
    pub network_checked_at: String,
    pub vpn_connections: Vec<crate::security::VpnConnection>,
    pub alerts: VecDeque<Alert>,
    pub score: u32,
    pub process_count: usize,
    pub updated: String,
    pub coverage_limited: bool,
    pub coverage_status: String,
    pub defender_status: String,
    pub defender_realtime: String,
    pub defender_tamper: String,
    pub defender_signatures: String,
    pub firewall_status: String,
    pub action_status: String,
    pub guard_enabled: bool,
    pub guard_elevated: bool,
    pub guard_status: String,
    pub port_shield_enabled: bool,
    pub dns_status: String,
    pub managed_blocks: Vec<String>,
    pub managed_block_ips: Vec<String>,
    pub managed_block_ports: Vec<u16>,
    pub managed_block_udp_ports: Vec<u16>,
    pub ai_advice: String,
    pub ai_model: String,
    pub ai_status: String,
    pub ai_busy: bool,
}
