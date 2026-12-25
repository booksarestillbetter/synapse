//! Config loading for the rewritten synapse daemon.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse config file {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub log_level: LogLevel,
    pub logging: LoggingConfig,
    pub disk: DiskConfig,
    pub network: NetworkConfig,
    pub rpc: RpcConfig,
    pub lifecycle: LifecycleConfig,
    pub privacy: PrivacyConfig,
    pub http_api: HttpApiConfig,
    pub metrics: MetricsConfig,
    pub queue: QueueConfig,
    pub bandwidth: BandwidthConfig,
    pub web: WebConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub rss: RssConfig,
    pub signing: SigningConfig,
    pub search: SearchConfig,
    pub updates: UpdatesConfig,
    pub proxy: ProxyConfig,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueConfig {
    pub download_queue_enabled: bool,
    pub download_queue_size: usize,
    pub seed_queue_enabled: bool,
    pub seed_queue_size: usize,
    pub max_active_torrents: usize,
    pub queue_stalled_enabled: bool,
    pub queue_stalled_minutes: u32,
    pub seed_ratio_limited: bool,
    pub seed_ratio_limit: Option<f64>,
    pub idle_seeding_limit_enabled: bool,
    pub idle_seeding_limit_minutes: Option<u32>,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            download_queue_enabled: true,
            download_queue_size: 5,
            seed_queue_enabled: true,
            seed_queue_size: 10,
            max_active_torrents: 20,
            queue_stalled_enabled: true,
            queue_stalled_minutes: 1,
            seed_ratio_limited: false,
            seed_ratio_limit: Some(2.0),
            idle_seeding_limit_enabled: false,
            idle_seeding_limit_minutes: Some(30),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BandwidthConfig {
    pub download_limit_enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_bandwidth_limit",
        alias = "download_limit",
        alias = "download_limit_bits",
        alias = "download_rate_limit"
    )]
    pub download_limit_bytes: u64,
    pub upload_limit_enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_bandwidth_limit",
        alias = "upload_limit",
        alias = "upload_limit_bits",
        alias = "upload_rate_limit"
    )]
    pub upload_limit_bytes: u64,
    pub alt_speed: AltSpeedConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AltSpeedConfig {
    pub enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_bandwidth_limit",
        alias = "download_limit",
        alias = "download_limit_bits",
        alias = "alt_speed_down",
        alias = "alt_speed_down_bits"
    )]
    pub download_limit_bytes: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_bandwidth_limit",
        alias = "upload_limit",
        alias = "upload_limit_bits",
        alias = "alt_speed_up",
        alias = "alt_speed_up_bits"
    )]
    pub upload_limit_bytes: u64,
    pub time_enabled: bool,
    pub time_begin_minutes: u32,
    pub time_end_minutes: u32,
    pub time_days: u32,
}

impl Default for AltSpeedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            download_limit_bytes: 500_000, // 500 KB/s
            upload_limit_bytes: 100_000,   // 100 KB/s
            time_enabled: false,
            time_begin_minutes: 540, // 09:00 AM (minutes from midnight)
            time_end_minutes: 1020,  // 05:00 PM (minutes from midnight)
            time_days: 127,          // All days (bitmask)
        }
    }
}

/// Parses a human-readable network bandwidth string (e.g., "50m", "1000m", "1g", "5g", "100kbps", "10485760")
/// into bytes per second.
///
/// Bitrate units (decimal SI prefixes matching networking and ISP standards):
/// - "k", "kb", "kbps", "kbit", "kbits": 10^3 bits/s (125 B/s per kbit)
/// - "m", "mb", "mbps", "mbit", "mbits": 10^6 bits/s (125,000 B/s per Mbit, e.g. "50m" = 6,250,000 B/s)
/// - "g", "gb", "gbps", "gbit", "gbits": 10^9 bits/s (125,000,000 B/s per Gbit, e.g. "1g" = 125,000,000 B/s)
/// - "t", "tb", "tbps", "tbit", "tbits": 10^12 bits/s
///
/// Byte units:
/// - "kib", "kibps": 1024 bytes/s
/// - "mib", "mibps": 1024^2 bytes/s
/// - "gib", "gibps": 1024^3 bytes/s
/// - "tib", "tibps": 1024^4 bytes/s
/// - "b", "byte", "bytes": bytes/s
///
/// Plain numbers without units (e.g. "10485760") are parsed as raw bytes/s for backwards compatibility.
/// "0", "unlimited", "off", "none" return 0 (unlimited/disabled).
pub fn parse_bandwidth_to_bytes(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty bandwidth value".to_string());
    }

    let lower = s.to_lowercase();
    if lower == "0" || lower == "unlimited" || lower == "off" || lower == "none" {
        return Ok(0);
    }

    // Check if it is a pure integer string -> backwards-compatible raw bytes
    if let Ok(raw_bytes) = s.parse::<u64>() {
        return Ok(raw_bytes);
    }

    // Split at the first non-digit, non-dot, non-whitespace character
    let split_pos = lower
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .ok_or_else(|| format!("invalid bandwidth value '{input}'"))?;

    let (num_part, unit_part) = lower.split_at(split_pos);
    let num: f64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid numeric part in bandwidth value '{input}'"))?;

    if num < 0.0 {
        return Ok(0);
    }

    let unit = unit_part.trim().trim_end_matches("/s");

    let bytes_per_sec = match unit {
        // Networking bitrates (decimal SI, divided by 8 for bytes)
        "k" | "kb" | "kbps" | "kbit" | "kbits" => (num * 1_000.0) / 8.0,
        "m" | "mb" | "mbps" | "mbit" | "mbits" => (num * 1_000_000.0) / 8.0,
        "g" | "gb" | "gbps" | "gbit" | "gbits" => (num * 1_000_000_000.0) / 8.0,
        "t" | "tb" | "tbps" | "tbit" | "tbits" => (num * 1_000_000_000_000.0) / 8.0,
        "bps" | "bit" | "bits" => num / 8.0,

        // Binary byte units
        "kib" | "kibps" => num * 1024.0,
        "mib" | "mibps" => num * 1024.0 * 1024.0,
        "gib" | "gibps" => num * 1024.0 * 1024.0 * 1024.0,
        "tib" | "tibps" => num * 1024.0 * 1024.0 * 1024.0 * 1024.0,

        // Explicit bytes
        "b" | "byte" | "bytes" => num,

        _ => return Err(format!("unknown bandwidth unit '{unit}' in '{input}'")),
    };

    Ok(bytes_per_sec.round() as u64)
}

/// Formats a byte-per-second rate into a human-readable network bitrate string.
///
/// For example:
/// - 0 -> "unlimited"
/// - 6,250,000 -> "50 Mbps"
/// - 125,000,000 -> "1 Gbps"
/// - 625,000,000 -> "5 Gbps"
pub fn format_bytes_as_bitrate(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        return "unlimited".to_string();
    }

    let bits = (bytes_per_sec as f64) * 8.0;

    if bits >= 1_000_000_000_000.0 {
        let tbps = bits / 1_000_000_000_000.0;
        format_rate(tbps, "Tbps")
    } else if bits >= 1_000_000_000.0 {
        let gbps = bits / 1_000_000_000.0;
        format_rate(gbps, "Gbps")
    } else if bits >= 1_000_000.0 {
        let mbps = bits / 1_000_000.0;
        format_rate(mbps, "Mbps")
    } else if bits >= 1_000.0 {
        let kbps = bits / 1_000.0;
        format_rate(kbps, "Kbps")
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

fn format_rate(val: f64, unit: &str) -> String {
    if (val.round() - val).abs() < 0.001 {
        format!("{:.0} {}", val.round(), unit)
    } else {
        format!("{:.1} {}", val, unit)
    }
}

/// Deserializer helper for serde supporting both integer bytes and pretty bitrate strings like "50m", "1g".
pub fn deserialize_bandwidth_limit<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BandwidthVisitor;

    impl<'de> serde::de::Visitor<'de> for BandwidthVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a bandwidth bitrate string like '50m', '1g', or integer bytes")
        }

        fn visit_u64<E>(self, value: u64) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            Ok(value)
        }

        fn visit_i64<E>(self, value: i64) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            if value < 0 {
                Ok(0)
            } else {
                Ok(value as u64)
            }
        }

        fn visit_f64<E>(self, value: f64) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            if value < 0.0 {
                Ok(0)
            } else {
                Ok(value.round() as u64)
            }
        }

        fn visit_str<E>(self, value: &str) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            parse_bandwidth_to_bytes(value).map_err(serde::de::Error::custom)
        }
    }

    deserializer.deserialize_any(BandwidthVisitor)
}

/// Deserializer helper for serde supporting optional bandwidth values (None, integer bytes, or pretty bitrate strings).
pub fn deserialize_opt_bandwidth_limit<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptBandwidthVisitor;

    impl<'de> serde::de::Visitor<'de> for OptBandwidthVisitor {
        type Value = Option<u64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter
                .write_str("optional bandwidth bitrate string like '50m', '1g', or integer bytes")
        }

        fn visit_none<E>(self) -> Result<Option<u64>, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Option<u64>, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Option<u64>, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserialize_bandwidth_limit(deserializer).map(Some)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Option<u64>, E>
        where
            E: serde::de::Error,
        {
            Ok(Some(value))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Option<u64>, E>
        where
            E: serde::de::Error,
        {
            if value < 0 {
                Ok(Some(0))
            } else {
                Ok(Some(value as u64))
            }
        }

        fn visit_f64<E>(self, value: f64) -> Result<Option<u64>, E>
        where
            E: serde::de::Error,
        {
            if value < 0.0 {
                Ok(Some(0))
            } else {
                Ok(Some(value.round() as u64))
            }
        }

        fn visit_str<E>(self, value: &str) -> Result<Option<u64>, E>
        where
            E: serde::de::Error,
        {
            parse_bandwidth_to_bytes(value)
                .map(Some)
                .map_err(serde::de::Error::custom)
        }
    }

    deserializer.deserialize_option(OptBandwidthVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpApiConfig {
    pub enabled: bool,
    pub listen_addr: SocketAddr,
    pub cors_enabled: bool,
    pub auth_token: Option<String>,
    pub allowed_hosts: Vec<String>,
    /// Explicit reverse-proxy IPs whose `X-Forwarded-For` header is trusted for client rate limiting.
    pub trusted_proxies: Vec<std::net::IpAddr>,
}

impl Default for HttpApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                8080,
            ),
            cors_enabled: true,
            auth_token: None,
            allowed_hosts: Vec::new(),
            trusted_proxies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub path: String,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/metrics".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebConfig {
    pub enabled: bool,
    pub listen_addr: Option<SocketAddr>,
    pub port: Option<u16>,
    pub web_root: Option<PathBuf>,
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    pub prefer_private_safe_defaults: bool,
    pub mask_passkeys_in_logs: bool,
    pub disable_dht_globally: bool,
    /// "Tinfoil hat" mode: suppresses every log line except daemon startup, each listener
    /// coming up (or failing to), and shutdown — no torrent names, hashes, peer addresses,
    /// tracker announces, transfer stats, or errors that mention any of those, regardless of
    /// `[logging].level` or `RUST_LOG` (both are ignored while this is on). See
    /// `docs/PARANOID_MODE.md`. Off by default — this is a deliberate, restart-required opt-in,
    /// not a general log-noise reducer (use `[logging].level` for that).
    pub paranoid_mode: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            prefer_private_safe_defaults: true,
            mask_passkeys_in_logs: true,
            disable_dht_globally: false,
            paranoid_mode: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LifecycleConfig {
    pub staging_dir: Option<PathBuf>,
    pub auto_hardlink: bool,
    pub wal_path: Option<PathBuf>,
    pub post_script: Option<PathBuf>,
    pub copy_script: Option<PathBuf>,
    pub script_timeout_secs: u64,
    pub start_added_torrents: bool,
    pub trash_original_torrent_files: bool,
    pub instructions: InstructionsWebhookConfig,
}

impl Default for LifecycleConfig {
    fn default() -> Self {
        Self {
            staging_dir: None,
            auto_hardlink: false,
            wal_path: None,
            post_script: None,
            copy_script: None,
            script_timeout_secs: 300,
            start_added_torrents: true,
            trash_original_torrent_files: false,
            instructions: InstructionsWebhookConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InstructionsWebhookConfig {
    pub enabled: bool,
    pub url: Option<String>,
    pub token: Option<String>,
    pub node_name: String,
    pub timeout_secs: u64,
    pub fallback_dir: Option<PathBuf>,
}

impl Default for InstructionsWebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            token: None,
            node_name: "synapse".to_string(),
            timeout_secs: 10,
            fallback_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub listen_port: u16,
    pub bind_interfaces: Vec<String>,
    pub enable_ipv6: bool,
    pub enable_dht: bool,
    /// BEP 43: Run DHT in read-only mode (adds ro=1 to queries, does not answer queries).
    pub dht_read_only: bool,
    pub enable_pex: bool,
    pub enable_lsd: bool,
    /// BEP 26: advertise and discover peers on the LAN with multicast DNS.
    pub enable_zeroconf: bool,
    /// The address to tell trackers we are reachable at (VPN, NAT or a reverse-proxy setup where
    /// the tracker would otherwise see the wrong one). Empty means let the tracker decide.
    pub announce_ip: Option<std::net::IpAddr>,
    /// Enable BEP 29 Micro Transport Protocol (uTP) and LEDBAT congestion control.
    pub enable_utp: bool,
    /// Peer-wire encryption preference: "plaintext_only", "prefer_encrypted", or "forced_encrypted".
    pub encryption: String,
    pub max_peers_per_torrent: usize,
    pub max_global_peers: usize,
    /// Inline CIDR ranges (e.g. `"10.0.0.0/8"`, `"fc00::/7"`) to block, checked before
    /// any protocol negotiation on both inbound accepts and outbound dials.
    pub blocked_ip_ranges: Vec<String>,
    /// Optional path to an `ipfilter.dat`-style blocklist file (eMule/PeerGuardian range
    /// format or plain CIDR, one rule per line), merged with `blocked_ip_ranges` at startup.
    pub ip_filter_file: Option<String>,
    /// Allow web seed (`url-list`) URLs that resolve to loopback/private addresses. Off by
    /// default: web seed URLs come from the torrent, and a hostile torrent must not be able
    /// to make the daemon issue requests to services on its own network. Enable it only if
    /// you host web seed mirrors on your LAN.
    pub allow_local_web_seeds: bool,
    /// Also announce public (non-private) torrents to a built-in list of well-known public
    /// trackers, in addition to the ones the torrent lists. Off by default because it reveals
    /// every public torrent's info hash to third-party trackers you did not choose.
    pub enable_fallback_trackers: bool,
    /// Enable automatic port forwarding on the gateway via PCP, NAT-PMP and UPnP-IGD.
    pub enable_nat: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_port: 54345,
            bind_interfaces: Vec::new(),
            enable_ipv6: true,
            enable_dht: true,
            dht_read_only: false,
            enable_pex: true,
            enable_lsd: true,
            enable_zeroconf: false,
            announce_ip: None,
            enable_utp: true,
            encryption: "prefer_encrypted".to_string(),
            max_peers_per_torrent: 80,
            max_global_peers: 2000,
            blocked_ip_ranges: Vec::new(),
            ip_filter_file: None,
            allow_local_web_seeds: false,
            enable_fallback_trackers: false,
            enable_nat: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    pub enabled: bool,
    pub failure_threshold: u32,
    pub initial_backoff_seconds: u64,
    pub max_backoff_seconds: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 3,
            initial_backoff_seconds: 30,
            max_backoff_seconds: 600,
        }
    }
}

/// Serve the gRPC control plane and the HTTP side (REST API, web UI, Swagger UI, metrics) over
/// TLS. Setting `cert_file` and `key_file` turns it on for both; `grpc` / `http` can leave one
/// of them on plain text (e.g. behind a TLS proxy). Changing it needs a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// PEM certificate chain, server certificate first.
    pub cert_file: Option<PathBuf>,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1) for that certificate.
    pub key_file: Option<PathBuf>,
    /// Use TLS on the gRPC control plane. Default: true (when a certificate is set).
    pub grpc: bool,
    /// Use TLS on the HTTP server. Default: true (when a certificate is set).
    pub http: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_file: None,
            key_file: None,
            grpc: true,
            http: true,
        }
    }
}

impl TlsConfig {
    /// The certificate and key, when TLS is configured.
    pub fn files(&self) -> Option<(&Path, &Path)> {
        Some((self.cert_file.as_deref()?, self.key_file.as_deref()?))
    }

    /// Whether the gRPC control plane is served over TLS.
    pub fn grpc_enabled(&self) -> bool {
        self.grpc && self.files().is_some()
    }

    /// Whether the HTTP server is served over TLS.
    pub fn http_enabled(&self) -> bool {
        self.http && self.files().is_some()
    }
}

/// An outbound proxy for peer and HTTP traffic.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// `none`, `socks5` or `http` (HTTP CONNECT).
    #[serde(rename = "type")]
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Open peer connections through the proxy (turns uTP off, since uTP is UDP).
    pub proxy_peer_connections: bool,
    /// Send tracker, web seed, RSS, search and update HTTP requests through the proxy (UDP
    /// trackers are then not used).
    pub proxy_tracker_connections: bool,
    /// Let the proxy resolve host names, so no DNS lookup leaves this host (SOCKS5h).
    pub proxy_hostnames: bool,
    /// Anonymous mode: no DHT, LSD, zeroconf, uTP, port mapping or listening sockets, so nothing
    /// can bypass the proxy.
    pub force_proxy: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            kind: "none".into(),
            host: String::new(),
            port: 1080,
            username: None,
            password: None,
            proxy_peer_connections: true,
            proxy_tracker_connections: true,
            proxy_hostnames: true,
            force_proxy: false,
        }
    }
}

/// BEP 39 torrent updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdatesConfig {
    /// Periodically ask the `update-url` of torrents that have one.
    pub enabled: bool,
    pub check_interval_secs: u64,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            check_interval_secs: 86_400,
        }
    }
}

/// BEP 18 search engines.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchConfig {
    /// `.btsearch` descriptions, as file paths or http(s) URLs.
    pub engines: Vec<String>,
}

/// BEP 35 signed torrents.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SigningConfig {
    /// Directory of trusted signer certificates (`*.pem`, `*.crt`, `*.der`, `*.cer`) and RSA
    /// public keys (`*.pub`). The file name (without extension) is the signer's name.
    pub trusted_signers_dir: Option<PathBuf>,
    /// Refuse to add any torrent that is not validly signed by a trusted signer.
    pub require_trusted_signature: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RssConfig {
    pub enabled: bool,
    pub poll_interval_secs: u64,
    pub feeds: Vec<RssFeedConfig>,
}

impl Default for RssConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_interval_secs: 900,
            feeds: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RssFeedConfig {
    pub url: String,
    pub name: Option<String>,
    pub auto_download: bool,
    pub filter: Option<String>,
}

impl Default for RssFeedConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            name: None,
            auto_download: true,
            filter: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RpcConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub auth_token: Option<String>,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "127.0.0.1:50051".to_string(),
            auth_token: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_filter(&self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
    Compact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: LogLevel,
    pub format: LogFormat,
    pub file: Option<PathBuf>,
    pub syslog_addr: Option<SocketAddr>,
    pub syslog_tcp: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Pretty,
            file: None,
            syslog_addr: None,
            syslog_tcp: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskConfig {
    pub root_dir: Option<PathBuf>,
    pub session_dir: PathBuf,
    pub download_dir: PathBuf,
    pub incomplete_dir: Option<PathBuf>,
    pub incomplete_dir_enabled: bool,
    pub watch_dir: Option<PathBuf>,
    pub max_open_files: usize,
}

impl Default for DiskConfig {
    fn default() -> Self {
        DiskConfig {
            root_dir: None,
            session_dir: default_session_dir(),
            download_dir: PathBuf::from("."),
            incomplete_dir: None,
            incomplete_dir_enabled: false,
            watch_dir: None,
            max_open_files: 500,
        }
    }
}

fn default_session_dir() -> PathBuf {
    directories::ProjectDirs::from("", "", "synapse")
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".synapse"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlLexState {
    Outside,
    InDoubleQuote { escaped: bool },
    InSingleQuote,
    InComment,
}

fn parse_top_level_string_literal(val: &str) -> Option<String> {
    let val = val.trim();
    if let Some(rest) = val.strip_prefix('"') {
        let mut unescaped = String::new();
        let mut esc = false;
        let mut end_idx = None;
        for (idx, ch) in rest.char_indices() {
            if esc {
                match ch {
                    '\\' => unescaped.push('\\'),
                    '"' => unescaped.push('"'),
                    't' => unescaped.push('\t'),
                    'n' => unescaped.push('\n'),
                    'r' => unescaped.push('\r'),
                    other => {
                        unescaped.push('\\');
                        unescaped.push(other);
                    }
                }
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                end_idx = Some(idx);
                break;
            } else {
                unescaped.push(ch);
            }
        }
        if let Some(end) = end_idx {
            let trailing = rest[end + 1..].trim();
            if trailing.is_empty() || trailing.starts_with('#') {
                return Some(unescaped);
            }
        }
        None
    } else if let Some(rest) = val.strip_prefix('\'') {
        let end = rest.find('\'')?;
        let trailing = rest[end + 1..].trim();
        if trailing.is_empty() || trailing.starts_with('#') {
            return Some(rest[..end].to_string());
        }
        None
    } else {
        None
    }
}

fn sanitize_expanded_var(resolved: &str, state: TomlLexState) -> String {
    let mut out = String::with_capacity(resolved.len());
    for ch in resolved.chars() {
        if matches!(ch, '\n' | '\r' | '\0') || ch.is_control() {
            continue;
        }
        match state {
            TomlLexState::InDoubleQuote { .. } => match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                other => out.push(other),
            },
            TomlLexState::InSingleQuote => {
                if ch != '\'' {
                    out.push(ch);
                }
            }
            TomlLexState::Outside => {
                if !matches!(ch, '"' | '\'' | '\\' | '#') {
                    out.push(ch);
                }
            }
            TomlLexState::InComment => {}
        }
    }
    out
}

/// Expands top-level template variables and environment variables of the form `${VAR}` or `${VAR:-default}`.
pub fn expand_vars(raw: &str) -> String {
    use std::collections::HashMap;
    let mut local_vars: HashMap<String, String> = HashMap::new();

    // Parse top-level key = "value" assignments before any [table] header
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            break; // First table reached
        }
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if let Some(unquoted) = parse_top_level_string_literal(v) {
                local_vars.insert(key.to_string(), unquoted);
            }
        }
    }

    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut state = TomlLexState::Outside;

    while i < raw.len() {
        if state != TomlLexState::InComment
            && !matches!(state, TomlLexState::InDoubleQuote { escaped: true })
            && raw[i..].starts_with("${")
        {
            let rest = &raw[i + 2..];
            let line_len = rest.find('\n').unwrap_or(rest.len());
            if let Some(rel_end) = rest[..line_len].find('}') {
                let end = i + 2 + rel_end;
                let content = &raw[i + 2..end];
                let (var_name, default_val) = match content.split_once(":-") {
                    Some((k, d)) => (k.trim(), Some(d.trim())),
                    None => (content.trim(), None),
                };

                let resolved = local_vars
                    .get(var_name)
                    .cloned()
                    .or_else(|| std::env::var(var_name).ok())
                    .or_else(|| default_val.map(|d| d.to_string()))
                    .unwrap_or_default();

                out.push_str(&sanitize_expanded_var(&resolved, state));
                i = end + 1;
                continue;
            }
        }

        let Some(ch) = raw[i..].chars().next() else {
            break;
        };
        state = match state {
            TomlLexState::InComment => {
                if ch == '\n' {
                    TomlLexState::Outside
                } else {
                    TomlLexState::InComment
                }
            }
            TomlLexState::InDoubleQuote { escaped: true } => {
                TomlLexState::InDoubleQuote { escaped: false }
            }
            TomlLexState::InDoubleQuote { escaped: false } => match ch {
                '\\' => TomlLexState::InDoubleQuote { escaped: true },
                '"' => TomlLexState::Outside,
                _ => TomlLexState::InDoubleQuote { escaped: false },
            },
            TomlLexState::InSingleQuote => {
                if ch == '\'' {
                    TomlLexState::Outside
                } else {
                    TomlLexState::InSingleQuote
                }
            }
            TomlLexState::Outside => match ch {
                '"' => TomlLexState::InDoubleQuote { escaped: false },
                '\'' => TomlLexState::InSingleQuote,
                '#' => TomlLexState::InComment,
                _ => TomlLexState::Outside,
            },
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

impl Config {
    /// Loads config from `path` if given, else the platform config directory's
    /// `synapse.toml`, else built-in defaults. Overlaid with environment variables.
    pub fn load(path: Option<&Path>) -> Result<Config, ConfigError> {
        let candidate = match path {
            Some(p) => Some(p.to_path_buf()),
            None => {
                if let Ok(env_path) = std::env::var("SYNAPSE_CONFIG") {
                    Some(PathBuf::from(env_path))
                } else if Path::new("synapse.toml").exists() {
                    Some(PathBuf::from("synapse.toml"))
                } else {
                    directories::ProjectDirs::from("", "", "synapse")
                        .map(|d| d.config_dir().join("synapse.toml"))
                }
            }
        };

        let mut cfg = if let Some(candidate) = candidate {
            match fs::read_to_string(&candidate) {
                Ok(data) => {
                    let expanded = expand_vars(&data);
                    toml::from_str(&expanded).map_err(|source| ConfigError::Parse {
                        path: candidate,
                        source,
                    })?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.is_none() => {
                    Config::default()
                }
                Err(source) => {
                    return Err(ConfigError::Io {
                        path: candidate,
                        source,
                    })
                }
            }
        } else {
            Config::default()
        };

        cfg.apply_env_overrides();
        cfg.normalize();
        cfg.resolve_paths();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Normalizes `auth_token` fields so empty or whitespace-only strings are treated as `None`.
    pub fn normalize(&mut self) {
        self.rpc.auth_token = self
            .rpc
            .auth_token
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.http_api.auth_token = self
            .http_api
            .auth_token
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.web.auth_token = self
            .web
            .auth_token
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }

    /// Validates configuration invariants (encryption mode, non-empty auth tokens).
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_config(self)
    }

    /// Resolves relative disk paths against `[disk].root_dir` if configured.
    pub fn resolve_paths(&mut self) {
        if let Some(ref root) = self.disk.root_dir.clone() {
            if self.disk.download_dir == Path::new(".") {
                self.disk.download_dir = root.join("downloads");
            } else if self.disk.download_dir.is_relative() {
                self.disk.download_dir = root.join(&self.disk.download_dir);
            }

            if self.disk.session_dir.is_relative() {
                self.disk.session_dir = root.join(&self.disk.session_dir);
            }

            if let Some(ref inc) = self.disk.incomplete_dir {
                if inc.is_relative() {
                    self.disk.incomplete_dir = Some(root.join(inc));
                }
            }

            if let Some(ref watch) = self.disk.watch_dir {
                if watch.is_relative() {
                    self.disk.watch_dir = Some(root.join(watch));
                }
            }
        }
    }

    /// Overlays settings from `SYNAPSE_*` environment variables onto this configuration.
    pub fn apply_env_overrides(&mut self) {
        // Disk
        if let Ok(val) =
            std::env::var("SYNAPSE_ROOT_DIR").or_else(|_| std::env::var("SYNAPSE_DATA_DIR"))
        {
            self.disk.root_dir = Some(PathBuf::from(val));
        }
        if let Ok(val) = std::env::var("SYNAPSE_DOWNLOAD_DIR") {
            self.disk.download_dir = PathBuf::from(val);
        }
        if let Ok(val) = std::env::var("SYNAPSE_SESSION_DIR") {
            self.disk.session_dir = PathBuf::from(val);
        }
        if let Ok(val) = std::env::var("SYNAPSE_INCOMPLETE_DIR") {
            self.disk.incomplete_dir = Some(PathBuf::from(val));
        }
        if let Ok(val) = std::env::var("SYNAPSE_INCOMPLETE_DIR_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.disk.incomplete_dir_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_WATCH_DIR") {
            self.disk.watch_dir = Some(PathBuf::from(val));
        }
        if let Ok(val) = std::env::var("SYNAPSE_MAX_OPEN_FILES") {
            if let Ok(n) = val.parse::<usize>() {
                self.disk.max_open_files = n;
            }
        }

        // Network
        if let Ok(val) =
            std::env::var("SYNAPSE_PEER_PORT").or_else(|_| std::env::var("SYNAPSE_LISTEN_PORT"))
        {
            if let Ok(port) = val.parse::<u16>() {
                self.network.listen_port = port;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ENABLE_IPV6") {
            if let Ok(b) = val.parse::<bool>() {
                self.network.enable_ipv6 = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ENABLE_DHT") {
            if let Ok(b) = val.parse::<bool>() {
                self.network.enable_dht = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_DHT_READ_ONLY") {
            if let Ok(b) = val.parse::<bool>() {
                self.network.dht_read_only = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ENABLE_PEX") {
            if let Ok(b) = val.parse::<bool>() {
                self.network.enable_pex = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ANNOUNCE_IP") {
            self.network.announce_ip = val.trim().parse().ok();
        }
        if let Ok(val) = std::env::var("SYNAPSE_ENABLE_ZEROCONF") {
            if let Ok(b) = val.parse::<bool>() {
                self.network.enable_zeroconf = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ENABLE_LSD") {
            if let Ok(b) = val.parse::<bool>() {
                self.network.enable_lsd = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ENCRYPTION") {
            self.network.encryption = val;
        }
        if let Ok(val) = std::env::var("SYNAPSE_MAX_PEERS_PER_TORRENT") {
            if let Ok(n) = val.parse::<usize>() {
                self.network.max_peers_per_torrent = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_MAX_GLOBAL_PEERS") {
            if let Ok(n) = val.parse::<usize>() {
                self.network.max_global_peers = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_RSS_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.rss.enabled = b;
            }
        }

        // RPC & HTTP
        if let Ok(val) = std::env::var("SYNAPSE_RPC_LISTEN_ADDR") {
            self.rpc.listen_addr = val;
        }
        if let Ok(val) = std::env::var("SYNAPSE_AUTH_TOKEN") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.rpc.auth_token = Some(trimmed.to_string());
                self.http_api.auth_token = Some(trimmed.to_string());
                self.web.auth_token = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_RPC_AUTH_TOKEN") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.rpc.auth_token = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_HTTP_AUTH_TOKEN") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.http_api.auth_token = Some(trimmed.to_string());
                self.web.auth_token = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_WEB_AUTH_TOKEN") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                self.web.auth_token = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_HTTP_ENABLED")
            .or_else(|_| std::env::var("SYNAPSE_HTTP_API_ENABLED"))
        {
            if let Ok(b) = val.parse::<bool>() {
                self.http_api.enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_HTTP_LISTEN_ADDR") {
            if let Ok(addr) = val.parse::<SocketAddr>() {
                self.http_api.listen_addr = addr;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_WEB_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.web.enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_WEB_LISTEN_ADDR") {
            if let Ok(addr) = val.parse::<SocketAddr>() {
                self.web.listen_addr = Some(addr);
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_WEB_PORT") {
            if let Ok(p) = val.parse::<u16>() {
                self.web.port = Some(p);
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_WEB_ROOT") {
            self.web.web_root = Some(PathBuf::from(val));
        }
        if let Ok(val) = std::env::var("SYNAPSE_TLS_CERT_FILE") {
            self.tls.cert_file = Some(PathBuf::from(val)).filter(|p| !p.as_os_str().is_empty());
        }
        if let Ok(val) = std::env::var("SYNAPSE_TLS_KEY_FILE") {
            self.tls.key_file = Some(PathBuf::from(val)).filter(|p| !p.as_os_str().is_empty());
        }

        // Circuit Breaker
        if let Ok(val) = std::env::var("SYNAPSE_CIRCUIT_BREAKER_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.circuit_breaker.enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_CIRCUIT_BREAKER_FAILURE_THRESHOLD") {
            if let Ok(n) = val.parse::<u32>() {
                self.circuit_breaker.failure_threshold = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_CIRCUIT_BREAKER_INITIAL_BACKOFF_SECS") {
            if let Ok(n) = val.parse::<u64>() {
                self.circuit_breaker.initial_backoff_seconds = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_CIRCUIT_BREAKER_MAX_BACKOFF_SECS") {
            if let Ok(n) = val.parse::<u64>() {
                self.circuit_breaker.max_backoff_seconds = n;
            }
        }

        // Bandwidth
        if let Ok(val) = std::env::var("SYNAPSE_DOWNLOAD_LIMIT_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.bandwidth.download_limit_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_DOWNLOAD_LIMIT") {
            if let Ok(n) = parse_bandwidth_to_bytes(&val) {
                self.bandwidth.download_limit_bytes = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_UPLOAD_LIMIT_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.bandwidth.upload_limit_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_UPLOAD_LIMIT") {
            if let Ok(n) = parse_bandwidth_to_bytes(&val) {
                self.bandwidth.upload_limit_bytes = n;
            }
        }

        // Turtle Mode (Alt Speed)
        if let Ok(val) = std::env::var("SYNAPSE_ALT_SPEED_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.bandwidth.alt_speed.enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ALT_SPEED_DOWN") {
            if let Ok(n) = parse_bandwidth_to_bytes(&val) {
                self.bandwidth.alt_speed.download_limit_bytes = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ALT_SPEED_UP") {
            if let Ok(n) = parse_bandwidth_to_bytes(&val) {
                self.bandwidth.alt_speed.upload_limit_bytes = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ALT_SPEED_TIME_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.bandwidth.alt_speed.time_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ALT_SPEED_TIME_BEGIN") {
            if let Ok(n) = val.parse::<u32>() {
                self.bandwidth.alt_speed.time_begin_minutes = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_ALT_SPEED_TIME_END") {
            if let Ok(n) = val.parse::<u32>() {
                self.bandwidth.alt_speed.time_end_minutes = n;
            }
        }

        // Queue
        if let Ok(val) = std::env::var("SYNAPSE_DOWNLOAD_QUEUE_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.queue.download_queue_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_DOWNLOAD_QUEUE_SIZE")
            .or_else(|_| std::env::var("SYNAPSE_MAX_ACTIVE_DOWNLOADS"))
        {
            if let Ok(n) = val.parse::<usize>() {
                self.queue.download_queue_size = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_SEED_QUEUE_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.queue.seed_queue_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_SEED_QUEUE_SIZE")
            .or_else(|_| std::env::var("SYNAPSE_MAX_ACTIVE_SEEDS"))
        {
            if let Ok(n) = val.parse::<usize>() {
                self.queue.seed_queue_size = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_MAX_ACTIVE_TORRENTS") {
            if let Ok(n) = val.parse::<usize>() {
                self.queue.max_active_torrents = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_QUEUE_STALLED_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.queue.queue_stalled_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_QUEUE_STALLED_MINUTES") {
            if let Ok(n) = val.parse::<u32>() {
                self.queue.queue_stalled_minutes = n;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_SEED_RATIO_LIMITED") {
            if let Ok(b) = val.parse::<bool>() {
                self.queue.seed_ratio_limited = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_SEED_RATIO_LIMIT") {
            if let Ok(n) = val.parse::<f64>() {
                self.queue.seed_ratio_limit = Some(n);
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_IDLE_SEEDING_LIMIT_ENABLED") {
            if let Ok(b) = val.parse::<bool>() {
                self.queue.idle_seeding_limit_enabled = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_IDLE_SEEDING_LIMIT_MINUTES") {
            if let Ok(n) = val.parse::<u32>() {
                self.queue.idle_seeding_limit_minutes = Some(n);
            }
        }

        // Privacy
        if let Ok(val) = std::env::var("SYNAPSE_MASK_PASSKEYS") {
            if let Ok(b) = val.parse::<bool>() {
                self.privacy.mask_passkeys_in_logs = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_DISABLE_DHT_GLOBALLY") {
            if let Ok(b) = val.parse::<bool>() {
                self.privacy.disable_dht_globally = b;
            }
        }
        if let Ok(val) = std::env::var("SYNAPSE_PARANOID_MODE") {
            if let Ok(b) = val.parse::<bool>() {
                self.privacy.paranoid_mode = b;
            }
        }
    }
}

/// Validates a [`Config`] instance against allowed encryption modes and non-empty auth tokens.
pub fn validate_config(config: &Config) -> Result<(), ConfigError> {
    let enc = config.network.encryption.trim().to_ascii_lowercase();
    match enc.as_str() {
        "prefer_encrypted" | "require_encrypted" | "disable_encryption" | "forced" | "prefer"
        | "disabled" | "plaintext" | "none" | "required" | "strict" | "preferred"
        | "forced_encrypted" | "plaintext_only" | "tolerated" => {}
        other => {
            return Err(ConfigError::Validation(format!(
                "invalid network.encryption mode: {other:?}"
            )));
        }
    }

    for (field, token) in [
        ("rpc.auth_token", &config.rpc.auth_token),
        ("http_api.auth_token", &config.http_api.auth_token),
        ("web.auth_token", &config.web.auth_token),
    ] {
        if let Some(ref t) = token {
            if t.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "{field} must not be empty or whitespace-only"
                )));
            }
        }
    }

    if config.rpc.enabled && config.rpc.listen_addr.parse::<SocketAddr>().is_err() {
        return Err(ConfigError::Validation(format!(
            "invalid rpc.listen_addr: {:?}",
            config.rpc.listen_addr
        )));
    }
    if config.tls.cert_file.is_some() != config.tls.key_file.is_some() {
        return Err(ConfigError::Validation(
            "tls.cert_file and tls.key_file must be set together".to_string(),
        ));
    }
    if config.disk.max_open_files == 0 {
        return Err(ConfigError::Validation(
            "disk.max_open_files must be greater than 0".to_string(),
        ));
    }
    if config.network.max_peers_per_torrent == 0 || config.network.max_global_peers == 0 {
        return Err(ConfigError::Validation(
            "network.max_peers_per_torrent and network.max_global_peers must be greater than 0"
                .to_string(),
        ));
    }
    if config.bandwidth.alt_speed.time_begin_minutes >= 1440
        || config.bandwidth.alt_speed.time_end_minutes >= 1440
        || config.bandwidth.alt_speed.time_days > 127
    {
        return Err(ConfigError::Validation(
            "bandwidth.alt_speed schedule minutes must be < 1440 and time_days <= 127".to_string(),
        ));
    }
    if config
        .queue
        .seed_ratio_limit
        .is_some_and(|r| !r.is_finite() || r < 0.0)
    {
        return Err(ConfigError::Validation(
            "queue.seed_ratio_limit must be finite and non-negative".to_string(),
        ));
    }
    if config.circuit_breaker.enabled {
        if config.circuit_breaker.failure_threshold == 0 {
            return Err(ConfigError::Validation(
                "circuit_breaker.failure_threshold must be greater than 0".to_string(),
            ));
        }
        if config.circuit_breaker.max_backoff_seconds > 0
            && config.circuit_breaker.initial_backoff_seconds
                > config.circuit_breaker.max_backoff_seconds
        {
            return Err(ConfigError::Validation(
                "circuit_breaker.initial_backoff_seconds must not exceed max_backoff_seconds"
                    .to_string(),
            ));
        }
    }
    let proxy_kind = config.proxy.kind.trim().to_ascii_lowercase();
    match proxy_kind.as_str() {
        "" | "none" => {}
        "socks5" | "http" => {
            if config.proxy.host.trim().is_empty() || config.proxy.port == 0 {
                return Err(ConfigError::Validation(
                    "proxy.host and non-zero proxy.port are required when proxy.type is socks5 or http"
                        .to_string(),
                ));
            }
        }
        other => {
            return Err(ConfigError::Validation(format!(
                "invalid proxy.type: {other:?}"
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // `Config::load` unconditionally calls `apply_env_overrides`, which reads process-global
    // `SYNAPSE_*` env vars — and `cargo test` runs tests in this module in parallel by default.
    // Any test that sets/removes those env vars (test_env_overrides) can race with any other
    // test that calls `Config::load` while they're set, silently overriding TOML-configured
    // values with leaked env vars from a concurrently-running test. Every test in this module
    // that either mutates `SYNAPSE_*` env vars or calls `Config::load`/`Config::default` +
    // `apply_env_overrides` holds this lock for its duration to serialize against that race.
    static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn missing_default_config_falls_back_to_defaults() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = Config::load(None);
        assert!(cfg.is_ok());
    }

    #[test]
    fn explicit_missing_path_is_an_error() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let err = Config::load(Some(Path::new("/nonexistent/does-not-exist.toml")));
        assert!(matches!(err, Err(ConfigError::Io { .. })));
    }

    #[test]
    fn parses_a_real_config_file() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synapse.toml");
        fs::write(
            &path,
            r#"
            log_level = "debug"

            [disk]
            session_dir = "/tmp/synapse-session"
            download_dir = "/tmp/synapse-downloads"
            incomplete_dir = "/tmp/synapse-incomplete"
            incomplete_dir_enabled = true
            max_open_files = 100

            [queue]
            download_queue_size = 8
            seed_queue_size = 15
            queue_stalled_minutes = 2

            [bandwidth]
            download_limit_bytes = 10485760
            download_limit_enabled = true

            [bandwidth.alt_speed]
            enabled = true
            download_limit_bytes = 524288
            "#,
        )
        .unwrap();

        let cfg = Config::load(Some(&path)).unwrap();
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.disk.max_open_files, 100);
        assert_eq!(
            cfg.disk.download_dir,
            PathBuf::from("/tmp/synapse-downloads")
        );
        assert_eq!(
            cfg.disk.incomplete_dir,
            Some(PathBuf::from("/tmp/synapse-incomplete"))
        );
        assert!(cfg.disk.incomplete_dir_enabled);
        assert_eq!(cfg.queue.download_queue_size, 8);
        assert_eq!(cfg.queue.seed_queue_size, 15);
        assert_eq!(cfg.queue.queue_stalled_minutes, 2);
        assert!(cfg.bandwidth.download_limit_enabled);
        assert_eq!(cfg.bandwidth.download_limit_bytes, 10485760);
        assert!(cfg.bandwidth.alt_speed.enabled);
        assert_eq!(cfg.bandwidth.alt_speed.download_limit_bytes, 524288);
    }

    #[test]
    fn test_env_overrides() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = Config::default();
        std::env::set_var("SYNAPSE_PEER_PORT", "59999");
        std::env::set_var("SYNAPSE_DOWNLOAD_QUEUE_SIZE", "12");
        std::env::set_var("SYNAPSE_ALT_SPEED_ENABLED", "true");
        std::env::set_var("SYNAPSE_ALT_SPEED_DOWN", "250000");

        cfg.apply_env_overrides();

        assert_eq!(cfg.network.listen_port, 59999);
        assert_eq!(cfg.queue.download_queue_size, 12);
        assert!(cfg.bandwidth.alt_speed.enabled);
        assert_eq!(cfg.bandwidth.alt_speed.download_limit_bytes, 250000);

        std::env::remove_var("SYNAPSE_PEER_PORT");
        std::env::remove_var("SYNAPSE_DOWNLOAD_QUEUE_SIZE");
        std::env::remove_var("SYNAPSE_ALT_SPEED_ENABLED");
        std::env::remove_var("SYNAPSE_ALT_SPEED_DOWN");
    }

    #[test]
    fn paranoid_mode_is_off_by_default_and_settable_via_env() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!Config::default().privacy.paranoid_mode);

        let mut cfg = Config::default();
        std::env::set_var("SYNAPSE_PARANOID_MODE", "true");
        cfg.apply_env_overrides();
        assert!(cfg.privacy.paranoid_mode);
        std::env::remove_var("SYNAPSE_PARANOID_MODE");
    }

    #[test]
    fn malformed_config_file_is_a_hard_error() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synapse.toml");
        fs::write(&path, "this is not valid toml {{{").unwrap();

        let err = Config::load(Some(&path));
        assert!(matches!(err, Err(ConfigError::Parse { .. })));
    }

    #[test]
    fn test_variable_interpolation_and_root_dir() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synapse.toml");
        fs::write(
            &path,
            r#"
            data_root = "/mnt/shared/media"

            [disk]
            root_dir = "${data_root}"
            download_dir = "downloads"
            incomplete_dir = "incomplete"
            incomplete_dir_enabled = true
            watch_dir = "${data_root}/watch"
            session_dir = "session"
            "#,
        )
        .unwrap();

        let cfg = Config::load(Some(&path)).unwrap();
        assert_eq!(cfg.disk.root_dir, Some(PathBuf::from("/mnt/shared/media")));
        assert_eq!(
            cfg.disk.download_dir,
            PathBuf::from("/mnt/shared/media/downloads")
        );
        assert_eq!(
            cfg.disk.incomplete_dir,
            Some(PathBuf::from("/mnt/shared/media/incomplete"))
        );
        assert_eq!(
            cfg.disk.watch_dir,
            Some(PathBuf::from("/mnt/shared/media/watch"))
        );
        assert_eq!(
            cfg.disk.session_dir,
            PathBuf::from("/mnt/shared/media/session")
        );
    }

    #[test]
    fn test_parse_bandwidth_to_bytes() {
        // User requested examples: 50m, 1000m, 1g, 5g
        assert_eq!(parse_bandwidth_to_bytes("50m").unwrap(), 6_250_000);
        assert_eq!(parse_bandwidth_to_bytes("1000m").unwrap(), 125_000_000);
        assert_eq!(parse_bandwidth_to_bytes("1g").unwrap(), 125_000_000);
        assert_eq!(parse_bandwidth_to_bytes("5g").unwrap(), 625_000_000);

        // Case insensitivity and whitespace
        assert_eq!(parse_bandwidth_to_bytes("50M").unwrap(), 6_250_000);
        assert_eq!(parse_bandwidth_to_bytes("  1G  ").unwrap(), 125_000_000);
        assert_eq!(parse_bandwidth_to_bytes("50 mbps").unwrap(), 6_250_000);
        assert_eq!(
            parse_bandwidth_to_bytes("1000 mbit/s").unwrap(),
            125_000_000
        );
        assert_eq!(parse_bandwidth_to_bytes("100k").unwrap(), 12_500);

        // Floats
        assert_eq!(parse_bandwidth_to_bytes("2.5g").unwrap(), 312_500_000);
        assert_eq!(parse_bandwidth_to_bytes("0.5m").unwrap(), 62_500);

        // Raw bytes backwards compatibility
        assert_eq!(parse_bandwidth_to_bytes("10485760").unwrap(), 10_485_760);

        // Unlimited / 0
        assert_eq!(parse_bandwidth_to_bytes("0").unwrap(), 0);
        assert_eq!(parse_bandwidth_to_bytes("unlimited").unwrap(), 0);
        assert_eq!(parse_bandwidth_to_bytes("off").unwrap(), 0);
    }

    #[test]
    fn test_format_bytes_as_bitrate() {
        assert_eq!(format_bytes_as_bitrate(0), "unlimited");
        assert_eq!(format_bytes_as_bitrate(6_250_000), "50 Mbps");
        assert_eq!(format_bytes_as_bitrate(125_000_000), "1 Gbps");
        assert_eq!(format_bytes_as_bitrate(625_000_000), "5 Gbps");
        assert_eq!(format_bytes_as_bitrate(312_500_000), "2.5 Gbps");
        assert_eq!(format_bytes_as_bitrate(12_500), "100 Kbps");
    }

    #[test]
    fn test_bandwidth_toml_parsing() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synapse.toml");
        fs::write(
            &path,
            r#"
            [bandwidth]
            download_limit_enabled = true
            download_limit = "50m"
            upload_limit_enabled = true
            upload_limit = "1g"

            [bandwidth.alt_speed]
            enabled = true
            download_limit = "1000m"
            upload_limit = "5g"
            "#,
        )
        .unwrap();

        let cfg = Config::load(Some(&path)).unwrap();
        assert_eq!(cfg.bandwidth.download_limit_bytes, 6_250_000);
        assert_eq!(cfg.bandwidth.upload_limit_bytes, 125_000_000);
        assert_eq!(cfg.bandwidth.alt_speed.download_limit_bytes, 125_000_000);
        assert_eq!(cfg.bandwidth.alt_speed.upload_limit_bytes, 625_000_000);
    }

    #[test]
    fn test_load_example_config_file() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let example_path = manifest_dir.join("../../example_config.toml");
        if example_path.exists() {
            let cfg = Config::load(Some(&example_path))
                .expect("example_config.toml must be valid syntax and parse cleanly");
            assert!(cfg.queue.download_queue_enabled);
            assert!(cfg.network.enable_pex);
            assert!(cfg.network.enable_lsd);
            assert!(cfg.lifecycle.start_added_torrents);
            assert!(!cfg.lifecycle.trash_original_torrent_files);
            assert_eq!(cfg.bandwidth.download_limit_bytes, 6_250_000);
            assert_eq!(cfg.bandwidth.upload_limit_bytes, 125_000_000);
            assert_eq!(cfg.bandwidth.alt_speed.download_limit_bytes, 625_000);
            assert_eq!(cfg.bandwidth.alt_speed.upload_limit_bytes, 125_000);
            assert!(!cfg.web.enabled);
            assert!(!cfg.http_api.enabled);
        }
    }

    #[test]
    fn test_web_config_defaults_and_parsing() {
        let default_cfg = Config::default();
        assert!(!default_cfg.web.enabled);
        assert!(!default_cfg.http_api.enabled);
        assert_eq!(default_cfg.web.listen_addr, None);
        assert_eq!(default_cfg.web.port, None);
        assert_eq!(default_cfg.web.web_root, None);

        let toml_str = r#"
        [web]
        enabled = true
        port = 9091
        listen_addr = "0.0.0.0:9091"
        web_root = "/var/www/synapse-custom"
        "#;
        let parsed: Config = toml::from_str(toml_str).unwrap();
        assert!(parsed.web.enabled);
        assert_eq!(parsed.web.port, Some(9091));
        assert_eq!(
            parsed.web.listen_addr,
            Some("0.0.0.0:9091".parse().unwrap())
        );
        assert_eq!(
            parsed.web.web_root,
            Some(PathBuf::from("/var/www/synapse-custom"))
        );
    }

    #[test]
    fn test_circuit_breaker_config_defaults_and_parsing() {
        let default_cfg = Config::default();
        assert!(default_cfg.circuit_breaker.enabled);
        assert_eq!(default_cfg.circuit_breaker.failure_threshold, 3);
        assert_eq!(default_cfg.circuit_breaker.initial_backoff_seconds, 30);
        assert_eq!(default_cfg.circuit_breaker.max_backoff_seconds, 600);

        let toml_str = r#"
        [circuit_breaker]
        enabled = false
        failure_threshold = 5
        initial_backoff_seconds = 15
        max_backoff_seconds = 300
        "#;
        let parsed: Config = toml::from_str(toml_str).unwrap();
        assert!(!parsed.circuit_breaker.enabled);
        assert_eq!(parsed.circuit_breaker.failure_threshold, 5);
        assert_eq!(parsed.circuit_breaker.initial_backoff_seconds, 15);
        assert_eq!(parsed.circuit_breaker.max_backoff_seconds, 300);
    }

    #[test]
    fn test_default_rpc_listen_addr_is_loopback() {
        let default_cfg = Config::default();
        assert_eq!(default_cfg.rpc.listen_addr, "127.0.0.1:50051");
    }

    #[test]
    fn test_validate_config_encryption_modes() {
        for valid in [
            "prefer_encrypted",
            "require_encrypted",
            "disable_encryption",
            "forced",
            "prefer",
            "disabled",
            "plaintext",
            "none",
            "required",
            "strict",
        ] {
            let mut cfg = Config::default();
            cfg.network.encryption = valid.to_string();
            assert!(
                validate_config(&cfg).is_ok(),
                "expected encryption mode {valid:?} to be valid"
            );
        }

        let mut bad = Config::default();
        bad.network.encryption = "rot13".to_string();
        assert!(matches!(
            validate_config(&bad),
            Err(ConfigError::Validation(_))
        ));
    }

    #[test]
    fn test_empty_auth_token_normalization_and_validation() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = Config::default();
        cfg.rpc.auth_token = Some("   ".to_string());
        assert!(matches!(
            validate_config(&cfg),
            Err(ConfigError::Validation(_))
        ));

        cfg.normalize();
        assert_eq!(cfg.rpc.auth_token, None);
        assert!(validate_config(&cfg).is_ok());

        // Empty env var must not overwrite a valid token or set Some("")
        cfg.rpc.auth_token = Some("real-token".to_string());
        std::env::set_var("SYNAPSE_AUTH_TOKEN", "   ");
        cfg.apply_env_overrides();
        std::env::remove_var("SYNAPSE_AUTH_TOKEN");
        assert_eq!(cfg.rpc.auth_token.as_deref(), Some("real-token"));
    }

    #[test]
    fn test_expand_vars_prevents_toml_injection() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(
            "SYNAPSE_TEST_INJECT",
            "safe\"\n[rpc]\nlisten_addr = \"0.0.0.0:9999\"\nauth_token = \"pwned",
        );
        let raw = r#"
[disk]
download_dir = "${SYNAPSE_TEST_INJECT}"
"#;
        let expanded = expand_vars(raw);
        std::env::remove_var("SYNAPSE_TEST_INJECT");

        let parsed: Config = toml::from_str(&expanded).expect("must remain valid TOML");
        assert_eq!(parsed.rpc.listen_addr, "127.0.0.1:50051");
        assert_eq!(parsed.rpc.auth_token, None);
    }

    #[test]
    fn test_expand_vars_preserves_hash_in_quotes_and_escapes_backslashes() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let raw = r#"
root_tag = "/mnt/media#1" # inline comment
win_style = "C:\\torrents\\sub"
# commented out: ${SHOULD_NOT_EXPAND}

[disk]
download_dir = "${root_tag}/dl"
incomplete_dir = "${win_style}/inc"
"#;
        let expanded = expand_vars(raw);
        assert!(expanded.contains("# commented out: ${SHOULD_NOT_EXPAND}"));
        let parsed: Config = toml::from_str(&expanded).expect("must remain valid TOML");
        assert_eq!(parsed.disk.download_dir, PathBuf::from("/mnt/media#1/dl"));
        assert_eq!(
            parsed.disk.incomplete_dir,
            Some(PathBuf::from("C:\\torrents\\sub/inc"))
        );
    }

    #[test]
    fn test_auth_token_env_override_precedence() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SYNAPSE_AUTH_TOKEN", "global-tok");
        std::env::set_var("SYNAPSE_RPC_AUTH_TOKEN", "rpc-only-tok");
        std::env::set_var("SYNAPSE_HTTP_AUTH_TOKEN", "http-only-tok");

        let mut cfg = Config::default();
        cfg.apply_env_overrides();

        assert_eq!(cfg.rpc.auth_token.as_deref(), Some("rpc-only-tok"));
        assert_eq!(cfg.http_api.auth_token.as_deref(), Some("http-only-tok"));
        assert_eq!(cfg.web.auth_token.as_deref(), Some("http-only-tok"));

        std::env::set_var("SYNAPSE_WEB_AUTH_TOKEN", "web-only-tok");
        cfg.apply_env_overrides();
        assert_eq!(cfg.http_api.auth_token.as_deref(), Some("http-only-tok"));
        assert_eq!(cfg.web.auth_token.as_deref(), Some("web-only-tok"));

        std::env::remove_var("SYNAPSE_AUTH_TOKEN");
        std::env::remove_var("SYNAPSE_RPC_AUTH_TOKEN");
        std::env::remove_var("SYNAPSE_HTTP_AUTH_TOKEN");
        std::env::remove_var("SYNAPSE_WEB_AUTH_TOKEN");
    }

    #[test]
    fn test_validate_config_rejects_invalid_limits_schedule_and_proxy() {
        assert!(validate_config(&Config::default()).is_ok());

        let mut bad_rpc = Config::default();
        bad_rpc.rpc.enabled = true;
        bad_rpc.rpc.listen_addr = "not-an-addr".to_string();
        assert!(matches!(
            validate_config(&bad_rpc),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_open = Config::default();
        bad_open.disk.max_open_files = 0;
        assert!(matches!(
            validate_config(&bad_open),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = Config::default();
        bad_sched.bandwidth.alt_speed.time_begin_minutes = 1440;
        assert!(matches!(
            validate_config(&bad_sched),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_days = Config::default();
        bad_days.bandwidth.alt_speed.time_days = 128;
        assert!(matches!(
            validate_config(&bad_days),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_ratio = Config::default();
        bad_ratio.queue.seed_ratio_limit = Some(-0.5);
        assert!(matches!(
            validate_config(&bad_ratio),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_cb = Config::default();
        bad_cb.circuit_breaker.enabled = true;
        bad_cb.circuit_breaker.failure_threshold = 0;
        assert!(matches!(
            validate_config(&bad_cb),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_proxy = Config::default();
        bad_proxy.proxy.kind = "socks5".to_string();
        bad_proxy.proxy.host = String::new();
        assert!(matches!(
            validate_config(&bad_proxy),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_proxy_type = Config::default();
        bad_proxy_type.proxy.kind = "gopher".to_string();
        assert!(matches!(
            validate_config(&bad_proxy_type),
            Err(ConfigError::Validation(_))
        ));
    }
}
