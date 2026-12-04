// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure sans-IO SSRF egress URL, IP, and CIDR validator (`C08-4`, `D11-6`).
//!
//! Uses only `core::net::{IpAddr, Ipv4Addr, Ipv6Addr}` (never `std::net`), so `sp-auth` stays a
//! pure sans-IO core under `cargo xtask lint-seams`.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::encoding::{is_valid_dns_hostname, parse_host_port};

/// Errors returned when validating an egress URL, CIDR allowlist, or resolved IP set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressError {
    /// CIDR text is invalid or contains an IPv6 zone identifier.
    InvalidCidr,
    /// An operator allowlist CIDR overlaps a never-allowed range (loopback, link-local, metadata, multicast, unspecified).
    AllowlistOverlapsNeverAllowed,
    /// URL syntax is invalid or contains control characters or non-canonical IP notation.
    InvalidUrl,
    /// Scheme is not permitted (only `https` is permitted by default).
    DisallowedScheme,
    /// URL contains userinfo (`user@host`).
    UserinfoForbidden,
    /// URL contains a fragment (`#...`).
    FragmentForbidden,
    /// Redirects are refused by default.
    RedirectsForbidden,
    /// Destination host or IP is blocked by SSRF policy.
    BlockedAddress,
    /// Resolved IP list is empty.
    NoResolvedAddresses,
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EgressError::InvalidCidr => f.write_str("invalid CIDR prefix"),
            EgressError::AllowlistOverlapsNeverAllowed => {
                f.write_str("egress allowlist overlaps a never-allowed range")
            }
            EgressError::InvalidUrl => f.write_str("invalid egress URL"),
            EgressError::DisallowedScheme => f.write_str("disallowed egress URL scheme"),
            EgressError::UserinfoForbidden => f.write_str("URL userinfo is forbidden"),
            EgressError::FragmentForbidden => f.write_str("URL fragment is forbidden"),
            EgressError::RedirectsForbidden => f.write_str("egress redirects are forbidden"),
            EgressError::BlockedAddress => f.write_str("egress destination address is blocked"),
            EgressError::NoResolvedAddresses => f.write_str("no resolved destination addresses"),
        }
    }
}

impl core::error::Error for EgressError {}

/// An IPv4 or IPv6 CIDR prefix (`addr/prefix_len`) normalized to its network address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses a CIDR string such as `"10.0.0.0/8"`, `"fe80::/10"`, or `"::ffff:10.0.0.0/104"`.
    pub fn parse(s: &str) -> Result<IpCidr, EgressError> {
        let (addr_str, prefix_str) = s.split_once('/').ok_or(EgressError::InvalidCidr)?;
        if addr_str.contains('%')
            || prefix_str.is_empty()
            || !prefix_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(EgressError::InvalidCidr);
        }
        let prefix: u8 = prefix_str.parse().map_err(|_| EgressError::InvalidCidr)?;
        let ip: IpAddr = addr_str.parse().map_err(|_| EgressError::InvalidCidr)?;
        Self::from_ip(ip, prefix)
    }

    /// Constructs a CIDR from an IP address and prefix length.
    pub fn from_ip(ip: IpAddr, prefix: u8) -> Result<IpCidr, EgressError> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(EgressError::InvalidCidr);
                }
                let mask = v4_mask(prefix);
                Ok(IpCidr::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(EgressError::InvalidCidr);
                }
                let mask = v6_mask(prefix);
                Ok(IpCidr::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                })
            }
        }
    }

    /// Unmaps an IPv4-mapped IPv6 prefix (`::ffff:0:0/96` with `prefix >= 96`) to its IPv4 form.
    pub const fn normalize(self) -> IpCidr {
        match self {
            IpCidr::V4 { .. } => self,
            IpCidr::V6 { network, prefix } => {
                if prefix >= 96 && (network >> 32) == 0xffff {
                    let v4_prefix = prefix - 96;
                    let v4_net = (network as u32) & v4_mask(v4_prefix);
                    IpCidr::V4 {
                        network: v4_net,
                        prefix: v4_prefix,
                    }
                } else {
                    self
                }
            }
        }
    }

    /// Reports whether `ip` (after unmapping IPv4-mapped IPv6) falls inside this CIDR.
    pub const fn contains(self, ip: IpAddr) -> bool {
        let ip = unmap_ip(ip);
        match (self.normalize(), ip) {
            (IpCidr::V4 { network, prefix }, IpAddr::V4(v4)) => {
                (u32::from_be_bytes(v4.octets()) & v4_mask(prefix)) == network
            }
            (IpCidr::V6 { network, prefix }, IpAddr::V6(v6)) => {
                (u128::from_be_bytes(v6.octets()) & v6_mask(prefix)) == network
            }
            _ => false,
        }
    }

    /// Reports whether two CIDRs share at least one IP address (including IPv4-mapped IPv6 supernets
    /// such as `::fffe:0:0/95` that cover the entire `::ffff:0:0/96` IPv4-mapped range).
    pub const fn overlaps(self, other: IpCidr) -> bool {
        const IPV4_MAPPED_V6: IpCidr = v6_cidr([0, 0, 0, 0, 0, 0xffff, 0, 0], 96);
        match (self.normalize(), other.normalize()) {
            (
                IpCidr::V4 {
                    network: a,
                    prefix: pa,
                },
                IpCidr::V4 {
                    network: b,
                    prefix: pb,
                },
            ) => {
                let min_p = if pa < pb { pa } else { pb };
                let mask = v4_mask(min_p);
                (a & mask) == (b & mask)
            }
            (
                IpCidr::V6 {
                    network: a,
                    prefix: pa,
                },
                IpCidr::V6 {
                    network: b,
                    prefix: pb,
                },
            ) => {
                let min_p = if pa < pb { pa } else { pb };
                let mask = v6_mask(min_p);
                (a & mask) == (b & mask)
            }
            // A V6 CIDR with prefix < 96 that covers ::ffff:0:0/96 spans ALL IPv4-mapped addresses,
            // so it overlaps every V4 CIDR.
            (IpCidr::V6 { network, prefix }, IpCidr::V4 { .. })
            | (IpCidr::V4 { .. }, IpCidr::V6 { network, prefix }) => {
                if prefix >= 96 {
                    false
                } else {
                    let IpCidr::V6 {
                        network: mapped_net,
                        ..
                    } = IPV4_MAPPED_V6
                    else {
                        unreachable!()
                    };
                    let mask = v6_mask(prefix);
                    (network & mask) == (mapped_net & mask)
                }
            }
        }
    }
}

const fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

const fn v4_cidr(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> IpCidr {
    let raw = u32::from_be_bytes([a, b, c, d]);
    IpCidr::V4 {
        network: raw & v4_mask(prefix),
        prefix,
    }
}

const fn v6_cidr(segs: [u16; 8], prefix: u8) -> IpCidr {
    let raw = ((segs[0] as u128) << 112)
        | ((segs[1] as u128) << 96)
        | ((segs[2] as u128) << 80)
        | ((segs[3] as u128) << 64)
        | ((segs[4] as u128) << 48)
        | ((segs[5] as u128) << 32)
        | ((segs[6] as u128) << 16)
        | (segs[7] as u128);
    IpCidr::V6 {
        network: raw & v6_mask(prefix),
        prefix,
    }
}

/// Unmaps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to `IpAddr::V4(a.b.c.d)`.
pub const fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            if octets[0] == 0
                && octets[1] == 0
                && octets[2] == 0
                && octets[3] == 0
                && octets[4] == 0
                && octets[5] == 0
                && octets[6] == 0
                && octets[7] == 0
                && octets[8] == 0
                && octets[9] == 0
                && octets[10] == 0xff
                && octets[11] == 0xff
            {
                IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ))
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

/// Address ranges that can NEVER be dialed and cannot be lifted by any allowlist entry
/// (matches Go `internal/egress/egress.go`).
pub const NEVER_ALLOWED: [IpCidr; 16] = [
    // IPv4 unspecified, loopback, link-local (incl. AWS/GCP IMDS 169.254.169.254), multicast, reserved
    v4_cidr(0, 0, 0, 0, 8),
    v4_cidr(127, 0, 0, 0, 8),
    v4_cidr(169, 254, 0, 0, 16),
    v4_cidr(224, 0, 0, 0, 4),
    v4_cidr(240, 0, 0, 0, 4),
    // Cloud metadata endpoints (Alibaba, Azure, Oracle/IETF)
    v4_cidr(100, 100, 100, 200, 32),
    v4_cidr(168, 63, 129, 16, 32),
    v4_cidr(192, 0, 0, 192, 32),
    // IPv6 unspecified / IPv4-compatible, loopback, link-local, multicast, AWS IPv6 IMDS, NAT64, 6to4
    v6_cidr([0, 0, 0, 0, 0, 0, 0, 0], 96),
    v6_cidr([0, 0, 0, 0, 0, 0, 0, 1], 128),
    v6_cidr([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    v6_cidr([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
    v6_cidr([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], 128),
    v6_cidr([0x0064, 0xff9b, 0, 0, 0, 0, 0, 0], 96),
    v6_cidr([0x0064, 0xff9b, 1, 0, 0, 0, 0, 0], 48),
    v6_cidr([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
];

/// Address ranges blocked by default (RFC 1918 private, CGNAT, ULA, documentation, benchmark)
/// unless explicitly lifted by an operator allowlist CIDR.
pub const BLOCKED_BY_DEFAULT: [IpCidr; 17] = [
    v4_cidr(10, 0, 0, 0, 8),
    v4_cidr(100, 64, 0, 0, 10),
    v4_cidr(172, 16, 0, 0, 12),
    v4_cidr(192, 0, 0, 0, 24),
    v4_cidr(192, 0, 2, 0, 24),
    v4_cidr(192, 88, 99, 0, 24),
    v4_cidr(192, 168, 0, 0, 16),
    v4_cidr(198, 18, 0, 0, 15),
    v4_cidr(198, 51, 100, 0, 24),
    v4_cidr(203, 0, 113, 0, 24),
    v6_cidr([0x0100, 0, 0, 0, 0, 0, 0, 0], 64),
    v6_cidr([0x2001, 0, 0, 0, 0, 0, 0, 0], 32),
    v6_cidr([0x2001, 2, 0, 0, 0, 0, 0, 0], 48),
    v6_cidr([0x2001, 0x0010, 0, 0, 0, 0, 0, 0], 28),
    v6_cidr([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32),
    v6_cidr([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    v6_cidr([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),
];

/// Validates that every allowlist CIDR is clear of [`NEVER_ALLOWED`].
pub fn valid_allowlist(allow: &[IpCidr]) -> bool {
    for &entry in allow {
        let norm = entry.normalize();
        for &never in &NEVER_ALLOWED {
            if norm.overlaps(never) {
                return false;
            }
        }
    }
    true
}

/// SSRF egress policy controlling allowed schemes, redirect behavior, and operator CIDR allowlists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressPolicy {
    allowed_schemes: Vec<String>,
    allowlist: Vec<IpCidr>,
    allow_redirects: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::strict_https()
    }
}

impl EgressPolicy {
    /// Strict default policy: `https` only, redirects disabled, empty allowlist.
    pub fn strict_https() -> EgressPolicy {
        EgressPolicy {
            allowed_schemes: vec!["https".to_owned()],
            allowlist: Vec::new(),
            allow_redirects: false,
        }
    }

    /// Configures an operator CIDR allowlist (refuses any CIDR overlapping [`NEVER_ALLOWED`]).
    pub fn with_allowlist(mut self, allowlist: Vec<IpCidr>) -> Result<Self, EgressError> {
        if !valid_allowlist(&allowlist) {
            return Err(EgressError::AllowlistOverlapsNeverAllowed);
        }
        self.allowlist = allowlist.into_iter().map(IpCidr::normalize).collect();
        Ok(self)
    }

    /// Configures allowed URL schemes (lowercased, non-empty ASCII scheme tokens).
    pub fn with_allowed_schemes(mut self, schemes: &[&str]) -> Result<Self, EgressError> {
        if schemes.is_empty() {
            return Err(EgressError::DisallowedScheme);
        }
        let mut out = Vec::with_capacity(schemes.len());
        for &s in schemes {
            let lower = s.to_ascii_lowercase();
            if lower.is_empty()
                || !lower
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return Err(EgressError::DisallowedScheme);
            }
            out.push(lower);
        }
        self.allowed_schemes = out;
        Ok(self)
    }

    /// Reports whether redirects are permitted (false by default).
    pub fn allows_redirects(&self) -> bool {
        self.allow_redirects
    }

    /// Checks whether a single concrete IP address may be dialed under this policy.
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        let ip = unmap_ip(ip);
        for &never in &NEVER_ALLOWED {
            if never.contains(ip) {
                return false;
            }
        }
        for &allowed in &self.allowlist {
            if allowed.contains(ip) {
                return true;
            }
        }
        for &blocked in &BLOCKED_BY_DEFAULT {
            if blocked.contains(ip) {
                return false;
            }
        }
        match ip {
            IpAddr::V4(v4) => {
                !(v4.is_unspecified()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast())
            }
            IpAddr::V6(v6) => {
                !(v6.is_unspecified()
                    || v6.is_loopback()
                    || v6.is_multicast()
                    || is_v6_link_local(v6))
            }
        }
    }

    /// Validates an entire set of DNS-resolved IPs (refuses empty sets or any blocked IP).
    pub fn validate_resolved_ips(&self, ips: &[IpAddr]) -> Result<Vec<IpAddr>, EgressError> {
        if ips.is_empty() {
            return Err(EgressError::NoResolvedAddresses);
        }
        let mut normalized = Vec::with_capacity(ips.len());
        for &ip in ips {
            if !self.is_ip_allowed(ip) {
                return Err(EgressError::BlockedAddress);
            }
            normalized.push(unmap_ip(ip));
        }
        Ok(normalized)
    }

    /// Validates a redirect target URL; fails closed whenever redirects are disabled (the default).
    pub fn validate_redirect(&self, location: &str) -> Result<ValidatedUrl, EgressError> {
        if !self.allow_redirects {
            return Err(EgressError::RedirectsForbidden);
        }
        self.validate_url(location)
    }

    /// Validates an outbound URL before DNS resolution or dialing.
    pub fn validate_url(&self, raw: &str) -> Result<ValidatedUrl, EgressError> {
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(EgressError::InvalidUrl);
        }
        if raw.contains('#') {
            return Err(EgressError::FragmentForbidden);
        }
        let (scheme_raw, rest) = raw.split_once("://").ok_or(EgressError::InvalidUrl)?;
        let scheme = scheme_raw.to_ascii_lowercase();
        if !self.allowed_schemes.iter().any(|s| s == &scheme) {
            return Err(EgressError::DisallowedScheme);
        }
        if rest.is_empty() || rest.contains('\\') {
            return Err(EgressError::InvalidUrl);
        }
        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let path_and_query = &rest[auth_end..];
        if authority.contains('@') {
            return Err(EgressError::UserinfoForbidden);
        }
        let (host_raw, port) = parse_host_port(authority).ok_or(EgressError::InvalidUrl)?;
        if host_raw.contains('%') {
            // Reject IPv6 zone IDs and percent-encoded hostnames.
            return Err(EgressError::InvalidUrl);
        }
        let host_lower = host_raw.to_ascii_lowercase();
        let host_trimmed = host_lower.strip_suffix('.').unwrap_or(&host_lower);
        if host_trimmed.is_empty() {
            return Err(EgressError::InvalidUrl);
        }
        // Reject localhost and *.localhost before DNS.
        if host_trimmed == "localhost" || host_trimmed.ends_with(".localhost") {
            return Err(EgressError::BlockedAddress);
        }
        // If bracketed IPv6 or literal IPv4, check directly.
        if authority.starts_with('[') {
            let v6: Ipv6Addr = host_raw.parse().map_err(|_| EgressError::InvalidUrl)?;
            let ip = IpAddr::V6(v6);
            if !self.is_ip_allowed(ip) {
                return Err(EgressError::BlockedAddress);
            }
            return Ok(ValidatedUrl {
                scheme,
                host: host_lower,
                port,
                path_and_query: path_and_query.to_owned(),
                literal_ip: Some(unmap_ip(ip)),
            });
        }
        if let Ok(v4) = host_raw.parse::<Ipv4Addr>() {
            let ip = IpAddr::V4(v4);
            if !self.is_ip_allowed(ip) {
                return Err(EgressError::BlockedAddress);
            }
            return Ok(ValidatedUrl {
                scheme,
                host: host_lower,
                port,
                path_and_query: path_and_query.to_owned(),
                literal_ip: Some(ip),
            });
        }
        // Reject ambiguous/obfuscated numeric IP notations (e.g., 2130706433, 0x7f000001, 0177.0.0.1, 127.1).
        if looks_like_obfuscated_ip(host_trimmed) {
            return Err(EgressError::InvalidUrl);
        }
        // Validate standard DNS hostname labels.
        if !is_valid_dns_hostname(host_trimmed) {
            return Err(EgressError::InvalidUrl);
        }
        Ok(ValidatedUrl {
            scheme,
            host: host_lower,
            port,
            path_and_query: path_and_query.to_owned(),
            literal_ip: None,
        })
    }
}

const fn is_v6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn looks_like_obfuscated_ip(host: &str) -> bool {
    // All labels are decimal/hex/octal numbers (catches 2130706433, 0x7f000001, 0177.0.0.1, 127.1).
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    labels.iter().all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// A parsed and SSRF-validated outbound URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path_and_query: String,
    pub literal_ip: Option<IpAddr>,
}
