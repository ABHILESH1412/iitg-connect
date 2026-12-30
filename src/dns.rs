//! Finding the portal's address, even with a VPN like Cloudflare WARP on.
//!
//! Campus DNS maps the portal to its LAN address (192.168.193.1), public DNS to its WAN
//! address (14.139.196.11). WARP takes over the system resolver (answering with public DNS)
//! and routes public addresses into its tunnel, where the portal never sees us. And once the
//! portal session has expired, WARP is offline too, so the system resolver doesn't answer at
//! all, just when we need to log in again. Private ranges stay outside the tunnel, so ask the
//! network's own DNS servers directly and connect to the LAN address. TLS still verifies the
//! portal's certificate, whatever address we end up with.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::os;

/// IITG's own DNS servers (dns1/dns2.iitg.ac.in).
const CAMPUS_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(172, 17, 1, 1), Ipv4Addr::new(172, 17, 1, 2)];
/// The portal's LAN address, for when no DNS server gives us one.
const PORTAL_LAN_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 193, 1);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

/// ureq resolver: the addresses to try for the portal, best first.
pub fn resolve_portal(netloc: &str) -> io::Result<Vec<SocketAddr>> {
    let Some((host, port)) = netloc
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
        .filter(|(host, _)| host.contains('.') && host.parse::<IpAddr>().is_err())
    else {
        return netloc.to_socket_addrs().map(Iterator::collect);
    };
    let ips = match network_dns_lookup(host) {
        Some(ip) if ip.is_private() => vec![ip],
        other => [PORTAL_LAN_IP].into_iter().chain(other).collect(),
    };
    Ok(ips.into_iter().map(|ip| SocketAddr::new(ip.into(), port)).collect())
}

/// Asks the network's DNS servers (from DHCP, plus the campus ones) for `host`'s IPv4
/// address, all at once. Prefers a private (LAN) answer.
fn network_dns_lookup(host: &str) -> Option<Ipv4Addr> {
    let mut servers = Vec::new();
    for ip in os::network_dns_servers().into_iter().chain(CAMPUS_DNS) {
        if !ip.is_loopback() && !ip.is_unspecified() && !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    let id = (SystemTime::now().duration_since(UNIX_EPOCH).ok()?.subsec_nanos() ^ std::process::id()) as u16;
    let query = dns_query(id, host)?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    for &server in &servers {
        let _ = socket.send_to(&query, (server, 53));
    }

    let mut deadline = Instant::now() + DNS_TIMEOUT;
    let mut public = None;
    let mut pending = servers.len();
    let mut buf = [0u8; 1500];
    while pending > 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
            break;
        }
        let (len, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            // An earlier ICMP "port unreachable" shows up here; keep waiting for the rest.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(_) => break,
        };
        if !matches!(from.ip(), IpAddr::V4(ip) if servers.contains(&ip)) {
            continue;
        }
        pending -= 1;
        match dns_answer(&buf[..len], id) {
            Some(ip) if ip.is_private() => return Some(ip),
            Some(ip) if public.is_none() => {
                public = Some(ip);
                // Off campus nobody will give a LAN address; don't wait long for one.
                deadline = deadline.min(Instant::now() + Duration::from_millis(300));
            }
            _ => {}
        }
    }
    public
}

/// A recursive DNS query for `host`'s A record.
fn dns_query(id: u16, host: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(host.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, 1 question
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // end of name, type A, class IN
    Some(q)
}

/// The first A record in a DNS response to query `id`.
fn dns_answer(msg: &[u8], id: u16) -> Option<Ipv4Addr> {
    let u16_at = |i: usize| Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]));
    // Must be our response (QR set) with no error.
    if u16_at(0)? != id || msg.get(2)? & 0x80 == 0 || msg.get(3)? & 0x0f != 0 {
        return None;
    }
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);
    let skip_name = |mut i: usize| -> Option<usize> {
        loop {
            match *msg.get(i)? {
                0 => return Some(i + 1),
                b if b & 0xc0 == 0xc0 => return Some(i + 2),
                b => i += 1 + b as usize,
            }
        }
    };
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(i)? + 4;
    }
    for _ in 0..answers {
        i = skip_name(i)?;
        let (rtype, rdlen) = (u16_at(i)?, u16_at(i + 8)? as usize);
        i += 10;
        if rtype == 1 && rdlen == 4 {
            let a = msg.get(i..i + 4)?;
            return Some(Ipv4Addr::new(a[0], a[1], a[2], a[3]));
        }
        i += rdlen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_round_trip() {
        let query = dns_query(0x1234, "agnigarh.iitg.ac.in").unwrap();
        assert_eq!(&query[12..21], b"\x08agnigarh");
        // The response repeats the question, then a CNAME and an A record (compressed names).
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 2; // two answers
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 193, 1]);
        assert_eq!(dns_answer(&resp, 0x1234), Some(Ipv4Addr::new(192, 168, 193, 1)));
        assert_eq!(dns_answer(&resp, 0x4321), None, "wrong id");
        resp[3] = 0x83; // NXDOMAIN
        assert_eq!(dns_answer(&resp, 0x1234), None);
        assert_eq!(dns_answer(&resp[..30], 0x1234), None, "truncated");
    }

    #[test]
    fn plain_addresses_skip_dns() {
        assert_eq!(resolve_portal("127.0.0.1:80").unwrap(), ["127.0.0.1:80".parse().unwrap()]);
    }

    #[test]
    fn unknown_host_falls_back_to_the_lan_address() {
        // Reserved name (RFC 2606): no DNS server has it, with or without a network.
        let addrs = resolve_portal("portal.invalid:1442").unwrap();
        assert_eq!(addrs[0], SocketAddr::new(PORTAL_LAN_IP.into(), 1442));
    }

    /// On campus only (`cargo test -- --ignored`), ideally with Cloudflare WARP on.
    #[test]
    #[ignore]
    fn network_dns_gives_the_lan_address() {
        let ip = network_dns_lookup("agnigarh.iitg.ac.in").unwrap();
        assert!(ip.is_private(), "resolved to {ip}");
    }
}
