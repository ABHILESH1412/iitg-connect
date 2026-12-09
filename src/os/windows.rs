//! Windows.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::ptr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, FILETIME, HANDLE, HANDLE_FLAG_INHERIT, STILL_ACTIVE, SYSTEMTIME, SetHandleInformation,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW, CredWriteW,
};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetConsoleMode,
};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS, GetExitCodeProcess, OpenProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

pub const KEYRING: &str = "Windows Credential Manager";
const CRED_TARGET: &str = "iitg-connect";

pub fn spawn_detached(cmd: &mut Command) -> io::Result<Child> {
    // Keep our console/pipe handles out of the background process, or it would hold the
    // terminal (or whoever is reading our output) open until it exits.
    for std_handle in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        unsafe { SetHandleInformation(GetStdHandle(std_handle), HANDLE_FLAG_INHERIT, 0) };
    }
    // No console and its own process group (so Ctrl+C and closing the terminal don't reach
    // it); also leave the terminal's job object when the job allows it.
    let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    cmd.creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()
        .or_else(|_| cmd.creation_flags(flags).spawn())
}

/// Whether `pid` is alive and is our background process, not a recycled pid.
pub fn is_daemon(pid: u32) -> bool {
    if pid == std::process::id() {
        return false;
    }
    let Some(process) = open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid) else {
        return false;
    };
    let mut code = 0;
    let alive = unsafe { GetExitCodeProcess(process, &mut code) } != 0 && code == STILL_ACTIVE as u32;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let named = unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) } != 0;
    unsafe { CloseHandle(process) };

    // Windows has no simple way to read another process's arguments; the executable name
    // is enough to tell a recycled pid apart.
    let image = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
    alive && named && std::env::current_exe().is_ok_and(|ours| same_file_name(&ours, &image))
}

fn same_file_name(a: &Path, b: &Path) -> bool {
    match (a.file_name(), b.file_name()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

pub fn terminate(pid: u32) {
    if let Some(process) = open_process(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, pid) {
        unsafe {
            TerminateProcess(process, 1);
            WaitForSingleObject(process, 2500);
            CloseHandle(process);
        }
    }
}

fn open_process(access: u32, pid: u32) -> Option<HANDLE> {
    let process = unsafe { OpenProcess(access, 0, pid) };
    (!process.is_null()).then_some(process)
}

/// Runs `f` (which reads from stdin) with console echo turned off.
pub fn without_echo<T>(f: impl FnOnce() -> T) -> T {
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0;
    let is_console = unsafe { GetConsoleMode(input, &mut mode) } != 0;
    if is_console {
        unsafe { SetConsoleMode(input, mode & !ENABLE_ECHO_INPUT) };
    }
    let result = f();
    if is_console {
        unsafe { SetConsoleMode(input, mode) };
        println!();
    }
    result
}

// %LOCALAPPDATA% is already private to the user, so no extra permissions are needed.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

pub fn private_file(opts: &mut OpenOptions) -> &mut OpenOptions {
    opts
}

fn app_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("iitg-connect")
}

pub fn runtime_dir() -> PathBuf {
    app_dir()
}

pub fn config_dir() -> PathBuf {
    app_dir()
}

pub fn state_dir() -> PathBuf {
    app_dir()
}

/// [year, month, day, hour, minute, second] in local time.
pub fn local_time(secs: u64) -> [i64; 6] {
    // FILETIME counts 100 ns ticks since 1601-01-01.
    let ticks = (secs + 11_644_473_600) * 10_000_000;
    let file_time = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe {
        FileTimeToSystemTime(&file_time, &mut utc);
        if SystemTimeToTzSpecificLocalTime(ptr::null(), &utc, &mut local) == 0 {
            local = utc;
        }
    }
    [local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond].map(i64::from)
}

// ---------------------------------------------------------------- DNS
//
// Campus DNS maps the portal to its LAN address (192.168.193.1), public DNS to its WAN
// address (14.139.196.11). Cloudflare WARP on Windows takes over the system resolver
// (answering from 127.0.2.2 with public DNS) and routes public addresses into its tunnel,
// where the portal never sees us; its firewall also blocks binding around the tunnel.
// Private ranges stay outside the tunnel, so ask the network's own DNS servers directly
// and connect to the LAN address. TLS still verifies the portal's certificate.

/// IITG's own DNS servers (dns1/dns2.iitg.ac.in).
const CAMPUS_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(172, 17, 1, 1), Ipv4Addr::new(172, 17, 1, 2)];
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

/// ureq resolver: the portal's address from the network's DNS, else the system resolver.
pub fn resolve_portal(netloc: &str) -> io::Result<Vec<SocketAddr>> {
    if let Some((host, port)) = netloc.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
        && host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && let Some(ip) = network_dns_lookup(host)
    {
        return Ok(vec![SocketAddr::new(ip.into(), port)]);
    }
    netloc.to_socket_addrs().map(Iterator::collect)
}

/// Asks the network's DNS servers (from DHCP, plus the campus ones) for `host`'s IPv4
/// address, all at once. Prefers a private (LAN) answer.
fn network_dns_lookup(host: &str) -> Option<Ipv4Addr> {
    let mut servers = Vec::new();
    for ip in network_dns_servers().into_iter().chain(CAMPUS_DNS) {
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

/// The DNS servers the networks handed out (DHCP) or were configured with. WARP replaces
/// the adapters' active DNS with its own (127.0.2.2), but the DHCP-provided servers are
/// still recorded per interface in the registry.
fn network_dns_servers() -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    let path = wide(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces");
    let mut key: HKEY = ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) } != 0 {
        return servers;
    }
    for index in 0.. {
        let mut name = [0u16; 256];
        let mut name_len = name.len() as u32;
        let found = unsafe {
            RegEnumKeyExW(key, index, name.as_mut_ptr(), &mut name_len, ptr::null(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut())
        };
        if found != 0 {
            break;
        }
        let interface = &mut name[..=name_len as usize]; // keep the terminating NUL
        for value in ["DhcpNameServer", "NameServer"] {
            let list = registry_string(key, interface.as_ptr(), value).unwrap_or_default();
            servers.extend(list.split([' ', ',']).filter_map(|s| s.trim().parse::<Ipv4Addr>().ok()));
        }
    }
    unsafe { RegCloseKey(key) };
    servers
}

fn registry_string(key: HKEY, subkey: *const u16, value: &str) -> Option<String> {
    let value = wide(value);
    let mut buf = [0u16; 512];
    let mut size = std::mem::size_of_val(&buf) as u32;
    let status = unsafe {
        RegGetValueW(key, subkey, value.as_ptr(), RRF_RT_REG_SZ, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size)
    };
    if status != 0 {
        return None;
    }
    let len = (size as usize / 2).saturating_sub(1); // bytes -> u16s, minus the NUL
    Some(String::from_utf16_lossy(&buf[..len]))
}

// ---------------------------------------------------------------- keyring

pub fn keyring_load() -> Option<String> {
    let target = wide(CRED_TARGET);
    let mut cred: *mut CREDENTIALW = ptr::null_mut();
    if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) } == 0 {
        return None;
    }
    let blob = unsafe { std::slice::from_raw_parts((*cred).CredentialBlob, (*cred).CredentialBlobSize as usize) }.to_vec();
    unsafe { CredFree(cred as *const _) };
    String::from_utf8(blob).ok()
}

pub fn keyring_store(secret: &str) -> bool {
    let mut target = wide(CRED_TARGET);
    let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = target.as_mut_ptr();
    cred.CredentialBlobSize = secret.len() as u32;
    cred.CredentialBlob = secret.as_ptr() as *mut u8;
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    unsafe { CredWriteW(&cred, 0) != 0 }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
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

    /// On campus only (`cargo test -- --ignored`), ideally with Cloudflare WARP on.
    #[test]
    #[ignore]
    fn resolves_portal_to_lan_address() {
        let addr = resolve_portal("agnigarh.iitg.ac.in:1442").unwrap()[0];
        assert!(matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private()), "resolved to {addr}");
    }
}
