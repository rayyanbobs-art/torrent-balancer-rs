use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const LISTEN_HOST: &str = "127.0.0.1";
const LISTEN_PORT: u16 = 8898;
const DEFAULT_LOG_FILE: &str = "torrent_balancer.log";
const TCP_BUF_SIZE: usize = 1_048_576;
const UDP_SOCK_BUF_SIZE: i32 = 8 * 1024 * 1024;
const UDP_PORTS_PER_WAN: usize = 16;
const UDP_PEER_TTL_SECS: u32 = 45;
const UDP_MAX_PEERS: usize = 65_536;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// Win32 / Winsock2 constants
const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const IPPROTO_TCP: i32 = 6;
const SOL_SOCKET: i32 = 0xffff;
const SO_SNDBUF: i32 = 0x1001;
const SO_RCVBUF: i32 = 0x1002;
const SO_KEEPALIVE: i32 = 0x0008;
const TCP_NODELAY: i32 = 1;
const FIONBIO: u32 = 0x8004_667e;
const SIO_UDP_CONNRESET: u32 = 0x9800_000c;
const INVALID_SOCKET: usize = !0usize;

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
struct FdSet {
    fd_count: u32,
    fd_array: [usize; 64],
}

#[repr(C)]
struct TimeVal {
    tv_sec: i32,
    tv_usec: i32,
}

const DEFAULT_REDIRECTOR_DLL: &str = "Redirector.bin";
const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

static REDIR_FREE_PTR: AtomicUsize = AtomicUsize::new(0);

#[link(name = "kernel32")]
extern "system" {
    fn GetStdHandle(n_std_handle: u32) -> isize;
    fn GetConsoleMode(h_console_handle: isize, lp_mode: *mut u32) -> i32;
    fn SetConsoleMode(h_console_handle: isize, dw_mode: u32) -> i32;
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const std::ffi::c_char) -> *const std::ffi::c_void;
    fn FreeLibrary(h_lib_module: isize) -> i32;
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[link(name = "ws2_32")]
extern "system" {
    fn socket(af: i32, sock_type: i32, protocol: i32) -> usize;
    fn bind(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
    fn connect(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    fn getsockopt(s: usize, level: i32, optname: i32, optval: *mut u8, optlen: *mut i32) -> i32;
    fn ioctlsocket(s: usize, cmd: u32, argp: *mut u32) -> i32;
    fn select(nfds: i32, readfds: *mut FdSet, writefds: *mut FdSet, exceptfds: *mut FdSet, timeout: *const TimeVal) -> i32;
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const u8,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut u8,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut u8,
        lp_completion_routine: *mut u8,
    ) -> i32;
}

fn disable_console_quick_edit() {
    // Prevent Windows console Quick-Edit clicks from pausing stdout/loops.
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        if h == 0 || h == -1 {
            return;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(h, &mut mode) != 0 {
            SetConsoleMode(h, (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS);
        }
    }
}

fn set_sock_int_opt(raw: RawSocket, level: i32, optname: i32, val: i32) {
    unsafe {
        setsockopt(
            raw as usize,
            level,
            optname,
            &val as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
    }
}

fn configure_tcp_socket(raw: RawSocket, buf_size: i32) {
    set_sock_int_opt(raw, IPPROTO_TCP, TCP_NODELAY, 1);
    set_sock_int_opt(raw, SOL_SOCKET, SO_KEEPALIVE, 1);
    set_sock_int_opt(raw, SOL_SOCKET, SO_RCVBUF, buf_size);
    set_sock_int_opt(raw, SOL_SOCKET, SO_SNDBUF, buf_size);
}

fn configure_udp_socket(raw: RawSocket, buf_size: i32) {
    set_sock_int_opt(raw, SOL_SOCKET, SO_RCVBUF, buf_size);
    set_sock_int_opt(raw, SOL_SOCKET, SO_SNDBUF, buf_size);
    // Prevent ICMP Port Unreachable (10054) from throwing errors on shared UDP sockets.
    let mut enable: i32 = 0;
    let mut returned: u32 = 0;
    unsafe {
        WSAIoctl(
            raw as usize,
            SIO_UDP_CONNRESET,
            &mut enable as *mut i32 as *const u8,
            std::mem::size_of::<i32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

fn make_sockaddr_in(addr: SocketAddrV4) -> SockAddrIn {
    SockAddrIn {
        sin_family: AF_INET as u16,
        sin_port: addr.port().to_be(),
        sin_addr: u32::from_ne_bytes(addr.ip().octets()),
        sin_zero: [0; 8],
    }
}

/// Bind specifically to `local_ip:0` and connect with a bounded non-blocking timeout.
fn connect_bound_v4(local_ip: Option<Ipv4Addr>, target: SocketAddrV4, timeout: Duration, buf_size: i32) -> io::Result<TcpStream> {
    unsafe {
        let s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if s == INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }
        configure_tcp_socket(s as RawSocket, buf_size);

        if let Some(ip) = local_ip {
            let bind_sa = make_sockaddr_in(SocketAddrV4::new(ip, 0));
            if bind(s, &bind_sa, std::mem::size_of::<SockAddrIn>() as i32) != 0 {
                let err = io::Error::last_os_error();
                closesocket(s);
                return Err(err);
            }
        }

        let mut nb: u32 = 1;
        if ioctlsocket(s, FIONBIO, &mut nb) != 0 {
            let err = io::Error::last_os_error();
            closesocket(s);
            return Err(err);
        }

        let dst_sa = make_sockaddr_in(target);
        let rc = connect(s, &dst_sa, std::mem::size_of::<SockAddrIn>() as i32);
        if rc != 0 {
            let err = io::Error::last_os_error();
            // WSAEWOULDBLOCK = 10035
            if err.raw_os_error() != Some(10035) {
                closesocket(s);
                return Err(err);
            }

            let mut writefds = FdSet { fd_count: 1, fd_array: [0; 64] };
            writefds.fd_array[0] = s;
            let mut exceptfds = FdSet { fd_count: 1, fd_array: [0; 64] };
            exceptfds.fd_array[0] = s;
            let tv = TimeVal {
                tv_sec: timeout.as_secs() as i32,
                tv_usec: timeout.subsec_micros() as i32,
            };
            let sel = select(0, std::ptr::null_mut(), &mut writefds, &mut exceptfds, &tv);
            if sel <= 0 || writefds.fd_count == 0 {
                closesocket(s);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout/failed"));
            }
            let mut so_err: i32 = 0;
            let mut len: i32 = std::mem::size_of::<i32>() as i32;
            if getsockopt(s, SOL_SOCKET, 0x1007 /* SO_ERROR */, &mut so_err as *mut i32 as *mut u8, &mut len) != 0 || so_err != 0 {
                closesocket(s);
                return Err(io::Error::from_raw_os_error(so_err));
            }
        }

        let mut blocking: u32 = 0;
        ioctlsocket(s, FIONBIO, &mut blocking);
        Ok(TcpStream::from_raw_socket(s as RawSocket))
    }
}

struct Logger {
    file: Mutex<Option<File>>,
    silent: bool,
}

impl Logger {
    fn new(path: &str, silent: bool) -> Self {
        let f = OpenOptions::new().create(true).write(true).truncate(true).open(path).ok();
        Self { file: Mutex::new(f), silent }
    }

    fn log(&self, msg: &str) {
        if !self.silent {
            println!("{}", msg);
        }
        if let Ok(mut guard) = self.file.lock() {
            if let Some(ref mut f) = *guard {
                let _ = writeln!(f, "{}", msg);
                let _ = f.flush();
            }
        }
    }
}

struct WanEntry {
    ip: Ipv4Addr,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    udp_rx_bytes: AtomicU64,
    udp_tx_bytes: AtomicU64,
    active_tcp: AtomicI64,
    ema_mbps_x100: AtomicU64,
    peak_mbps_x100: AtomicU64,
    udp_epoch: AtomicU64,
}

impl WanEntry {
    fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            udp_rx_bytes: AtomicU64::new(0),
            udp_tx_bytes: AtomicU64::new(0),
            active_tcp: AtomicI64::new(0),
            ema_mbps_x100: AtomicU64::new(1500),
            peak_mbps_x100: AtomicU64::new(2000),
            udp_epoch: AtomicU64::new(0),
        }
    }

    fn weight(&self) -> usize {
        let ema = self.ema_mbps_x100.load(Ordering::Relaxed) as f64 / 100.0;
        let peak = (self.peak_mbps_x100.load(Ordering::Relaxed) as f64 / 100.0).max(10.0);
        // Never starve an idle healthy WAN into a winner-take-all feedback loop.
        let score = (peak * 0.70 + ema.max(10.0) * 0.30).max(10.0);
        ((score / 5.0).round() as isize).clamp(2, 7) as usize
    }
}

struct WanPool {
    all_map: Mutex<HashMap<Ipv4Addr, Arc<WanEntry>>>,
    healthy: RwLock<Vec<Arc<WanEntry>>>,
    all_list: RwLock<Vec<Arc<WanEntry>>>,
    udp_peers: AtomicUsize,
    rr_idx: AtomicUsize,
}

impl WanPool {
    fn new() -> Self {
        let p = Self {
            all_map: Mutex::new(HashMap::new()),
            healthy: RwLock::new(Vec::new()),
            all_list: RwLock::new(Vec::new()),
            udp_peers: AtomicUsize::new(0),
            rr_idx: AtomicUsize::new(0),
        };
        p.refresh();
        p
    }

    fn refresh(&self) {
        let ips = discover_default_route_ips();
        if ips.is_empty() {
            return;
        }
        let handles: Vec<_> = ips
            .iter()
            .copied()
            .map(|ip| thread::spawn(move || (ip, probe_wan(ip))))
            .collect();
        let mut probed = Vec::with_capacity(ips.len());
        for h in handles {
            if let Ok(r) = h.join() {
                probed.push(r);
            }
        }
        let mut healthy_entries = Vec::new();
        let mut all_entries = Vec::new();
        {
            let mut map = self.all_map.lock().unwrap();
            for &(ip, _) in &probed {
                let entry = map.entry(ip).or_insert_with(|| Arc::new(WanEntry::new(ip))).clone();
                all_entries.push(entry);
            }
            for &(ip, ok) in &probed {
                if ok {
                    if let Some(e) = map.get(&ip) {
                        healthy_entries.push(e.clone());
                    }
                }
            }
        }
        if healthy_entries.is_empty() {
            healthy_entries = all_entries.clone();
        }
        *self.healthy.write().unwrap() = healthy_entries;
        *self.all_list.write().unwrap() = all_entries;
    }

    fn healthy_snapshot(&self) -> Vec<Arc<WanEntry>> {
        let h = self.healthy.read().unwrap();
        if !h.is_empty() {
            h.clone()
        } else {
            self.all_list.read().unwrap().clone()
        }
    }

    fn all_plus_healthy(&self) -> Vec<Arc<WanEntry>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for e in self.all_list.read().unwrap().iter() {
            if seen.insert(e.ip) {
                out.push(e.clone());
            }
        }
        for e in self.healthy.read().unwrap().iter() {
            if seen.insert(e.ip) {
                out.push(e.clone());
            }
        }
        out
    }

    fn weighted_healthy(&self) -> Vec<Arc<WanEntry>> {
        let cands = self.healthy_snapshot();
        if cands.is_empty() {
            return cands;
        }
        let weights: Vec<usize> = cands.iter().map(|e| e.weight()).collect();
        let max_w = *weights.iter().max().unwrap_or(&1);
        let mut wheel = Vec::with_capacity(max_w * cands.len());
        for r in 0..max_w {
            for (i, e) in cands.iter().enumerate() {
                if r < weights[i] {
                    wheel.push(e.clone());
                }
            }
        }
        wheel
    }

    fn pick_wan_for_tcp(&self) -> Option<Arc<WanEntry>> {
        let cands = self.healthy_snapshot();
        let n = cands.len();
        if n == 0 {
            return None;
        }
        let start = self.rr_idx.fetch_add(1, Ordering::Relaxed) % n;
        let mut best: Option<Arc<WanEntry>> = None;
        let mut best_score = i64::MAX;
        for i in 0..n {
            let e = &cands[(start + i) % n];
            let conns = e.active_tcp.load(Ordering::Relaxed);
            let w = e.weight().max(1) as i64;
            let score = (conns * 100) / w;
            if score < best_score {
                best_score = score;
                best = Some(e.clone());
            }
        }
        best
    }
}

fn discover_default_route_ips() -> Vec<Ipv4Addr> {
    let out = Command::new("route")
        .args(["print", "-4", "0.0.0.0"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(out) = out else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    let mut in_active = false;
    for line in text.lines() {
        if line.contains("Active Routes:") {
            in_active = true;
            continue;
        }
        if in_active && line.trim_start().starts_with("====") {
            break;
        }
        if !in_active {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 5 || parts[0] != "0.0.0.0" || parts[1] != "0.0.0.0" {
            continue;
        }
        let gw = parts[2];
        let iface_ip = parts[3];
        let Ok(metric) = parts[4].parse::<u32>() else {
            continue;
        };
        if gw == "On-link"
            || metric > 500
            || iface_ip.starts_with("26.")
            || iface_ip.starts_with("127.")
            || iface_ip.starts_with("169.254.")
        {
            continue;
        }
        if let Ok(ip) = iface_ip.parse::<Ipv4Addr>() {
            if seen.insert(ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

fn probe_wan(ip: Ipv4Addr) -> bool {
    let targets = [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(104, 16, 132, 229),
    ];
    for t in targets {
        if connect_bound_v4(Some(ip), SocketAddrV4::new(t, 443), Duration::from_millis(2500), 65_536).is_ok() {
            return true;
        }
    }
    false
}

fn monitor_loop(pool: Arc<WanPool>, logger: Arc<Logger>) {
    let mut last_rx: HashMap<Ipv4Addr, u64> = HashMap::new();
    let mut last_urx: HashMap<Ipv4Addr, u64> = HashMap::new();
    let mut last_utx: HashMap<Ipv4Addr, u64> = HashMap::new();
    let mut stale_ticks: HashMap<Ipv4Addr, u32> = HashMap::new();
    let mut last_t = Instant::now();
    let mut tick: u64 = 0;

    loop {
        thread::sleep(Duration::from_secs(3));
        tick += 1;
        if tick.is_multiple_of(4) {
            pool.refresh();
        }
        let now = Instant::now();
        let dt = now.duration_since(last_t).as_secs_f64().max(0.1);
        last_t = now;

        let healthy = pool.healthy_snapshot();
        let udp_p = pool.udp_peers.load(Ordering::Relaxed);
        let mut tot_down = 0.0f64;
        let mut tot_udp = 0.0f64;
        let mut parts = Vec::with_capacity(healthy.len());

        for e in &healthy {
            let rx = e.rx_bytes.load(Ordering::Relaxed);
            let urx = e.udp_rx_bytes.load(Ordering::Relaxed);
            let utx = e.udp_tx_bytes.load(Ordering::Relaxed);

            let drx = rx.saturating_sub(*last_rx.get(&e.ip).unwrap_or(&rx));
            let durx = urx.saturating_sub(*last_urx.get(&e.ip).unwrap_or(&urx));
            let dutx = utx.saturating_sub(*last_utx.get(&e.ip).unwrap_or(&utx));
            last_rx.insert(e.ip, rx);
            last_urx.insert(e.ip, urx);
            last_utx.insert(e.ip, utx);

            let mbps = (drx as f64 * 8.0) / dt / 1_000_000.0;
            let umbps = (durx as f64 * 8.0) / dt / 1_000_000.0;
            let prev_ema = e.ema_mbps_x100.load(Ordering::Relaxed) as f64 / 100.0;
            let next_ema = if mbps > 0.5 { prev_ema * 0.85 + mbps * 0.15 } else { prev_ema * 0.97 };
            e.ema_mbps_x100.store((next_ema * 100.0) as u64, Ordering::Relaxed);

            let prev_peak = e.peak_mbps_x100.load(Ordering::Relaxed) as f64 / 100.0;
            let next_peak = if mbps > 1.0 {
                (prev_peak * 0.992).max(mbps).max(10.0)
            } else {
                prev_peak.max(10.0)
            };
            e.peak_mbps_x100.store((next_peak * 100.0) as u64, Ordering::Relaxed);

            tot_down += mbps;
            tot_udp += umbps;
            let conns = e.active_tcp.load(Ordering::Relaxed);
            parts.push(format!("{}({}tcp): {:.1} Mbps", e.ip, conns, mbps));

            if dutx > 10_240 && durx < 2_048 {
                let s = stale_ticks.entry(e.ip).or_insert(0);
                *s += 1;
                if *s >= 4 {
                    *s = 0;
                    e.udp_epoch.fetch_add(1, Ordering::Relaxed);
                    logger.log(&format!("[AUTO-HEAL] Rebinding UDP sockets for {} (TX={}B, RX={}B)", e.ip, dutx, durx));
                }
            } else {
                stale_ticks.insert(e.ip, 0);
            }
        }

        if tot_down > 0.02 {
            logger.log(&format!(
                "[DOWN {:.1} Mbps (uTP {:.1}) | {:.2} MB/s | {}uP] {}",
                tot_down,
                tot_udp,
                tot_down / 8.0,
                udp_p,
                parts.join(" | ")
            ));
        }
    }
}

fn socks5_reply(sock: &mut TcpStream, rep: u8, bind_ip: Ipv4Addr, bind_port: u16) -> io::Result<()> {
    let oct = bind_ip.octets();
    let pb = bind_port.to_be_bytes();
    let pkt = [5u8, rep, 0, 1, oct[0], oct[1], oct[2], oct[3], pb[0], pb[1]];
    sock.write_all(&pkt)
}

fn relay_pipe(mut src: TcpStream, mut dst: TcpStream, wan: Option<Arc<WanEntry>>, is_rx: bool) {
    let mut buf = [0u8; 131_072];
    loop {
        match src.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    break;
                }
                if let Some(ref w) = wan {
                    if is_rx {
                        w.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    } else {
                        w.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
        }
    }
    let _ = dst.shutdown(Shutdown::Write);
}

fn relay_tcp(client: TcpStream, remote: TcpStream, wan: Option<Arc<WanEntry>>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = remote.set_read_timeout(Some(Duration::from_secs(120)));
    if let (Ok(c_tx), Ok(r_tx)) = (client.try_clone(), remote.try_clone()) {
        let w_up = wan.clone();
        let up_handle = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || relay_pipe(c_tx, r_tx, w_up, false));
        relay_pipe(remote, client, wan.clone(), true);
        if let Ok(h) = up_handle {
            let _ = h.join();
        }
    }
    if let Some(w) = wan {
        w.active_tcp.fetch_sub(1, Ordering::Relaxed);
    }
}

struct WanUdpGroup {
    epoch: u64,
    sockets: Vec<Arc<UdpSocket>>,
}

struct UdpPeerEntry {
    wan_ip: Ipv4Addr,
    last_seen_s: u32,
}

#[inline]
fn pack_v4_addr(addr: SocketAddr) -> u64 {
    match addr {
        SocketAddr::V4(v4) => ((u32::from(*v4.ip()) as u64) << 16) | (v4.port() as u64) | (1u64 << 48),
        SocketAddr::V6(_) => 0,
    }
}

#[inline]
fn unpack_v4_addr(packed: u64) -> Option<SocketAddrV4> {
    if packed == 0 {
        return None;
    }
    let ip = Ipv4Addr::from(((packed >> 16) & 0xffff_ffff) as u32);
    let port = (packed & 0xffff) as u16;
    Some(SocketAddrV4::new(ip, port))
}

fn spawn_wan_udp(
    entry: &Arc<WanEntry>,
    target_epoch: u64,
    stop: &Arc<AtomicU32>,
    client_udp: &Arc<UdpSocket>,
    client_peer_packed: &Arc<AtomicU64>,
) -> Option<Vec<Arc<UdpSocket>>> {
    let mut socks = Vec::with_capacity(UDP_PORTS_PER_WAN);
    for _ in 0..UDP_PORTS_PER_WAN {
        if let Ok(us) = UdpSocket::bind(SocketAddrV4::new(entry.ip, 0)) {
            configure_udp_socket(us.as_raw_socket(), UDP_SOCK_BUF_SIZE);
            let us_arc = Arc::new(us);
            socks.push(us_arc.clone());

            let stop_rx = stop.clone();
            let c_udp = client_udp.clone();
            let c_peer = client_peer_packed.clone();
            let ent = entry.clone();
            let _ = thread::Builder::new().stack_size(256 * 1024).spawn(move || {
                // 10-byte SOCKS5 UDP header headroom avoids per-packet allocation/memcpy.
                let mut buf = [0u8; 65_546];
                let _ = us_arc.set_read_timeout(Some(Duration::from_millis(500)));
                while stop_rx.load(Ordering::Relaxed) == 0
                    && ent.udp_epoch.load(Ordering::Relaxed) == target_epoch
                {
                    match us_arc.recv_from(&mut buf[10..]) {
                        Ok((n, SocketAddr::V4(src_v4))) => {
                            if let Some(caddr) = unpack_v4_addr(c_peer.load(Ordering::Relaxed)) {
                                let oct = src_v4.ip().octets();
                                let pb = src_v4.port().to_be_bytes();
                                buf[0] = 0;
                                buf[1] = 0;
                                buf[2] = 0;
                                buf[3] = 1;
                                buf[4..8].copy_from_slice(&oct);
                                buf[8..10].copy_from_slice(&pb);
                                let _ = c_udp.send_to(&buf[..10 + n], caddr);
                                ent.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                ent.udp_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                                continue;
                            }
                            if stop_rx.load(Ordering::Relaxed) != 0 {
                                break;
                            }
                        }
                    }
                }
            });
        }
    }
    if socks.is_empty() {
        None
    } else {
        Some(socks)
    }
}

fn handle_udp_associate(mut client_sock: TcpStream, pool: Arc<WanPool>, logger: Arc<Logger>) {
    let client_udp = match UdpSocket::bind("127.0.0.1:0") {
        Ok(s) => s,
        Err(_) => {
            let _ = socks5_reply(&mut client_sock, 1, Ipv4Addr::UNSPECIFIED, 0);
            return;
        }
    };
    configure_udp_socket(client_udp.as_raw_socket(), UDP_SOCK_BUF_SIZE);
    let local_udp_port = client_udp.local_addr().map(|a| a.port()).unwrap_or(0);
    let client_udp = Arc::new(client_udp);
    let client_peer_packed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicU32::new(0));

    let wan_groups: Arc<Mutex<HashMap<Ipv4Addr, WanUdpGroup>>> = Arc::new(Mutex::new(HashMap::new()));

    let init_wans = pool.all_plus_healthy();
    {
        let mut wg = wan_groups.lock().unwrap();
        for e in &init_wans {
            let ep = e.udp_epoch.load(Ordering::Relaxed);
            if let Some(socks) = spawn_wan_udp(e, ep, &stop, &client_udp, &client_peer_packed) {
                wg.insert(e.ip, WanUdpGroup { epoch: ep, sockets: socks });
            }
        }
    }

    if wan_groups.lock().unwrap().is_empty() {
        logger.log("UDP ASSOCIATE failed: no bound WAN UDP sockets");
        let _ = socks5_reply(&mut client_sock, 1, Ipv4Addr::UNSPECIFIED, 0);
        return;
    }

    if socks5_reply(&mut client_sock, 0, Ipv4Addr::new(127, 0, 0, 1), local_udp_port).is_err() {
        stop.store(1, Ordering::Relaxed);
        return;
    }

    let stop_tx = stop.clone();
    let c_udp_rx = client_udp.clone();
    let c_peer_w = client_peer_packed.clone();
    let pool_tx = pool.clone();
    let wan_groups_tx = wan_groups.clone();

    let tx_handle = thread::Builder::new().stack_size(512 * 1024).spawn(move || {
        let mut buf = [0u8; 65_536];
        let _ = c_udp_rx.set_read_timeout(Some(Duration::from_millis(500)));
        let start = Instant::now();
        let mut last_sync_ms: u128 = 0;
        let mut last_prune_s: u32 = 0;
        let mut last_c_packed: u64 = 0;
        let mut live_wheel: Vec<(Ipv4Addr, Arc<WanEntry>, Vec<Arc<UdpSocket>>)> = Vec::new();
        let mut live_set: HashSet<Ipv4Addr> = HashSet::new();
        let mut peer_map: HashMap<(u32, u16), UdpPeerEntry> = HashMap::with_capacity(8192);
        let mut rr: usize = 0;

        while stop_tx.load(Ordering::Relaxed) == 0 {
            let (n, src_addr) = match c_udp_rx.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) => {
                    if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                        continue;
                    }
                    break;
                }
            };
            let packed = pack_v4_addr(src_addr);
            if packed != 0 && packed != last_c_packed {
                last_c_packed = packed;
                c_peer_w.store(packed, Ordering::Relaxed);
            }
            if n < 10 || buf[2] != 0 {
                continue;
            }
            let (dst_ip, dst_port, payload_off) = match buf[3] {
                1 => {
                    let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                    let port = u16::from_be_bytes([buf[8], buf[9]]);
                    (ip, port, 10)
                }
                3 => {
                    let dlen = buf[4] as usize;
                    if n < 7 + dlen {
                        continue;
                    }
                    let host = String::from_utf8_lossy(&buf[5..5 + dlen]);
                    let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
                    let Ok(mut addrs) = (host.as_ref(), port).to_socket_addrs() else {
                        continue;
                    };
                    let Some(SocketAddr::V4(v4)) = addrs.find(|a| a.is_ipv4()) else {
                        continue;
                    };
                    (*v4.ip(), port, 7 + dlen)
                }
                _ => continue,
            };

            let elapsed = start.elapsed();
            let now_ms = elapsed.as_millis();
            let now_s = elapsed.as_secs() as u32;

            if live_wheel.is_empty() || now_ms.saturating_sub(last_sync_ms) >= 1000 {
                last_sync_ms = now_ms;
                let weighted = pool_tx.weighted_healthy();
                let mut new_wheel = Vec::with_capacity(weighted.len());
                let mut new_set = HashSet::new();

                {
                    let mut wg = wan_groups_tx.lock().unwrap();
                    for e in &weighted {
                        let ep = e.udp_epoch.load(Ordering::Relaxed);
                        let need_rebind = match wg.get(&e.ip) {
                            Some(g) => g.epoch != ep || g.sockets.is_empty(),
                            None => true,
                        };
                        if need_rebind {
                            if let Some(socks) = spawn_wan_udp(e, ep, &stop_tx, &c_udp_rx, &c_peer_w) {
                                wg.insert(e.ip, WanUdpGroup { epoch: ep, sockets: socks });
                            }
                        }
                        if let Some(g) = wg.get(&e.ip) {
                            if !g.sockets.is_empty() {
                                new_set.insert(e.ip);
                                new_wheel.push((e.ip, e.clone(), g.sockets.clone()));
                            }
                        }
                    }
                }

                // Rebalance 1/N active entries if a late WAN joins.
                if !live_set.is_empty() {
                    let joined: Vec<Ipv4Addr> = new_set.difference(&live_set).copied().collect();
                    if !joined.is_empty() {
                        let step = new_set.len().max(2);
                        for (idx, v) in peer_map.values_mut().enumerate() {
                            if idx % step == 0 {
                                v.wan_ip = joined[idx % joined.len()];
                            }
                        }
                    }
                }

                live_wheel = new_wheel;
                live_set = new_set;
            }

            if now_s.saturating_sub(last_prune_s) >= 10 {
                last_prune_s = now_s;
                peer_map.retain(|_, v| now_s.saturating_sub(v.last_seen_s) <= UDP_PEER_TTL_SECS);
                pool_tx.udp_peers.store(peer_map.len(), Ordering::Relaxed);
            }

            if live_wheel.is_empty() {
                continue;
            }

            let ip_u32 = u32::from(dst_ip);
            let pk = (ip_u32, dst_port);
            let mut chosen_pos = None;

            if let Some(entry) = peer_map.get_mut(&pk) {
                if live_set.contains(&entry.wan_ip) {
                    entry.last_seen_s = now_s;
                    if let Some(pos) = live_wheel.iter().position(|(ip, _, _)| *ip == entry.wan_ip) {
                        chosen_pos = Some(pos);
                    }
                }
            }

            let pos = match chosen_pos {
                Some(p) => p,
                None => {
                    if peer_map.len() >= UDP_MAX_PEERS {
                        peer_map.retain(|_, v| now_s.saturating_sub(v.last_seen_s) <= 10);
                    }
                    let idx = rr % live_wheel.len();
                    rr = rr.wrapping_add(1);
                    let wan_ip = live_wheel[idx].0;
                    peer_map.insert(pk, UdpPeerEntry { wan_ip, last_seen_s: now_s });
                    pool_tx.udp_peers.store(peer_map.len(), Ordering::Relaxed);
                    idx
                }
            };

            let (_, ref ent, ref socks) = live_wheel[pos];
            // Spread common default ports (e.g. :6881) evenly across all 16 UDP sockets per WAN.
            let sock_idx = ((ip_u32 as usize).wrapping_mul(2_654_435_761) ^ (dst_port as usize)) % socks.len();
            let us = &socks[sock_idx];
            let payload = &buf[payload_off..n];
            if us.send_to(payload, SocketAddrV4::new(dst_ip, dst_port)).is_ok() {
                ent.tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                ent.udp_tx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
        }
    });

    // Control TCP stream must remain open until qBittorrent closes UDP ASSOCIATE.
    let _ = client_sock.set_read_timeout(None);
    let mut ctrl = [0u8; 256];
    while let Ok(n) = client_sock.read(&mut ctrl) {
        if n == 0 {
            break;
        }
    }

    stop.store(1, Ordering::Relaxed);
    pool.udp_peers.store(0, Ordering::Relaxed);
    if let Ok(h) = tx_handle {
        let _ = h.join();
    }
}

fn resolve_v4(host: &str, port: u16) -> Option<SocketAddrV4> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(SocketAddrV4::new(ip, port));
    }
    let mut addrs = (host, port).to_socket_addrs().ok()?;
    addrs.find_map(|a| match a {
        SocketAddr::V4(v4) => Some(v4),
        SocketAddr::V6(_) => None,
    })
}

fn dial_balanced_tcp(pool: &WanPool, dst_v4: SocketAddrV4, port: u16) -> Option<(TcpStream, Option<Arc<WanEntry>>)> {
    let is_service_port = matches!(port, 80 | 443 | 8080 | 8443 | 27015..=27050);
    let conn_timeout = if is_service_port {
        Duration::from_millis(4000)
    } else {
        Duration::from_millis(1500)
    };

    let primary = pool.pick_wan_for_tcp();
    let mut attempts: Vec<Option<Arc<WanEntry>>> = Vec::new();
    if let Some(ref p) = primary {
        attempts.push(Some(p.clone()));
    }
    if is_service_port {
        for cand in pool.healthy_snapshot() {
            if primary.as_ref().is_none_or(|p| p.ip != cand.ip) {
                attempts.push(Some(cand));
            }
        }
    }
    if attempts.is_empty() {
        attempts.push(None);
    }

    for candidate in attempts {
        let local_ip = candidate.as_ref().map(|w| w.ip);
        if let Ok(s) = connect_bound_v4(local_ip, dst_v4, conn_timeout, TCP_BUF_SIZE as i32) {
            if let Some(ref w) = candidate {
                w.active_tcp.fetch_add(1, Ordering::Relaxed);
            }
            return Some((s, candidate));
        }
    }
    None
}

fn parse_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if !h.is_empty() {
            if let Ok(p) = p_str.parse::<u16>() {
                return Some((h.to_string(), p));
            }
        }
    }
    if trimmed.is_empty() {
        None
    } else {
        Some((trimmed.to_string(), default_port))
    }
}

fn handle_http_proxy(mut client: TcpStream, first_byte: u8, pool: Arc<WanPool>) {
    let mut buf = Vec::with_capacity(2048);
    buf.push(first_byte);
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() >= 16_384 {
            return;
        }
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            return;
        };
        let Some(dst_v4) = resolve_v4(&host, port) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        };
        let Some((remote, chosen)) = dial_balanced_tcp(&pool, dst_v4, port) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        };
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
            if let Some(ref w) = chosen {
                w.active_tcp.fetch_sub(1, Ordering::Relaxed);
            }
            return;
        }
        relay_tcp(client, remote, chosen);
        return;
    }

    // Plain HTTP proxy request (e.g. GET http://host[:port]/path HTTP/1.1).
    let (host_port_raw, origin_path) = if let Some(rest) = target.strip_prefix("http://") {
        match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        }
    } else {
        let host_hdr = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("Host").then(|| v.trim())
            })
            .unwrap_or("");
        (host_hdr, target)
    };

    let Some((host, port)) = parse_host_port(host_port_raw, 80) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    };
    let Some(dst_v4) = resolve_v4(&host, port) else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    };
    let Some((mut remote, chosen)) = dial_balanced_tcp(&pool, dst_v4, port) else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
        return;
    };

    let mut out_req = format!("{method} {origin_path} {version}\r\n");
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Proxy-Connection") {
                out_req.push_str("Connection:");
                out_req.push_str(v);
                out_req.push_str("\r\n");
                continue;
            }
        }
        out_req.push_str(line);
        out_req.push_str("\r\n");
    }
    out_req.push_str("\r\n");

    let write_ok = remote.write_all(out_req.as_bytes()).is_ok()
        && (buf.len() <= header_end || remote.write_all(&buf[header_end..]).is_ok());
    if !write_ok {
        if let Some(ref w) = chosen {
            w.active_tcp.fetch_sub(1, Ordering::Relaxed);
        }
        return;
    }
    relay_tcp(client, remote, chosen);
}

fn handle_client(mut client: TcpStream, pool: Arc<WanPool>, logger: Arc<Logger>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    configure_tcp_socket(client.as_raw_socket(), (TCP_BUF_SIZE * 2) as i32);

    let mut first = [0u8; 1];
    if client.read_exact(&mut first).is_err() {
        return;
    }
    if first[0] != 5 {
        handle_http_proxy(client, first[0], pool);
        return;
    }

    let mut nmethods_buf = [0u8; 1];
    if client.read_exact(&mut nmethods_buf).is_err() {
        return;
    }
    let mut methods = vec![0u8; nmethods_buf[0] as usize];
    if client.read_exact(&mut methods).is_err() {
        return;
    }
    if client.write_all(&[5, 0]).is_err() {
        return;
    }

    let mut req = [0u8; 4];
    if client.read_exact(&mut req).is_err() {
        return;
    }
    let cmd = req[1];
    let atyp = req[3];

    let target_ip: Option<Ipv4Addr>;
    let target_host: String;
    match atyp {
        1 => {
            let mut ipb = [0u8; 4];
            if client.read_exact(&mut ipb).is_err() {
                return;
            }
            let ip = Ipv4Addr::from(ipb);
            target_ip = Some(ip);
            target_host = ip.to_string();
        }
        3 => {
            let mut dlen = [0u8; 1];
            if client.read_exact(&mut dlen).is_err() {
                return;
            }
            let mut hb = vec![0u8; dlen[0] as usize];
            if client.read_exact(&mut hb).is_err() {
                return;
            }
            target_ip = None;
            target_host = String::from_utf8_lossy(&hb).into_owned();
        }
        4 => {
            let mut skip = [0u8; 18];
            let _ = client.read_exact(&mut skip);
            let _ = socks5_reply(&mut client, 8, Ipv4Addr::UNSPECIFIED, 0);
            return;
        }
        _ => {
            let _ = socks5_reply(&mut client, 8, Ipv4Addr::UNSPECIFIED, 0);
            return;
        }
    }

    let mut pb = [0u8; 2];
    if client.read_exact(&mut pb).is_err() {
        return;
    }
    let port = u16::from_be_bytes(pb);

    if cmd == 3 {
        handle_udp_associate(client, pool, logger);
        return;
    }
    if cmd != 1 {
        let _ = socks5_reply(&mut client, 7, Ipv4Addr::UNSPECIFIED, 0);
        return;
    }

    let dst_v4 = match target_ip {
        Some(ip) => SocketAddrV4::new(ip, port),
        None => match resolve_v4(&target_host, port) {
            Some(v4) => v4,
            None => {
                let _ = socks5_reply(&mut client, 4, Ipv4Addr::UNSPECIFIED, 0);
                return;
            }
        },
    };

    let Some((remote, chosen)) = dial_balanced_tcp(&pool, dst_v4, port) else {
        let _ = socks5_reply(&mut client, 4, Ipv4Addr::UNSPECIFIED, 0);
        return;
    };

    if socks5_reply(&mut client, 0, Ipv4Addr::UNSPECIFIED, 0).is_err() {
        if let Some(ref w) = chosen {
            w.active_tcp.fetch_sub(1, Ordering::Relaxed);
        }
        return;
    }

    relay_tcp(client, remote, chosen);
}

struct CliConfig {
    port: u16,
    log_path: String,
    silent: bool,
    redirect_patterns: Vec<String>,
    redirector_dll: String,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

type AioDialFn = unsafe extern "C" fn(i32, *const u16) -> bool;
type AioInitFn = unsafe extern "C" fn() -> bool;
type AioFreeFn = unsafe extern "C" fn() -> bool;

unsafe extern "system" fn console_ctrl_cleanup(_ctrl_type: u32) -> i32 {
    let raw = REDIR_FREE_PTR.swap(0, Ordering::AcqRel);
    if raw != 0 {
        let free_fn: AioFreeFn = std::mem::transmute(raw);
        let _ = free_fn();
    }
    0
}

struct RedirectorGuard {
    hmod: isize,
}

impl RedirectorGuard {
    fn start(
        dll_path: &str,
        proxy_host: &str,
        proxy_port: u16,
        patterns: &[String],
        logger: &Logger,
    ) -> Option<Self> {
        let dll_w = to_wide_null(dll_path);
        let hmod = unsafe { LoadLibraryExW(dll_w.as_ptr(), 0, LOAD_WITH_ALTERED_SEARCH_PATH) };
        if hmod == 0 {
            logger.log(&format!("[REDIRECTOR] Failed to load {dll_path}"));
            return None;
        }

        let dial_ptr = unsafe { GetProcAddress(hmod, c"aio_dial".as_ptr()) };
        let init_ptr = unsafe { GetProcAddress(hmod, c"aio_init".as_ptr()) };
        let free_ptr = unsafe { GetProcAddress(hmod, c"aio_free".as_ptr()) };
        if dial_ptr.is_null() || init_ptr.is_null() || free_ptr.is_null() {
            logger.log("[REDIRECTOR] Missing aio_dial/aio_init/aio_free exports");
            unsafe {
                FreeLibrary(hmod);
            }
            return None;
        }

        let aio_dial: AioDialFn = unsafe { std::mem::transmute(dial_ptr) };
        let aio_init: AioInitFn = unsafe { std::mem::transmute(init_ptr) };

        let dial = |code: i32, val: &str| -> bool {
            let w = to_wide_null(val);
            unsafe { aio_dial(code, w.as_ptr()) }
        };

        let port_str = proxy_port.to_string();
        // Netch 1.9.7 NameList enum: route only matching external TCP streams; skip UDP/DNS/LAN/loopback.
        let mut ok = dial(0, "false")
            && dial(1, "false")
            && dial(2, "false")
            && dial(3, "false")
            && dial(4, "true")
            && dial(5, "false")
            && dial(6, "false")
            && dial(12, proxy_host)
            && dial(13, &port_str)
            && dial(14, "")
            && dial(15, "")
            && dial(16, "")
            && dial(18, r"[Tt]orrent_balancer\.exe$");
        for pat in patterns {
            ok = ok && dial(17, pat);
        }

        if !ok || !unsafe { aio_init() } {
            logger.log("[REDIRECTOR] aio_init failed (is netfilter2 active or Netch already running?)");
            unsafe {
                FreeLibrary(hmod);
            }
            return None;
        }

        REDIR_FREE_PTR.store(free_ptr as usize, Ordering::Release);
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_cleanup), 1);
        }
        logger.log(&format!(
            "[REDIRECTOR] netfilter2 TCP interception active -> {}:{} (patterns: {})",
            proxy_host,
            proxy_port,
            patterns.join(", ")
        ));
        Some(Self { hmod })
    }
}

impl Drop for RedirectorGuard {
    fn drop(&mut self) {
        let raw = REDIR_FREE_PTR.swap(0, Ordering::AcqRel);
        if raw != 0 {
            unsafe {
                let free_fn: AioFreeFn = std::mem::transmute(raw);
                let _ = free_fn();
            }
        }
        if self.hmod != 0 {
            unsafe {
                FreeLibrary(self.hmod);
            }
        }
    }
}

fn default_log_path() -> String {
    std::env::var("TORRENT_BALANCER_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_LOG_FILE.to_string())
}

fn default_redirector_dll() -> String {
    if let Ok(v) = std::env::var("NETFILTER_REDIRECTOR_DLL") {
        if !v.trim().is_empty() {
            return v;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local = dir.join(DEFAULT_REDIRECTOR_DLL);
            if local.is_file() {
                return local.to_string_lossy().into_owned();
            }
        }
    }
    DEFAULT_REDIRECTOR_DLL.to_string()
}

fn parse_cli_from<I: Iterator<Item = String>>(mut args: I) -> CliConfig {
    let mut cfg = CliConfig {
        port: LISTEN_PORT,
        log_path: default_log_path(),
        silent: false,
        redirect_patterns: Vec::new(),
        redirector_dll: default_redirector_dll(),
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse::<u16>() {
                        cfg.port = p;
                    }
                }
            }
            "--log" => {
                if let Some(v) = args.next() {
                    cfg.log_path = v;
                }
            }
            "--silent" => cfg.silent = true,
            "--redirect-steam" => cfg.redirect_patterns.push(r"[Ss]team\.exe$".to_string()),
            "--redirect" => {
                if let Some(v) = args.next() {
                    cfg.redirect_patterns.push(v);
                }
            }
            "--redirector-dll" => {
                if let Some(v) = args.next() {
                    cfg.redirector_dll = v;
                }
            }
            _ => {}
        }
    }
    cfg
}

fn parse_cli() -> CliConfig {
    parse_cli_from(std::env::args().skip(1))
}

fn main() {
    disable_console_quick_edit();
    let cfg = parse_cli();
    let logger = Arc::new(Logger::new(&cfg.log_path, cfg.silent));

    let listener = TcpListener::bind((LISTEN_HOST, cfg.port))
        .unwrap_or_else(|e| panic!("Failed to bind SOCKS5 listener on {LISTEN_HOST}:{}: {e}", cfg.port));
    let pool = Arc::new(WanPool::new());

    logger.log(&format!("Multi-WAN Native Rust SOCKS5 Balancer listening on {}:{}", LISTEN_HOST, cfg.port));
    for e in pool.all_plus_healthy() {
        logger.log(&format!("  Active WAN IP -> {}", e.ip));
    }

    let _redirector = if cfg.redirect_patterns.is_empty() {
        None
    } else {
        RedirectorGuard::start(&cfg.redirector_dll, LISTEN_HOST, cfg.port, &cfg.redirect_patterns, &logger)
    };

    let pool_mon = pool.clone();
    let log_mon = logger.clone();
    thread::spawn(move || monitor_loop(pool_mon, log_mon));

    for client in listener.incoming().flatten() {
        let p = pool.clone();
        let l = logger.clone();
        let _ = thread::Builder::new()
            .stack_size(384 * 1024)
            .spawn(move || handle_client(client, p, l));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wan_weight_stays_bounded_and_scales_with_throughput() {
        let slow = WanEntry::new(Ipv4Addr::new(10, 0, 0, 1));
        slow.peak_mbps_x100.store(500, Ordering::Relaxed);
        slow.ema_mbps_x100.store(500, Ordering::Relaxed);
        assert_eq!(slow.weight(), 2);

        let fast = WanEntry::new(Ipv4Addr::new(10, 0, 0, 2));
        fast.peak_mbps_x100.store(4500, Ordering::Relaxed);
        fast.ema_mbps_x100.store(4000, Ordering::Relaxed);
        assert_eq!(fast.weight(), 7);
    }

    #[test]
    fn cli_parser_supports_port_redirect_and_silent() {
        let args = vec![
            "--port".to_string(),
            "10800".to_string(),
            "--silent".to_string(),
            "--redirect-steam".to_string(),
            "--redirect".to_string(),
            r"[Qq]bittorrent\.exe$".to_string(),
            "--redirector-dll".to_string(),
            "custom/Redirector.bin".to_string(),
        ];
        let cfg = parse_cli_from(args.into_iter());
        assert_eq!(cfg.port, 10800);
        assert!(cfg.silent);
        assert_eq!(cfg.redirector_dll, "custom/Redirector.bin");
        assert_eq!(cfg.redirect_patterns.len(), 2);
    }

    #[test]
    fn wide_string_has_trailing_null() {
        let w = to_wide_null("abc");
        assert_eq!(w, vec![97, 98, 99, 0]);
    }
}
