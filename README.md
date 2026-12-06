# torrent-balancer-rs

Zero-dependency Windows multi-WAN SOCKS5 TCP + UDP load balancer and transparent per-process traffic redirector written in Rust.

## What it does

- Discovers all active IPv4 default-route interfaces on Windows and health-probes each WAN path continuously.
- Balances outbound SOCKS5 `CONNECT` (TCP) and `UDP ASSOCIATE` (uTP / tracker / DHT) sessions across healthy WAN IPs using throughput-weighted scoring (`ema_mbps` + decaying peak Mbps with bounded weights so slower links stay active).
- Allocates 16 bound UDP sockets per WAN interface with lock-free atomic counters to avoid single-socket contention during swarm bursts.
- Optionally loads Netch's `netfilter2` `Redirector.bin` (`aio_dial` / `aio_init` / `aio_free`) to transparently intercept target processes such as `steam.exe` or `qbittorrent.exe` without touching system-wide routing.

## Build

Requires Rust (`cargo`) on Windows (links directly against `ws2_32` and `kernel32`):

```bash
cargo build --release
```

Run tests:

```bash
cargo test
```

## Usage

Run as a standalone SOCKS5 proxy (default `127.0.0.1:8898`):

```bash
torrent_balancer.exe --port 8898
```

Transparently redirect a process via `Redirector.bin` (requires netfilter2 driver):

```bash
torrent_balancer.exe --port 10800 --redirect-steam --redirector-dll path\to\Redirector.bin
```

Custom regex process matching:

```bash
torrent_balancer.exe --port 10800 --redirect "[Qq]bittorrent\.exe$" --log balancer.log
```

Environment overrides:
- `TORRENT_BALANCER_LOG`: default log file path (defaults to `torrent_balancer.log`).
- `NETFILTER_REDIRECTOR_DLL`: default path to `Redirector.bin`.

## License

MIT
