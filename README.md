# DNS Tunnel VPN (Test Edition)

Simple, genuine DNS Tunnel VPN with:
- **Rust DNS Tunnel Server** (`server/`): UDP DNS (`TXT` + `EDNS0`), Base32 QNAME upstream, Base64url TXT downstream, X25519 + HKDF-SHA256 + ChaCha20-Poly1305 AEAD, 64-packet replay window, and `/dev/net/tun` (`10.66.0.1/24`) IPv4 gateway.
- **Android Client** (`android/`): Kotlin + Jetpack Compose + `VpnService` with a Connect/Disconnect button and live byte counters.

## 1. Run the Rust Server

```bash
cd server
cargo test

# Run with real TUN gateway (requires root / CAP_NET_ADMIN):
sudo TUNNEL_PSK="dnstunnel-test-psk" DNS_BIND="0.0.0.0:5353" TUNNEL_DOMAIN="t.example.com" cargo run --release

# Or DNS-only test mode (no TUN device):
TUN_ENABLE=false DNS_BIND="0.0.0.0:5353" cargo run
```

For real Internet forwarding through `tun0`, enable IPv4 forwarding and NAT on the server host:
```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.66.0.0/24 -o eth0 -j MASQUERADE
```

## 2. Run the Android App

Open `android/` in Android Studio (or build with Gradle if Android SDK is installed):
- Default Server IP `10.0.2.2` connects from the Android Emulator to the host machine's `5353` port.
- Tap **Connect**, approve the Android VPN permission dialog, and traffic routes through the encrypted DNS tunnel.
