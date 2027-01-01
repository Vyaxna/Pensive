<p align="center">
  <img src="assets/logo.png" alt="" width="88" height="88">
</p>

<h1 align="center">Pensive</h1>

<p align="center">
  A lightweight VPN panel written in Rust for Linux servers with limited resources.
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#supported-protocols">Protocols</a> ·
  <a href="#deployment">Deployment</a> ·
  <a href="#requirements">Requirements</a>
</p>

## Features

- Manage multiple protocols from one dashboard.
- Control access with an IP allowlist, a username and password, or either method.
- Manage server resources automatically.
- Limit downloads to leave bandwidth available for gaming and streaming.

## Supported protocols

- VLESS
- XHTTP
- SOCKS4 / SOCKS5
- HTTP / HTTPS
- MTProto
- TrustTunnel

## Deployment

1. Download `Parsa-Linux-x86_64-musl.zip` from [Releases](https://github.com/Vyaxna/Pensive/releases).
2. Upload the package ZIP to your server and extract its contents.
3. Set the startup command to `sh start.sh` and start the server.
4. On a fresh install, sign in to the panel with the default username `Parsa` and the generated password in `data/initial_admin_password.txt`.

## Requirements

- Linux on x86_64
- Writable storage
- An available TCP port
- No root privileges required
