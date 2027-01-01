# zero-proto

**English** | [Русский](README.ru.md)

The `zero://` protocol v1.0 in Rust. The standard is `SPEC.md`; plans for v2.0 are in `ROADMAP-v2.md`.

This is our New Year's gift to people: an open specification and a free implementation. Take it, study it, and build your own programs — the code is under AGPL-3.0 and will forever remain shared and free for everyone.

Requires Rust 1.89 or newer. The `zero-node` utility publishes pages and files, serves them, and downloads them from other nodes verifying signatures and the Merkle tree.

> **Status (0.1.0):** a LAN-first release. Signed pages/files, chunk transfer, mDNS discovery and subscriptions work today. DHT-based global addressing, NAT traversal, relay and mesh/BLE transport are specified in `SPEC.md` and in development — they are not part of the 0.1.0 experience, so today you reach a node by local discovery or an explicit `HOST:PORT`. See `zero-proto-audit.md` for the honest gap list and `ROADMAP-v2.md` for plans.

| Command | What it does |
|---|---|
| `publish FILE [PATH]` | publishes a file; without a path it is the home page |
| `unpublish PATH` | deletes a page with a signed tombstone |
| `listen [HOST:PORT] [--hidden]` | serves published content, port 7777 by default |
| `nearby` | shows nodes in your Wi-Fi network |
| `get [HOST:PORT] zero://… [-o FILE]` | downloads a page and shows it or saves it to a file |
| `connect [HOST:PORT] zero://…` | measures the latency to a node |
| `watch [HOST:PORT] zero://…` | follows a page and shows every update |
| `wiki TITLE` | shows a Wikipedia article as a ZeroText page (Wikipedia bridge) |
| `wiki-import TITLE [PATH]` | fetches a Wikipedia article and publishes it here (default path `/wiki/<title>`) |
| `browse [ADDRESS]` | minimal terminal browser: address bar, links, history, unified Wikipedia + archive.org search |
| `ui` | interactive viewer for the ZeroUI demo tree (Tab, Enter, Ctrl+C) |
| `id` | shows this node's address |

`.zt` and `.md` files count as ZeroText pages. You can publish while `listen` is
running: the new version is served immediately. An interrupted download resumes
where it stopped. A node serves only what it published itself.

`watch` opens a long-lived connection and shows the new version of a page as soon
as its owner republishes it — nothing needs to be downloaded again. It works only
between new nodes (HELLO bit `0x2`); with an old node, `watch` honestly reports
that subscriptions are not supported.

On top of protocol v1.0.14 sit the v2.0 library layers (`ROADMAP-v2.md`, crate
0.1.0): a capability permission model (`capability`), a WebAssembly sandbox
(`wasm`), a declarative UI and its terminal renderer (`ui`, demo via the `ui`
command above), a real-time datagram channel over QUIC (`stream`), web Reader
Mode (`webbridge`), and a client for local AI inference (`ai`). They do not
change the wire protocol: an old node still connects as before.

Without `HOST:PORT` a node is found on the local network via mDNS, up to 10 s.
Connections go over QUIC, or over TCP on the same port if UDP does not pass.
While `listen` runs, the node's `zero://` address is visible to everyone on the
network; `--hidden` disables that. The `connect` command prints the HELLO
result: `minor 1` for new nodes and "base version v1.0" for nodes without HELLO.
If both nodes agreed on the parallel-streams bit (`0x1`), a large file downloads
over several streams of one QUIC connection at once; with an old node the
download uses a single stream, as before. Subscriptions (`watch`) require the
second bit (`0x2`): `connect` shows `0x3` when both are agreed.

## Phone (Termux)

Install Termux from F-Droid or GitHub. Unpack into your home directory, not
`/sdcard`: Android does not allow running programs there.

```sh
pkg update && pkg install rust unzip
termux-setup-storage        # once: access to Downloads
cd ~ && unzip ~/storage/downloads/zero-proto.zip && cd zero-proto
cargo run --release -- get zero://KEY
```

The first build takes a few minutes. Stop with Ctrl+C.

Updating over an old version (keys in `~/.zero-node` are preserved):

```sh
cd ~ && rm -rf zero-proto/src && unzip -o ~/storage/downloads/zero-proto.zip
```

## Computer

```sh
cargo run --release -- publish index.zt
cargo run --release -- listen
```

`publish` prints the page address `zero://…`. Both devices must be on the same
Wi-Fi network. The firewall must allow UDP 7777 and 5353, and TCP 7777:

- **Windows** asks for permission on the first `listen`: allow private networks.
  If no window appeared, run in PowerShell as administrator:

  ```powershell
  New-NetFirewallRule -DisplayName zero-udp -Direction Inbound -Protocol UDP -LocalPort 7777,5353 -Action Allow
  New-NetFirewallRule -DisplayName zero-tcp -Direction Inbound -Protocol TCP -LocalPort 7777 -Action Allow
  ```

- **Linux with ufw:** `sudo ufw allow 7777 && sudo ufw allow 5353/udp`

## If it does not connect

| Message | What to check |
|---|---|
| `node not found` | different networks, guest Wi-Fi, firewall, phone screen off; try with `HOST:PORT` |
| `no local network` | Wi-Fi is off, only mobile internet is available |
| `autodiscovery doesn't work` | port 5353 is taken by another program; the node is reachable via `HOST:PORT` |
| `host name not found` | a typo in the name, no internet, or the tunnel already closed |
| `connection refused` | the node is not running, or the port is wrong |
| `handshake took longer than 10 s` | firewall, guest Wi-Fi, or a different network |
| `connected to a different identity` | a typo in `zero://…`, or a different node at that address |
| `the peer answered: NOT_FOUND` | the node has no such page: check the path |
| `resource is deleted` | the owner deleted the page |
| `stale manifest` | the node serves a version older than the one you already saw |
| `the peer closed the connection` | the node was stopped, or the tunnel closed |

Keys and state live in `~/.zero-node`. Do not copy that directory to another
device: the copies would share the SEQ counter. A second node on the same
computer needs its own directory: `--dir PATH`.

## Tests

```sh
cargo test --release
```
