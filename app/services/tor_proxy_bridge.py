"""
TorLoader - LAN-Only Tor Bridge Proxy (SOCKS5 + HTTP/HTTPS Proxy -> Local Tor 127.0.0.1:9050)

Why this exists:
1. Avoids modifying Debian's /etc/tor/torrc SocksPort (zero EADDRINUSE conflicts with defaults-torrc).
   Binds 0.0.0.0:9052 AND <local_lan_ip>:9050 (coexisting cleanly with Tor on 127.0.0.1:9050 so all
   Companion Extension versions work out of the box).
2. Strict RFC1918 / loopback / Tailscale LAN IP enforcement in Python before reading a single byte.
3. Injects Tor IsolateSOCKSAuth credentials (`tl_popup_gen<N>_g<salt>:torloader`) upstream into
   127.0.0.1:9050, which Chrome's PAC script cannot do natively — guaranteeing:
   - Instant, 0-cooldown Tor exit rotation whenever the user clicks '⚡ New Tor Circuit' in the popup
     (increments <N> AND severs active bridge TCP sockets so Chrome cannot reuse HTTP/2 keep-alive!).
   - 100% identical Tor exit IP between the CAPTCHA popup and DownloadEngine (`raw_user:tl_popup_gen<N>...`).
4. Sends RFC-compliant SOCKS5 / HTTP error replies when an upstream target fails so Chromium never
   blacklists the proxy in its 5-minute bad-proxy retry cache.
"""
import ipaddress
import logging
import os
import select
import socket
import struct
import threading
import time
from urllib.parse import urlsplit

import socks
from flask import has_app_context

from app.services.tor_service import tor_service

logger = logging.getLogger("torloader.proxy_bridge")

BRIDGE_DEFAULT_PORT = 9052


def _is_allowed_lan_client(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
        if addr.is_loopback or addr.is_private:
            return True
        # Tailscale / WireGuard CGNAT range 100.64.0.0/10
        if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
            return True
        return False
    except ValueError:
        return False


def _discover_local_lan_ips() -> list[str]:
    """Discovers non-loopback local IPv4 addresses using kernel routing table lookups (zero packets sent)."""
    ips: set[str] = set()
    for probe_target in ("192.168.178.1", "192.168.1.1", "10.255.255.255", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((probe_target, 80))
                local_ip = s.getsockname()[0]
                if local_ip and not local_ip.startswith("127.") and local_ip != "0.0.0.0":
                    if _is_allowed_lan_client(local_ip):
                        ips.add(local_ip)
        except OSError:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip_val = info[4][0]
            if ip_val and not ip_val.startswith("127.") and ip_val != "0.0.0.0":
                if _is_allowed_lan_client(ip_val):
                    ips.add(ip_val)
    except OSError:
        pass
    return sorted(ips)


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


class TorPopupProxyBridge:
    def __init__(self, bind_host: str = "0.0.0.0", port: int = BRIDGE_DEFAULT_PORT) -> None:
        self.bind_host = bind_host
        self.port = port
        self._lock = threading.RLock()
        self._server_socks: list[socket.socket] = []
        self._accept_threads: list[threading.Thread] = []
        self._running = False
        self._popup_gen: int = 1
        self._active_client_socks: set[socket.socket] = set()
        self._app = None
        self._cached_upstream: tuple[str, int] | None = None
        self._cached_upstream_ts: float = 0.0
        self.last_exit_ip: str = ""
        self.bound_endpoints: list[str] = []

    @property
    def is_running(self) -> bool:
        return self._running and bool(self._server_socks)

    def get_popup_gen(self) -> int:
        with self._lock:
            return self._popup_gen

    def get_socks_username(self, gen: int | None = None) -> str:
        g = gen if gen is not None else self.get_popup_gen()
        return f"tl_popup_gen{g}_g{tor_service._circuit_salt}"[:48]

    def get_isolation_key(self, gen: int | None = None) -> str:
        return f"raw_user:{self.get_socks_username(gen)}"

    def rotate_popup_circuit(self) -> int:
        """
        Increments the popup IsolateSOCKSAuth generation AND actively closes all open
        bridge sockets so Chrome's HTTP/2 & Keep-Alive pool is immediately forced to
        open a fresh TCP stream on the new Tor exit circuit!
        """
        with self._lock:
            self._popup_gen += 1
            new_gen = self._popup_gen
            self.last_exit_ip = ""
            to_close = list(self._active_client_socks)
            self._active_client_socks.clear()

        for s in to_close:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        return new_gen

    def _bind_listener(self, host: str, port: int) -> socket.socket | None:
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((host, port))
            srv.listen(64)
            actual_host, actual_port = srv.getsockname()[:2]
            if host == self.bind_host and port == self.port:
                self.port = actual_port
            self._server_socks.append(srv)
            self.bound_endpoints.append(f"{actual_host}:{actual_port}")
            t = threading.Thread(
                target=self._accept_loop,
                args=(srv,),
                name=f"tl-tor-bridge-{actual_port}",
                daemon=True,
            )
            self._accept_threads.append(t)
            t.start()
            return srv
        except OSError as exc:
            logger.debug("TorPopupProxyBridge listener skipped %s:%s: %s", host, port, exc)
            return None

    def _get_upstream_tor_addr(self) -> tuple[str, int]:
        """
        Thread-safe cached lookup of local Tor SOCKS5 host/port so raw proxy worker threads
        never hit Flask-SQLAlchemy outside an application context (or lock SQLite under burst load).
        """
        now = time.monotonic()
        with self._lock:
            if self._cached_upstream is not None and (now - self._cached_upstream_ts) < 15.0:
                return self._cached_upstream

        host, port = "127.0.0.1", 9050
        if has_app_context():
            try:
                cfg = tor_service.get_tor_settings()
                host = cfg["socks_host"]
                port = int(cfg["socks_port"])
            except Exception:
                pass
        elif self._app is not None:
            try:
                with self._app.app_context():
                    cfg = tor_service.get_tor_settings()
                    host = cfg["socks_host"]
                    port = int(cfg["socks_port"])
                    from app.extensions import db
                    db.session.remove()
            except Exception:
                pass

        with self._lock:
            self._cached_upstream = (host, port)
            self._cached_upstream_ts = now
        return host, port

    def start(self, app=None) -> bool:
        with self._lock:
            if app is not None:
                self._app = app
            if self._running and self._server_socks:
                return True
            self._running = True
            self.bound_endpoints.clear()

        self._get_upstream_tor_addr()

        with self._lock:
            primary = self._bind_listener(self.bind_host, self.port)
            # Also bind <LAN_IP>:9050 in production (coexists cleanly with Tor on 127.0.0.1:9050)
            # so any older Companion Extension pointing at <server_ip>:9050 works transparently!
            # Can be disabled inside Docker/Podman via TOR_BRIDGE_BIND_LAN_9050=false.
            bind_lan_9050 = os.environ.get("TOR_BRIDGE_BIND_LAN_9050", "true").lower() in ("1", "true", "yes", "on")
            if bind_lan_9050 and self.bind_host == "0.0.0.0" and self.port == BRIDGE_DEFAULT_PORT:
                for lan_ip in _discover_local_lan_ips():
                    self._bind_listener(lan_ip, 9050)

            if not self._server_socks:
                self._running = False
                logger.warning("TorPopupProxyBridge could not bind %s:%s", self.bind_host, self.port)
                tor_service.record_subsystem_event(
                    "proxy_bridge",
                    ok=False,
                    via_tor=False,
                    error=f"Could not bind bridge on {self.bind_host}:{self.port}",
                    mode="bridge",
                )
                return False

            logger.info("TorPopupProxyBridge active (LAN-only) on %s", ", ".join(self.bound_endpoints))
            tor_service.record_subsystem_event(
                "proxy_bridge",
                ok=True,
                via_tor=True,
                isolation_key=self.get_isolation_key(),
                detail=f"Listening (LAN-only) on {', '.join(self.bound_endpoints[:2])}",
                mode="bridge",
            )
            return primary is not None or bool(self._server_socks)

    def stop(self) -> None:
        with self._lock:
            self._running = False
            srvs = list(self._server_socks)
            self._server_socks.clear()
            clients = list(self._active_client_socks)
            self._active_client_socks.clear()
        for s in srvs + clients:
            try:
                s.close()
            except OSError:
                pass

    def _accept_loop(self, srv: socket.socket) -> None:
        while self._running:
            try:
                client_sock, client_addr = srv.accept()
            except OSError:
                break
            client_ip = client_addr[0] if client_addr else ""
            if not _is_allowed_lan_client(client_ip):
                try:
                    client_sock.close()
                except OSError:
                    pass
                continue
            with self._lock:
                self._active_client_socks.add(client_sock)
            threading.Thread(
                target=self._handle_client,
                args=(client_sock,),
                daemon=True,
            ).start()

    def _open_tor_upstream(self, target_host: str, target_port: int) -> socket.socket:
        socks_host, socks_port = self._get_upstream_tor_addr()
        iso_user = self.get_socks_username()
        upstream = socks.socksocket()
        try:
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            upstream.set_proxy(
                proxy_type=socks.SOCKS5,
                addr=socks_host,
                port=int(socks_port),
                rdns=True,
                username=iso_user,
                password="torloader",
            )
            upstream.settimeout(25.0)
            upstream.connect((target_host.strip("[]"), int(target_port)))
            upstream.settimeout(None)
            return upstream
        except Exception:
            try:
                upstream.close()
            except OSError:
                pass
            raise

    def _handle_client(self, client_sock: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            try:
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            client_sock.settimeout(15.0)
            first = client_sock.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first[0] == 0x05:
                target_host, target_port = self._handshake_socks5(client_sock)
                try:
                    upstream = self._open_tor_upstream(target_host, target_port)
                except Exception as exc:
                    logger.warning(
                        "TorPopupProxyBridge SOCKS5 upstream error for %s:%s -> %s: %s",
                        target_host,
                        target_port,
                        type(exc).__name__,
                        exc,
                    )
                    if isinstance(exc, (ConnectionRefusedError, socks.ProxyConnectionError)) or "proxy connection" in str(exc).lower() or "127.0.0.1" in str(exc):
                        tor_service.record_subsystem_event(
                            "proxy_bridge",
                            ok=False,
                            via_tor=False,
                            isolation_key=self.get_isolation_key(),
                            error=f"Upstream Tor SOCKS5 error: {exc}",
                            mode="bridge",
                        )
                    # Send proper RFC 1928 Host Unreachable reply so Chromium does NOT mark the proxy bad!
                    try:
                        client_sock.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                    except OSError:
                        pass
                    return
                client_sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            else:
                target_host, target_port, is_connect, initial_payload = self._handshake_http_proxy(client_sock)
                try:
                    upstream = self._open_tor_upstream(target_host, target_port)
                except Exception as exc:
                    logger.warning(
                        "TorPopupProxyBridge HTTP CONNECT upstream error for %s:%s -> %s: %s",
                        target_host,
                        target_port,
                        type(exc).__name__,
                        exc,
                    )
                    try:
                        client_sock.sendall(
                            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        )
                    except OSError:
                        pass
                    return
                if is_connect:
                    client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                elif initial_payload:
                    upstream.sendall(initial_payload)

            client_sock.settimeout(None)
            with self._lock:
                self._active_client_socks.add(upstream)
            self._pipe_bidirectional(client_sock, upstream)
        except Exception:
            pass
        finally:
            with self._lock:
                self._active_client_socks.discard(client_sock)
                if upstream is not None:
                    self._active_client_socks.discard(upstream)
            try:
                client_sock.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def _handshake_socks5(self, conn: socket.socket) -> tuple[str, int]:
        hdr = _recv_exact(conn, 2)
        if hdr[0] != 0x05:
            raise ValueError("Not SOCKS5")
        nmethods = hdr[1]
        _recv_exact(conn, nmethods)
        # No-auth reply (LAN-restricted)
        conn.sendall(b"\x05\x00")

        req = _recv_exact(conn, 4)
        if req[0] != 0x05 or req[1] != 0x01:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            raise ValueError("Only CONNECT supported")
        atyp = req[3]
        if atyp == 0x01:  # IPv4
            target_host = socket.inet_ntoa(_recv_exact(conn, 4))
        elif atyp == 0x03:  # Domain name (remote DNS over Tor!)
            dlen = _recv_exact(conn, 1)[0]
            target_host = _recv_exact(conn, dlen).decode("utf-8", errors="ignore")
        elif atyp == 0x04:  # IPv6
            target_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
        else:
            raise ValueError("Unsupported ATYP")
        target_port = struct.unpack("!H", _recv_exact(conn, 2))[0]
        return target_host, target_port

    def _handshake_http_proxy(self, conn: socket.socket) -> tuple[str, int, bool, bytes]:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = conn.recv(2048)
            if not chunk:
                break
            buf += chunk
        hdr_end = buf.find(b"\r\n\r\n")
        if hdr_end == -1:
            raise ValueError("Incomplete HTTP proxy header")
        raw_head = buf[:hdr_end]
        remainder = buf[hdr_end + 4 :]
        lines = raw_head.split(b"\r\n")
        first_line = lines[0].decode("latin1", errors="ignore")
        parts = first_line.split()
        if len(parts) < 2:
            raise ValueError("Malformed HTTP request line")

        method = parts[0].upper()
        target = parts[1]
        version = parts[2] if len(parts) >= 3 else "HTTP/1.1"

        if method == "CONNECT":
            if ":" in target:
                host, port_s = target.rsplit(":", 1)
                port = int(port_s)
            else:
                host, port = target, 443
            return host.strip("[]"), port, True, b""

        if target.lower().startswith("http://"):
            parsed = urlsplit(target)
            host = (parsed.hostname or "").strip("[]")
            if not host:
                raise ValueError("Missing host in HTTP proxy URL")
            port = parsed.port or 80
            rel_path = parsed.path or "/"
            if parsed.query:
                rel_path = f"{rel_path}?{parsed.query}"
            rewritten_lines = [f"{parts[0]} {rel_path} {version}".encode("latin1")]
            for hline in lines[1:]:
                if not hline.lower().startswith(b"proxy-"):
                    rewritten_lines.append(hline)
            payload = b"\r\n".join(rewritten_lines) + b"\r\n\r\n" + remainder
            return host, port, False, payload

        conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
        raise ValueError("Unsupported HTTP proxy request")

    def _pipe_bidirectional(self, a: socket.socket, b: socket.socket) -> None:
        sockets = [a, b]
        while True:
            readable, _, exceptional = select.select(sockets, [], sockets, 60.0)
            if exceptional:
                break
            if not readable:
                continue
            for s in readable:
                data = s.recv(32768)
                if not data:
                    return
                peer = b if s is a else a
                peer.sendall(data)


tor_popup_bridge = TorPopupProxyBridge()
