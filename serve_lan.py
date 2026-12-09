"""Serve the ACLC Library Student Portal on the local network (LAN).

Usage:
  python serve_lan.py              # HTTP on 0.0.0.0:8080
  python serve_lan.py --port 8000  # Custom port
  python serve_lan.py --https      # HTTPS if .certs/cert.pem & .certs/key.pem exist
"""

import argparse
import functools
import http.server
import socket
import ssl
from pathlib import Path


def get_lan_ip() -> str:
    """Return the primary LAN IPv4 address used for outbound traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve ACLC Library Portal on LAN")
    parser.add_argument("--port", type=int, default=8080, help="Port to bind (default: 8080)")
    parser.add_argument("--https", action="store_true", help="Enable HTTPS using .certs/cert.pem & key.pem")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
    server = http.server.ThreadingHTTPServer(("0.0.0.0", args.port), handler)

    scheme = "http"
    if args.https:
        cert = root / ".certs" / "cert.pem"
        key = root / ".certs" / "key.pem"
        if cert.exists() and key.exists():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        else:
            print("Warning: .certs/cert.pem or key.pem not found; falling back to HTTP.")

    lan_ip = get_lan_ip()
    print(f"\nACLC Library Portal running on LAN:")
    print(f"  This PC : {scheme}://localhost:{args.port}/login.html")
    print(f"  Phone   : {scheme}://{lan_ip}:{args.port}/login.html")
    print(f"  Dashboard: {scheme}://{lan_ip}:{args.port}/index.html")
    print("\nMake sure your phone is on the same Wi-Fi network. Press Ctrl+C to stop.\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
