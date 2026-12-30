"""A tiny proxy from a loopback TCP port to the server's unix socket: what the tunnel and Access
would do, without the signing in.

python tests/fakeproxy.py --port 8791 --socket PATH --set NAME=VALUE [--strip NAME]
"""

from __future__ import annotations

import argparse
import contextlib
import socket
import socketserver
import threading

HEAD_MAX = 65536
OWN = (
    *("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip"),
    *("connection", "keep-alive", "proxy-connection"),
)


def _pump(source: socket.socket, sink: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            sink.sendall(data)
    for end in (source, sink):
        with contextlib.suppress(OSError):
            end.shutdown(socket.SHUT_RDWR)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = b""
        while b"\r\n\r\n" not in data:
            part = self.request.recv(65536)
            if not part or len(data) + len(part) > HEAD_MAX + 4:
                return
            data += part
        head, _, rest = data.partition(b"\r\n\r\n")
        proxy: FakeProxy = self.server.proxy  # type: ignore[attr-defined]
        set_headers = dict(proxy.set_headers)
        gone = {name.lower() for name in (*OWN, *proxy.strip, *set_headers)}
        first, *lines = head.decode("latin-1").split("\r\n")
        kept = [line for line in lines if line.partition(":")[0].strip().lower() not in gone]
        kept += [f"{name}: {value}" for name, value in set_headers.items()]
        kept += [f"X-Forwarded-For: {self.client_address[0]}", "Connection: close"]
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.connect(proxy.socket_path)
            server.sendall("\r\n".join([first, *kept, "", ""]).encode("latin-1") + rest)
            up = threading.Thread(target=_pump, args=(self.request, server), daemon=True)
            up.start()
            _pump(server, self.request)
            up.join(5)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class FakeProxy:
    def __init__(
        self,
        socket_path: str,
        *,
        port: int = 0,
        set_headers: dict[str, str] | None = None,
        strip: tuple[str, ...] = (),
    ) -> None:
        self.socket_path = socket_path
        self.set_headers = dict(set_headers or {})
        self.strip = strip
        self._server = _Server(("127.0.0.1", port), _Handler)
        self._server.proxy = self  # type: ignore[attr-defined]
        self.port: int = self._server.server_address[1]

    def start(self) -> FakeProxy:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> FakeProxy:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--set", action="append", default=[], metavar="NAME=VALUE")
    parser.add_argument("--strip", action="append", default=[], metavar="NAME")
    args = parser.parse_args()
    headers = dict(item.split("=", 1) for item in args.set)
    proxy = FakeProxy(args.socket, port=args.port, set_headers=headers, strip=tuple(args.strip))
    with contextlib.suppress(KeyboardInterrupt):
        proxy._server.serve_forever()


if __name__ == "__main__":
    main()
