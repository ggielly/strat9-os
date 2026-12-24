import functools
import http.server
import pathlib
import socketserver


ROOT = pathlib.Path(__file__).resolve().parent


class H(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cross-Origin-Resource-Policy", "cross-origin")
        self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def guess_type(self, path):
        if path.endswith(".wasm"):
            return "application/wasm"
        return super().guess_type(path)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


handler = functools.partial(H, directory=str(ROOT))


def main():
    with Server(("127.0.0.1", 8099), handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
