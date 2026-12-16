#!/usr/bin/env python3
"""Render the pages saved by capture.py to PNGs with headless Chrome.

  python3 -I packaging/screenshots/render.py <capture out dir> <png dir>

Serves the saved pages at their own paths, with this checkout's static/ files and the
saved traffic chart data, on 127.0.0.1, and takes a 1280x860 screenshot of each.
"""
import http.server, json, os, subprocess, sys, threading, urllib.parse

src, dst = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
pages = json.load(open(os.path.join(src, "pages", "index.json")))
by_path = {p: n for n, p in pages.items()}
os.makedirs(dst, exist_ok=True)

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def reply(self, body, ctype):
        self.send_response(200); self.send_header("Content-Type", ctype); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path in by_path:
            return self.reply(open(os.path.join(src, "pages", by_path[u.path] + ".html"), "rb").read(), "text/html; charset=utf-8")
        if u.path == "/status/traffic/data":
            f = os.path.join(src, "pages", "data", f"{q['dev'][0]}__{q['range'][0]}.json")
            if os.path.exists(f):
                return self.reply(open(f, "rb").read(), "application/json")
        if u.path.startswith("/static/"):
            f = os.path.normpath(os.path.join(repo, u.path.lstrip("/")))
            if f.startswith(os.path.join(os.path.normpath(repo), "static")) and os.path.isfile(f):
                types = {".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png"}
                return self.reply(open(f, "rb").read(), types.get(os.path.splitext(f)[1], "application/octet-stream"))
        self.send_response(404); self.end_headers()

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
for name, path in pages.items():
    out = os.path.join(dst, f"web-{name}.png")
    subprocess.run(["google-chrome", "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                    "--window-size=1280,860", "--virtual-time-budget=4000", f"--screenshot={out}",
                    f"http://127.0.0.1:{port}{path}"], check=True, capture_output=True)
    print(out)
srv.shutdown()
