"""Local HTTP callback gateway for P2 Pi tool extension.

Pi runs with built-in tools disabled and only our explicit extension
(``pi_forensics_extension.ts``).  The extension sends each model tool call as a
small HTTP POST to this gateway; the gateway authenticates the per-run token
and session id, then invokes the Runtime's Python tool callback, which reuses
the existing L2/L3 tools and writes the normal receipts.

The server binds 127.0.0.1 on an ephemeral port.  It is deliberately a small
stdlib ThreadingHTTPServer; no external network or credentials are involved.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 2 * 1024 * 1024  # bounded JSON request body


class ToolGateway:
    def __init__(self, handler, *, extension_path=None, host='127.0.0.1'):
        self.handler = handler
        self.token = secrets.token_urlsafe(24)
        self.host = host
        self.extension_path = Path(extension_path or Path(__file__).with_name('pi_forensics_extension.ts'))
        self._server = None
        self._thread = None
        self._lock = threading.Lock()
        self.url = ''
        self.requests = 0
        self.errors = 0

    def start(self):
        if self.alive:
            return self
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            server_version = 'pf-tool-gateway/1'
            timeout = 30

            def log_message(self, *args):
                pass

            def _json(self, obj, status=200):
                body = json.dumps(obj, ensure_ascii=False, allow_nan=False,
                                  separators=(',', ':')).encode('utf-8')
                try:
                    self.send_response(status)
                    self.send_header('Content-Type', 'application/json; charset=utf-8')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

            def _drain_small_body(self):
                try:
                    n = int(self.headers.get('Content-Length') or 0)
                    if 0 < n <= 4096:
                        self.rfile.read(n)
                except Exception:
                    pass

            def do_POST(self):
                if self.path != '/tool':
                    self._drain_small_body()
                    self._json({'ok': False, 'error': 'not found'}, 404)
                    return
                token = self.headers.get('x-pf-token', '')
                if not hmac.compare_digest(token, gateway.token):
                    self._drain_small_body()
                    with gateway._lock:
                        gateway.errors += 1
                    self._json({'ok': False, 'error': 'unauthorized'}, 403)
                    return
                try:
                    n = int(self.headers.get('Content-Length') or 0)
                except ValueError:
                    self._json({'ok': False, 'error': 'invalid length'}, 400)
                    return
                if n < 0 or n > MAX_BODY:
                    with gateway._lock:
                        gateway.errors += 1
                    self._json({'ok': False, 'error': 'request too large'}, 413)
                    return
                try:
                    raw = self.rfile.read(n)
                    body = json.loads(raw.decode('utf-8'))
                except (UnicodeError, ValueError, OSError):
                    with gateway._lock:
                        gateway.errors += 1
                    self._json({'ok': False, 'error': 'invalid json'}, 400)
                    return
                if not isinstance(body, dict):
                    self._json({'ok': False, 'error': 'body must be object'}, 400)
                    return
                session_id = body.get('session_id')
                tool = body.get('tool')
                args = body.get('args', {})
                if not isinstance(session_id, str) or not session_id:
                    self._json({'ok': False, 'error': 'session_id required'}, 400)
                    return
                if not isinstance(tool, str) or not tool or len(tool) > 64:
                    self._json({'ok': False, 'error': 'tool required'}, 400)
                    return
                if args is None:
                    args = {}
                if not isinstance(args, dict):
                    self._json({'ok': False, 'error': 'args must be object'}, 400)
                    return
                with gateway._lock:
                    gateway.requests += 1
                try:
                    result = gateway.handler(session_id, tool, args)
                except Exception as exc:  # keep the model loop alive; surface bounded error
                    with gateway._lock:
                        gateway.errors += 1
                    self._json({'ok': False, 'error': str(exc)[:500]}, 200)
                    return
                self._json({'ok': True, 'result': result})

        self._server = ThreadingHTTPServer((self.host, 0), Handler)
        self._server.daemon_threads = True
        port = self._server.server_address[1]
        self.url = f'http://{self.host}:{port}'
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        name='pf-tool-gateway', daemon=True)
        self._thread.start()
        return self

    def close(self):
        server, thread = self._server, self._thread
        self._server = None
        self._thread = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)

    @property
    def alive(self):
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()
