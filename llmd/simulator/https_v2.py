"""Separate v2 loopback TLS route handler; v1 code remains unchanged."""
import re
from https_simulator import HttpsLoopbackServer
from simulator import Handler, MAX_JSON
from simulator_v2 import AUTH, ROUTES, correlated_error


class V2Handler(Handler):
    def do_POST(self):
        self.close_connection = True
        prefix = "/v2/agent/"
        route = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if route not in ROUTES:
            self.reply(correlated_error(None, "invalid_request"))
            return
        auth = self.headers.get_all("Authorization", [])
        lengths = self.headers.get_all("Content-Length", [])
        types = self.headers.get_all("Content-Type", [])
        encoding = self.headers.get_all("Content-Encoding", [])
        if (self.headers.get_all("Transfer-Encoding") or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,10}", lengths[0])
                or len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json"
                or any(x.strip().lower() != "identity" for x in encoding)):
            self.reply(correlated_error(None, "invalid_request"))
            return
        length = int(lengths[0])
        if length > MAX_JSON:
            self.reply(correlated_error(None, "quota_exceeded"))
            return
        try:
            data = self.rfile.read(length)
        except OSError:
            self.reply(correlated_error(None, "invalid_request"))
            return
        if len(data) != length:
            self.reply(correlated_error(None, "invalid_request"))
            return
        token = auth[0] if len(auth) == 1 and auth[0] in AUTH else None
        self.reply(self.server.simulator.handle(route, token, data))


class HttpsV2Server(HttpsLoopbackServer):
    def __init__(self, sim, cert, key):
        super().__init__(sim, cert, key)
        self.RequestHandlerClass = V2Handler
