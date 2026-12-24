"""Stands in for Slack and a mail server. Prints each message it receives as one line of JSON.

With a certificate it speaks HTTPS on 8443, SMTP with STARTTLS on 5870 and SMTP over TLS on 4650, and asks for a login.
Without one it speaks plain HTTP on 8080 and SMTP on 2500.
"""

import json
import socketserver
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


CONTEXT = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH) if sys.argv[1:] else None
if CONTEXT:
    CONTEXT.load_cert_chain(*sys.argv[1:])


def show(kind: str, text: str) -> None:
    print(json.dumps({"kind": kind, "text": text}), flush=True)


class Slack(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        show("slack", json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"])
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args: object) -> None:
        pass


class Mail(socketserver.BaseRequestHandler):
    kind, encrypted = "mail", False

    def handle(self) -> None:
        secure, stream = self.encrypted, self.request.makefile("rwb")

        def say(text: str) -> None:
            stream.write(text.encode() + b"\r\n")
            stream.flush()

        say("220 test")
        while line := stream.readline():
            verb = line.split()[0].upper()
            if verb == b"EHLO":
                say("250-test\r\n250 " + ("AUTH PLAIN" if secure else "STARTTLS" if CONTEXT else "HELP"))
            elif verb == b"STARTTLS" and CONTEXT:
                say("220 go")
                self.request = CONTEXT.wrap_socket(self.request, server_side=True)
                secure, stream = True, self.request.makefile("rwb")
            elif verb == b"AUTH":
                say("235 ok" if secure else "538 encryption required")
            elif verb == b"DATA":
                say("354 go")
                body = b"".join(iter(stream.readline, b".\r\n"))
                show(self.kind + (" encrypted" if secure else ""), body.decode())
                say("250 ok")
            elif verb == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


class MailTls(Mail):
    kind, encrypted = "mail over tls", True

    def setup(self) -> None:
        self.request = CONTEXT.wrap_socket(self.request, server_side=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        pass  # A client that refuses the certificate is one of the cases under test.


class WebServer(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: object) -> None:
        pass


web = WebServer(("", 8443 if CONTEXT else 8080), Slack)
servers = [web, Server(("", 5870 if CONTEXT else 2500), Mail)]
if CONTEXT:
    web.socket = CONTEXT.wrap_socket(web.socket, server_side=True)
    servers.append(Server(("", 4650), MailTls))
for server in servers:
    threading.Thread(target=server.serve_forever).start()
print("ready", flush=True)
