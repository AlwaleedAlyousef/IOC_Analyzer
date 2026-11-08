"""Local DNS and HTTP services for a controlled, benign experiment."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from dnslib import A, DNSRecord, RR, QTYPE
import socket
import threading

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 403 if self.path == '/Forbidden' else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b'IOC Analyzer controlled lab response\n')
    def log_message(self, *args):
        pass

def dns():
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1',53))
    while True:
        data,peer=sock.recvfrom(4096)
        query=DNSRecord.parse(data)
        reply=query.reply()
        if query.q.qtype==QTYPE.A:
            reply.add_answer(RR(query.q.qname,QTYPE.A,rdata=A('127.0.0.1'),ttl=30))
        sock.sendto(reply.pack(),peer)

threading.Thread(target=dns,daemon=True).start()
HTTPServer(('127.0.0.1',8080),Handler).serve_forever()
