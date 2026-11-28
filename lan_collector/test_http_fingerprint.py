#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Интеграционный тест: detect_http_fingerprint против моков вендорских UI.

Поднимает три локальных HTTP-сервера (на разных портах), каждый эмулирует
management-интерфейс конкретного вендора, и проверяет, что detect_http_fingerprint
правильно определяет класс узла. Использует только stdlib.
"""
import http.server
import socketserver
import socket
import threading
import time
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from linktelligence_collector import detect_http_fingerprint


class MockHandler(http.server.BaseHTTPRequestHandler):
    # отключаем логи сервера в stderr
    def log_message(self, fmt, *args):
        pass


def make_handler(body_text, server_header):
    class H(MockHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server", server_header)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body_text.encode("utf-8"))
    return H


class MyTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_server(port, body, header, ready):
    h = make_handler(body, header)
    srv = MyTCPServer(("127.0.0.1", port), h)
    ready.set()
    srv.serve_forever()


# Моки:
# 1) Fortinet FortiGate — Server: FortiOS, HTML с 'fortigate'
# 2) Snort web-UI (Snorby) — HTML с 'snorby' и 'snort'
# 3) Cisco Catalyst switch — Server: Cisco-IOS, HTML 'cisco catalyst'
mocks = [
    (28080, "<html><title>FortiGate Login</title>... fortigate ...</html>",
     "FortiOS", "firewall"),
    (28081, "<html><title>Snorby - Snort IDS</title>... snort ...</html>",
     "Apache/2.4", "ids_ips"),
    (28082, "<html><title>Cisco Catalyst 2960</title>... catalyst ...</html>",
     "cisco-IOS", "switch"),
]

threads = []
for port, body, header, _ in mocks:
    ready = threading.Event()
    t = threading.Thread(target=start_server, args=(port, body, header, ready), daemon=True)
    t.start()
    # ждём, пока сервер именно стартует и привяжется к порту
    ready.wait(timeout=3.0)
    threads.append(t)

# даём серверам время начать слушать (.ready гарантирует только bind)
time.sleep(0.5)

print(f"{'Порт':<6} {'Ожидалось':<10} {'Получили':<10} {'Результат'}")
passed = 0
failed = 0
for port, _body, _hdr, expected in mocks:
    # enforce_port=False: на тестовых портах (28080-28082) подписи Fortinet
    # (sig.ports=(443,80)) формально не совпадают по порту, но контент верный.
    got = detect_http_fingerprint("127.0.0.1", ports=(port,), timeout=2.0,
                                  enforce_port=False)
    ok = got == expected
    if ok:
        passed += 1
    else:
        failed += 1
    print(f"{port:<6} {expected:<10} {str(got):<10} {'OK' if ok else 'FAIL'}")

print(f"\nИТОГ: {passed} passed, {failed} failed")
sys.exit(0 if failed == 0 else 1)