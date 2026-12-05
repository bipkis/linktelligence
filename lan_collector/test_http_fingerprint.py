#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Интеграционный тест detect_http_fingerprint с локальными HTTP-моками.

Запуск:
    python lan_collector/test_http_fingerprint.py
    python -m pytest -v lan_collector/test_http_fingerprint.py
"""
import http.server
import os
import socketserver
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from linktelligence_collector import detect_http_fingerprint


class MockHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass


def make_handler(body_text, server_header):
    class Handler(MockHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server", server_header)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body_text.encode("utf-8"))

    return Handler


class MyTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def run_checks():
    # Каждый сервер получает свободный ephemeral-порт: это исключает
    # конфликты с реальными сервисами и параллельными запусками тестов.
    mocks = [
        ("<html><title>FortiGate Login</title>... fortigate ...</html>",
         "FortiOS", "firewall"),
        ("<html><title>Snorby - Snort IDS</title>... snort ...</html>",
         "Apache/2.4", "ids_ips"),
        ("<html><title>Cisco Catalyst 2960</title>... catalyst ...</html>",
         "cisco-IOS", "switch"),
    ]

    servers = []
    threads = []
    results = []

    try:
        for body, header, expected in mocks:
            server = MyTCPServer(
                ("127.0.0.1", 0),
                make_handler(body, header),
            )
            thread = threading.Thread(
                target=server.serve_forever,
                daemon=True,
            )
            thread.start()
            servers.append(server)
            threads.append(thread)
            results.append((server.server_address[1], expected))

        print(f"{'Порт':<6} {'Ожидалось':<10} {'Получили':<10} {'Результат'}")
        passed = 0
        failed = 0

        for port, expected in results:
            # enforce_port=False: тестовые ephemeral-порты не совпадают
            # с типичными портами management-интерфейсов.
            got = detect_http_fingerprint(
                "127.0.0.1",
                ports=(port,),
                timeout=2.0,
                enforce_port=False,
            )
            ok = got == expected
            if ok:
                passed += 1
            else:
                failed += 1
            print(
                f"{port:<6} {expected:<10} {str(got):<10} "
                f"{'OK' if ok else 'FAIL'}"
            )

        return passed, failed
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2.0)


def test_http_fingerprint_checks():
    passed, failed = run_checks()
    assert failed == 0, f"{failed} HTTP fingerprint checks failed ({passed} passed)"


if __name__ == "__main__":
    passed, failed = run_checks()
    print(f"\nИТОГ: {passed} passed, {failed} failed")
    raise SystemExit(0 if failed == 0 else 1)
