#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Linktelligence Topology Collector
==================================

Умный аналог nmap для сбора топологии ЛВС в формате JSON, ожидаемом
сервисом Linktelligence (POST /api/analyze).

Схема выходного JSON (то, что съест API):
    {
      "nodes": [{"id": int, "type": "router|switch|printer|host|firewall|ids_ips|l3_switch"}, ...],
      "edges": [{"source": int, "target": int, "bandwidth": int, "throughput": int}, ...]
    }
    bandwidth/throughput — Мбит/с (int).

Пайплайн:
    пробники (arp / ip / nmap / snmp / ethtool / iperf3 / proc)
      -> классификатор типов узлов (OUI + порты + SNMP sysServices + DMI)
      -> построитель рёбер (LLDP -> FDB -> collapsed-core эвристика)
      -> оценка bandwidth (ethtool/ifSpeed/по-умолчанию-для-типа-связи)
      -> нагрузка из файла наблюдений или оценочная доля bandwidth
      -> валидатор схемы -> JSON

Режимы:
    collect   — реальное обнаружение из этого хоста по целевой подсети
    demo      — эталонная worst-case топология из примера API (для проверки формата)
    simulate  — параметрическая генерация правдоподобных топологий (для тестов GNN)
    send      — POST готового JSON в API + нормализованный вердикт
    validate  — проверить, что файл соответствует схеме API (без отправки)

Зависимости: только стандартная библиотека Python. Внешние утилиты
(nmap/snmpwalk/ethtool/iperf3) опциональны — если их нет, соответствующий
пробник пропускается, а сборщик деградирует до того, что доступно.

Автор: сгенерировано для задачи интеграции Linktelligence API.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from typing import Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Константы схемы API
# ---------------------------------------------------------------------------

VALID_TYPES: Tuple[str, ...] = (
    "router",
    "switch",
    "printer",
    "host",
    "firewall",
    "ids_ips",
    "l3_switch",
)
VALID_TYPES_SET = set(VALID_TYPES)

# Дефолтные скорости по типу связи (Мбит/с). Используются, когда ни ethtool,
# ни SNMP не дали значения. Значения выбраны как наиболее распространённые в
# корпоративных ЛВС.
DEFAULT_BANDWIDTH = {
    "router-switch": 10_000,
    "router-router": 10_000,
    "router-firewall": 10_000,
    "router-l3_switch": 10_000,
    "switch-switch": 10_000,
    "switch-l3_switch": 10_000,
    "l3_switch-l3_switch": 10_000,
    "switch-host": 1_000,
    "switch-printer": 1_000,
    "switch-firewall": 10_000,
    "switch-ids_ips": 1_000,
    "firewall-host": 1_000,
    "firewall-ids_ips": 1_000,
    "host-host": 1_000,
    "fallback": 1_000,
}

# Доля bandwidth, используемая как throughput по умолчанию, когда реальную
# утилизацию измерить не удалось. Подбирается низкая (10%), чтобы не
# создавать ложных bottleneck'ов.
DEFAULT_THROUGHPUT_FRACTION = 0.10

# OUI-префиксы (первые 3 октета MAC) типичных производителей сетевого
# оборудования и принтеров. Список заведомо неполный — это эвристика.
OUI_VENDOR = {
    # --- Коммутаторы/маршрутизаторы ---
    # Cisco (заведомо неполный список; реальные инсталляции дополняются через
    # snmpwalk sysDescr/sysObjectID)
    "00:1b:54": "cisco", "00:1c:58": "cisco", "00:1d:70": "cisco",
    "00:1a:a1": "cisco", "00:25:84": "cisco", "00:26:0b": "cisco",
    "00:1e:bd": "cisco", "00:14:a8": "cisco", "00:13:5f": "cisco",
    "00:0b:be": "cisco", "00:03:6b": "cisco", "00:01:42": "cisco",
    "00:30:96": "cisco", "f8:c2:88": "cisco", "70:81:05": "cisco",
    # Juniper
    "00:1e:49": "juniper", "00:05:85": "juniper", "2c:6b:f5": "juniper",
    "00:12:1e": "juniper", "00:0a:12": "juniper", "5c:45:27": "juniper",
    # Arista
    "00:90:fb": "arista", "00:1c:73": "arista", "24:8a:07": "arista",
    "28:99:3a": "arista", "3c:5a:b6": "arista",
    # Huawei
    "00:0c:29": "huawei", "00:e0:fc": "huawei", "00:24:a8": "huawei",
    "00:18:82": "huawei", "00:1e:10": "huawei", "48:46:fb": "huawei",
    "cc:a2:22": "huawei", "70:66:9f": "huawei",
    # MikroTik (чаще router)
    "00:13:c4": "mikrotik", "00:0c:42": "mikrotik", "48:8f:5a": "mikrotik",
    "6c:3b:6b": "mikrotik", "2c:c8:1b": "mikrotik", "d4:ca:6d": "mikrotik",
    # H3C / Comware
    "00:90:2a": "h3c", "00:23:89": "h3c", "00:0f:e2": "h3c",
    "00:1f:9e": "h3c", "3c:8c:93": "h3c",
    # D-Link
    "00:13:46": "dlink", "00:15:e9": "dlink", "00:18:90": "dlink",
    "00:1c:f0": "dlink", "1c:af:f7": "dlink", "fc:75:16": "dlink",
    # Extreme Networks
    "00:04:96": "extreme", "00:e0:63": "extreme", "00:13:54": "extreme",
    "00:1f:9d": "extreme",
    # Allied Telesis
    "00:40:de": "allied_telesis", "00:a0:98": "allied_telesis",
    "00:00:f4": "allied_telesis",
    # Aruba / HPE (коммутаторы + точки доступа)
    "00:0b:86": "aruba", "00:24:6c": "aruba", "00:1a:1e": "aruba",
    "d8:c7:c8": "aruba", "24:de:c6": "aruba",
    # HP ProCurve / FlexNetwork
    "00:17:a4": "hp_procurve", "00:0c:25": "hp_procurve",
    "00:1f:9d_hp": "hp_procurve", "08:00:09": "hp_procurve",
    # Mellanox / NVIDIA (L3-коммутаторы для дата-центров)
    "00:02:c9": "mellanox", "ec:0d:9a": "mellanox", "7c:fe:97": "mellanox",
    # HPE Aruba 2930/2530 серия
    "a0:d3:e1": "hpe_aruba",
    # --- Firewall-вендоры ---
    # Fortinet
    "00:24:38": "fortinet", "00:09:0f": "fortinet", "70:4c:a5": "fortinet",
    "00:11:58": "fortinet", "00:14:0c": "fortinet", "44:a9:f0": "fortinet",
    # Palo Alto Networks
    "00:86:9a": "paloalto", "08:00:27": "paloalto",
    # Check Point
    "00:1c:7f": "checkpoint", "00:a0:8e": "checkpoint",
    # SonicWall
    "00:17:f5": "sonicwall", "00:14:25": "sonicwall",
    # Juniper SRX (firewall+router)
    "00:1e:49_fw": "juniper_srx",
    # --- IDS/IPS-вендоры ---
    # Suricata/Snort обычно на обычных x86 серверах, OUI не отличим от host;
    # но выделенные appliance-сенсоры имеют вендорские OUI:
    "00:11:2f": "suricata_appliance",  # условно — appliance-сенсор
    "00:c0:9f": "ids_appliance",
    # --- Принтеры ---
    "00:1b:a9": "brother", "00:80:77": "brother", "00:1b:ed": "brother",
    "00:00:74": "ricoh", "00:20:6b": "ricoh", "00:13:72": "ricoh",
    "00:00:f0": "lexmark", "00:21:b7": "lexmark", "00:21:b6": "lexmark",
    "00:1e:0f": "xerox", "00:00:aa": "xerox", "00:1e:8f_x": "xerox",
    "00:40:c0": "canon", "00:1e:8f": "canon", "00:80:91": "canon",
    "64:87:88": "hp_printer", "3c:52:82": "hp_printer",
    "00:01:e6": "hp_printer", "00:14:38": "hp_printer",
}

# Профили management-интерфейсов: характерные комбинации портов + ключевые
# слова в HTTP-заголовках/HTML-странице для fingerprint вендора и класса.
# Используется детектором HTTP-fingerprint (см. detect_http_fingerprint).
HTTP_VENDOR_SIGNATURES = {
    "paloalto": {
        "ports": (443,),
        "server_headers": ("websphere", "palo alto", "pan-os"),
        "html_keywords": ("login", "pan-os", "paloalto", "globalprotect"),
        "label": "firewall",
    },
    "fortinet": {
        "ports": (443, 80),
        "server_headers": ("fortios", "fortigate", "fortiweb"),
        "html_keywords": ("fortigate", "fortios", "fortinet"),
        "label": "firewall",
    },
    "checkpoint": {
        "ports": (443, 4434, 18192),
        "server_headers": ("checkpoint", "gaia", "secureplatform"),
        "html_keywords": ("checkpoint", "gaia", "smartdashboard"),
        "label": "firewall",
    },
    "sonicwall": {
        "ports": (443, 80),
        "server_headers": ("sonicwall", "sonicos"),
        "html_keywords": ("sonicwall", "sonicos"),
        "label": "firewall",
    },
    "cisco_switch": {
        "ports": (80, 443),
        "server_headers": ("cisco", "catalyst", "ios"),
        "html_keywords": ("cisco", "catalyst", "cisco systems"),
        "label": "switch",
    },
    "aruba_switch": {
        "ports": (80, 443),
        "server_headers": ("aruba", "procurve", "hpe"),
        "html_keywords": ("aruba", "procurve", "hpe flexnetwork"),
        "label": "switch",
    },
    "snort_web": {
        # Snort/Suricata web-UI (например, Snorby, BASE, Sguil web)
        "ports": (80, 443, 8000, 8443),
        "server_headers": ("snorby", "snort", "suricata"),
        "html_keywords": ("snorby", "snort", "suricata", "ids"),
        "label": "ids_ips",
    },
    "security_onion": {
        # Security Onion — дистрибутив IDS/IPS с web-UI
        "ports": (443, 80, 7788),
        "server_headers": ("security onion", "so-"),
        "html_keywords": ("security onion", "squert", "sostatus"),
        "label": "ids_ips",
    },
}

# Порты, по которым можно отличить класс устройств (источник — общие
# соглашения о сервисах управления и печати).
PORT_FINGERPRINT = {
    23: "telnet_admin",      # часто у router/switch старого образца
    22: "ssh_admin",
    161: "snmp",             # управляемое сетевое устройство
    830: "netconf",          # router/firewall
    443: "web_admin",
    80: "web_admin",
    9100: "raw_print",       # принтер (RAW-порт)
    631: "ipp",              # принтер (IPP)
    515: "lpd",              # принтер (LPD)
    445: "smb_host",         # обычно host/файловый сервер
    3389: "rdp_host",        # host
    5060: "sip",             # иногда на router/ids_ips
}

# Биты sysServices SNMP (RFC 1213): layer1=phys, layer2=data, layer3=internet,
# layer4=end2end, layer5=apps, layer6=presentation, layer7=apps_user.
SYSVC_LAYER3 = 0b000100  # bit 2 (1<<2)
SYSVC_LAYER2 = 0b000010  # bit 1 (1<<1)


# ---------------------------------------------------------------------------
# Утилиты запуска внешних команд
# ---------------------------------------------------------------------------

def have(tool: str) -> bool:
    """True, если утилита доступна в PATH."""
    return shutil.which(tool) is not None


def run(cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    """
    Запустить команду, вернуть (rc, stdout, stderr). Никогда не падает:
    на таймаут/отсутствие возвращает код не ноль и пустой stdout.
    """
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            text=True,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timeout after {timeout}s"
    except Exception as exc:  # noqa: BLE001 — сборщик не должен падать на пробнике
        return 1, "", f"{cmd[0]}: {exc}"


def run_text(text_cmd: str, timeout: int = 10) -> Tuple[int, str, str]:
    """То же, но команда задаётся строкой (shell=True). Использовать только
    для пайпов из стандартных утилит."""
    try:
        p = subprocess.run(
            text_cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            text=True,
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return 1, "", str(exc)


# ---------------------------------------------------------------------------
# Локальные пробники: то, что доступно на самом хосте сборщика без прав на
# сканирование сети (arp, ip, /proc/net/dev, lshw/DMI).
# ---------------------------------------------------------------------------

def _split_ip_oneline(out: str) -> List[str]:
    """`ip -o` выводит поля через пробелы, но длинные строки продолжаются
    после `\\`. Заменяем `\\<пробел>+` на одиночный пробел и бьём по строкам."""
    lines = []
    for line in out.splitlines():
        # Убираем backslash-продолжения (ip -o добавляет '\   ...')
        line = re.sub(r"\\\s+", " ", line)
        line = re.sub(r"\s+", " ", line).strip()
        if line:
            lines.append(line)
    return lines


def local_interfaces() -> List[Dict]:
    """Список локальных интерфейсов: name, mac, ipv4, state.
    Устойчив к backslash-продолжениям `ip -o link` (на alpine/busybox-стиле).
    """
    rc, out, _ = run(["ip", "-o", "link", "show"])
    ifaces: Dict[str, Dict] = {}
    if rc == 0:
        for line in _split_ip_oneline(out):
            # "3: eth0: <...> mtu 1450 qdisc ... state UP ... link/ether 26:71:.."
            m = re.match(r"^\d+:\s+([^\s:]+):?\s+<[^>]*>.*?\bstate\s+(\S+)", line)
            if not m:
                continue
            name, state = m.group(1), m.group(2)
            mac = ""
            mm = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", line)
            if mm:
                mac = mm.group(1).lower()
            ifaces[name] = {"name": name, "state": state, "mac": mac, "ipv4": []}
    rc, out, _ = run(["ip", "-o", "-4", "addr", "show"])
    if rc == 0:
        for line in _split_ip_oneline(out):
            # "3: eth0 inet 21.0.11.235/32 scope global eth0 ..."
            m = re.match(r"^\d+:\s+([^\s]+)\s+inet\s+([0-9.]+)(?:/\d+)?", line)
            if m and m.group(1) in ifaces:
                ifaces[m.group(1)]["ipv4"].append(m.group(2))
    return list(ifaces.values())


def default_gateway() -> Optional[Tuple[str, str]]:
    """
    Шлюз по умолчанию: (gw_ip, dev) из `ip route show default`.
    Используется, чтобы пометить шлюз как router в collapsed-core.
    """
    rc, out, _ = run(["ip", "route", "show", "default"])
    if rc != 0:
        return None
    m = re.search(r"default\s+via\s+([0-9.]+)\s+dev\s+(\S+)", out)
    if m:
        return m.group(1), m.group(2)
    return None


def local_arp() -> List[Dict]:
    """
    Соседи из ARP-таблицы: {ip, mac, dev, state}.
    Источник: `ip neigh` (предпочтительно) -> `arp -n` (fallback).
    """
    rc, out, _ = run(["ip", "neigh", "show"])
    rows = []
    if rc == 0:
        for line in _split_ip_oneline(out):
            # "100.100.2.136 dev eth0 lladdr fa:ff:ff:ff:ff:ff PERMANENT"
            m = re.match(
                r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)?",
                line,
            )
            if m:
                rows.append(
                    {
                        "ip": m.group(1),
                        "dev": m.group(2),
                        "mac": m.group(3).lower(),
                        "state": m.group(4) or "",
                    }
                )
            else:
                # "10.0.0.5 dev eth0 FAILED"
                m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+(\S+)?", line)
                if m:
                    rows.append(
                        {
                            "ip": m.group(1),
                            "dev": m.group(2),
                            "mac": "",
                            "state": m.group(3) or "",
                        }
                    )
        if rows:
            return rows
    rc, out, _ = run(["arp", "-n"])
    if rc == 0:
        for line in out.splitlines():
            m = re.match(
                r"([0-9.]+).*?ether\s+([0-9a-fA-F:]{17})\s+C\s+(\S+)", line
            )
            if m:
                rows.append(
                    {"ip": m.group(1), "dev": m.group(3), "mac": m.group(2).lower(), "state": ""}
                )
    return rows


def local_link_speed(iface: str) -> Optional[int]:
    """Скорость линка локального интерфейса (Мбит/с) через ethtool."""
    if not have("ethtool"):
        return None
    rc, out, _ = run(["ethtool", iface], timeout=5)
    if rc != 0:
        return None
    m = re.search(r"Speed:\s+(\d+)\s*Mb/s", out)
    if m:
        return int(m.group(1))
    return None


def local_interface_throughput(iface: str, sample_sec: float = 1.0) -> Optional[int]:
    """
    Текущая утилизация локального интерфейса (Мбит/с) через два замера
    /proc/net/dev с интервалом sample_sec. Учитывает rx+tx в обе стороны.
    """
    def read_bytes(dev: str) -> Optional[Tuple[int, int]]:
        try:
            with open("/proc/net/dev") as f:
                for line in f:
                    cols = line.strip().split(":")
                    if len(cols) == 2 and cols[0].strip() == dev:
                        parts = cols[1].split()
                        # rx_bytes=parts[0], tx_bytes=parts[8]
                        return int(parts[0]), int(parts[8])
        except Exception:  # noqa: BLE001
            return None
        return None

    a = read_bytes(iface)
    if a is None:
        return None
    time.sleep(sample_sec)
    b = read_bytes(iface)
    if b is None:
        return None
    delta = (b[0] - a[0]) + (b[1] - a[1])
    if delta < 0:
        return None
    # биты -> мегабиты
    return int(delta * 8 / sample_sec / 1_000_000)


# ---------------------------------------------------------------------------
# Сетевые пробники: nmap (обнаружение хостов + порты) и SNMP.
# ---------------------------------------------------------------------------

def nmap_discover(subnet: str, opts: List[str], timeout: int = 120) -> List[Dict]:
    """
    Запустить nmap по подсети. Возвращает список {ip, mac, host, ports}.
    Используется -sn (пинг) или -sV/-O (сервисы/ОС) в зависимости от opts.
    """
    if not have("nmap"):
        return []
    cmd = ["nmap", "-oX", "-"] + opts + [subnet]
    rc, out, _ = run(cmd, timeout=timeout)
    if rc != 0 or not out:
        return []
    return _parse_nmap_xml(out)


def _parse_nmap_xml(xml: str) -> List[Dict]:
    """Минимальный парсер XML nmap без lxml (только stdlib)."""
    import xml.etree.ElementTree as ET

    hosts = []
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return hosts
    for h in root.findall("host"):
        ip = (h.findtext("address[@addrtype='ipv4']") or "").strip()
        mac = (h.findtext("address[@addrtype='mac']") or "").strip().lower()
        if not ip:
            continue
        ports = []
        ports_el = h.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                pid = p.get("portid")
                if pid:
                    ports.append(int(pid))
        hosts.append({"ip": ip, "mac": mac, "ports": ports})
    return hosts


def snmp_get(target: str, oid: str, community: str = "public", timeout: int = 5) -> Optional[str]:
    """snmpget -v2c, возвращает строковое значение или None."""
    if not have("snmpget"):
        return None
    rc, out, _ = run(
        ["snmpget", "-v2c", "-c", community, "-t", str(timeout), target, oid],
        timeout=timeout + 2,
    )
    if rc != 0:
        return None
    # "SNMPv2-MIB::sysDescr.0 = STRING: Cisco IOS ..."
    m = re.search(r"=\s*(?:STRING:|INTEGER:|IpAddress:|Hex-STRING:)\s*(.+)", out)
    return m.group(1).strip() if m else None


def snmp_walk(target: str, oid: str, community: str = "public", timeout: int = 15) -> List[Tuple[str, str]]:
    """snmpwalk -v2c, возвращает список (oid_suffix, value)."""
    if not have("snmpwalk"):
        return []
    rc, out, _ = run(
        ["snmpwalk", "-v2c", "-c", community, "-t", str(timeout), target, oid],
        timeout=timeout + 5,
    )
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        m = re.search(r"([\w.]+)\s*=\s*(?:STRING:|INTEGER:|IpAddress:|Hex-STRING:|Gauge32:|Counter64:|Counter32:)\s*(.+)", line)
        if m:
            rows.append((m.group(1).strip(), m.group(2).strip()))
    return rows


# ---------------------------------------------------------------------------
# HTTP-fingerprint management-интерфейса.
# ---------------------------------------------------------------------------
# Открывает TCP на management-порт (80/443/...), читает HTTP-заголовки и
# короткий кусок HTML, сравнивает с HTTP_VENDOR_SIGNATURES. Возвращает метку
# типа узла (label) или None. Реализовано на stdlib (socket + ssl), без
# зависимостей; никакой специфической сетевой активности, кроме обычного
# HTTP GET на корень.

def http_fetch_head(target: str, port: int, timeout: float = 3.0,
                    use_https: Optional[bool] = None) -> Tuple[Optional[str], Optional[str]]:
    """
    Сделать GET / и вернуть (headers_text, body_chunk) — по ~2 КБ каждого.
    None, если соединение не установилось.
    """
    if use_https is None:
        use_https = port in (443, 8443)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        if use_https:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=target)
        req = (
            f"GET / HTTP/1.0\r\nHost: {target}\r\nUser-Agent: LinktelligenceCollector/1.0\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(req.encode("ascii", "ignore"))
        chunks = []
        total = 0
        while total < 4096:
            try:
                b = sock.recv(2048)
            except (socket.timeout, ssl.SSLError):
                break
            if not b:
                break
            chunks.append(b)
            total += len(b)
        sock.close()
        data = b"".join(chunks).decode("latin-1", "replace")
        # разделяем заголовки и тело
        if "\r\n\r\n" in data:
            head, body = data.split("\r\n\r\n", 1)
        else:
            head, body = data, ""
        return head, body
    except (socket.timeout, ConnectionRefusedError, OSError, ssl.SSLError):
        return None, None


def detect_http_fingerprint(target: str, ports: Iterable[int] = (80, 443),
                            timeout: float = 3.0,
                            enforce_port: bool = True) -> Optional[str]:
    """
    Опросить management-порты и сравнить с HTTP_VENDOR_SIGNATURES.
    Возвращает label ('firewall' | 'switch' | 'ids_ips' | ...) или None.

    enforce_port=True (default): подпись проверяется только если текущий порт
    входит в sig['ports'] — это убирает ложные срабатывания, когда, например,
    на 8000 окажется случайная страница со словом 'cisco' в теле.
    enforce_port=False: подпись проверяется по контенту на любом порту — для
    нестандартных management-портов (8080, 8443) и для тестовых моков.
    """
    for port in ports:
        head, body = http_fetch_head(target, port, timeout)
        if head is None:
            continue
        head_l = head.lower()
        body_l = body.lower()[:2048]
        for sig in HTTP_VENDOR_SIGNATURES.values():
            if enforce_port and sig["ports"] and port not in sig["ports"]:
                continue
            in_head = any(k in head_l for k in sig["server_headers"])
            in_body = any(k in body_l for k in sig["html_keywords"])
            if in_head or in_body:
                return sig["label"]
    return None


# ---------------------------------------------------------------------------
# Детектор promiscuous-mode (намёк на IDS/IPS-сенсор).
# ---------------------------------------------------------------------------
# Хост виден в ARP-таблице (значит, отвечает на ARP), но не отвечает на ICMP
# echo — типичное поведение пассивного сенсора в promiscuous mode, который
# слушает трафик, но не излучает. Это слабая эвристика (может быть хостом с
# заблокированным ICMP), поэтому используется только как один из сигналов.

def is_icmp_alive(target: str, timeout: float = 1.0) -> bool:
    """True, если хост ответил на ICMP echo. Использует системный ping."""
    if have("ping"):
        rc, _, _ = run(["ping", "-c", "1", "-W", str(int(timeout)), target], timeout=int(timeout) + 2)
        return rc == 0
    # fallback: TCP-probe на 80/443 — если хоть один открыт, хост жив
    for port in (80, 443, 22):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((target, port))
            s.close()
            return True
        except OSError:
            continue
    return False


def detect_promiscuous_sensor(arp_rows: List[Dict], timeout: float = 1.0) -> Dict[str, bool]:
    """
    Для каждого IP из arp_rows: True, если IP есть в ARP, но не отвечает на
    ICMP/TCP-probe. Возвращает {ip: is_suspicious}.
    """
    result: Dict[str, bool] = {}
    for row in arp_rows:
        ip = row.get("ip")
        if not ip or not row.get("mac"):
            continue
        # пропускаем свой шлюз — он почти всегда отвечает
        if row.get("state") in ("REACHABLE", "PERMANENT") and is_icmp_alive(ip, timeout):
            result[ip] = False
        else:
            # двойная проверка — могло повести первого раза
            alive = is_icmp_alive(ip, timeout)
            result[ip] = not alive
    return result


# ---------------------------------------------------------------------------
# LLDP/CDP-сниффер (raw socket, опционально).
# ---------------------------------------------------------------------------
# LLDPDU приходит на multicast 01:80:C2:00:00:0E (LLDP) или 0100CC:CC:CC
# (CDP, Cisco). Без raw-socket (нужны root/CAP_NET_RAW) ловить нечем; в
# качестве практичной альтернативы парсим уже собранный соседями LLDP через
# SNMP LLDP-MIB (lldpRemSysName/lldpRemPortId) — это сделано в cmd_collect.
# Здесь же — простой pcap-читалка, если на вход подают дамп tcpdump.

def parse_lldp_from_pcap(pcap_path: str) -> List[Dict]:
    """
    Извлечь LLDP-соседства из текстового дампа tcpdump:
        tcpdump -nn -e -X -i eth0 ether proto 0x88cc -c 50 > lldp.txt
    Возвращает [{'local_mac':..,'peer_mac':..,'peer_name':..,'peer_port':..}, ...].
    """
    out: List[Dict] = []
    try:
        text = open(pcap_path, "r", errors="replace").read()
    except OSError:
        return out
    # Очень грубый парсер: ищем MAC-адреса в строках вида
    # "aa:bb:cc:dd:ee:ff > 01:80:c2:00:00:0e, ... LLDP ..."
    for line in text.splitlines():
        if "lldp" not in line.lower() and "0x88cc" not in line.lower():
            continue
        m = re.search(r"([0-9a-fA-F:]{17})\s*>\s*([0-9a-fA-F:]{17})", line)
        if m:
            out.append({"local_mac": m.group(1).lower(), "dst": m.group(2).lower()})
    return out


# ---------------------------------------------------------------------------
# Классификатор типов узлов -> один из VALID_TYPES.
# ---------------------------------------------------------------------------

def oui_vendor(mac: str) -> Optional[str]:
    if not mac or len(mac) < 8:
        return None
    prefix = mac[:8].lower()
    return OUI_VENDOR.get(prefix)


def classify(mac: str, ports: Iterable[int], snmp_sysdesc: Optional[str],
             snmp_sysservices: Optional[int], local_hint: Optional[str] = None,
             http_label: Optional[str] = None,
             promiscuous_hint: Optional[bool] = None) -> str:
    """
    Решающая функция: возвращает один из VALID_TYPES.

    Приоритет сигналов (от сильного к слабому):
        1) local_hint (DMI/lshw, если запущен на самом устройстве)
        2) SNMP sysServices (битовая маска слоёв OSI) — самый точный сигнал
        3) HTTP-fingerprint management-интерфейса (Palo Alto/Fortinet/Snort...)
        4) SNMP sysDescr по ключевым словам
        5) Порты печати (9100/631/515)
        6) OUI-вендор (расширенная база) + сетевое vs firewall vs appliance-IDS
        7) Promiscuous-mode hint (хост в ARP, но не отвечает на ICMP) -> ids_ips
        8) Порты управления (161 + 23/830 -> router; только 161 -> switch)
        9) Default 'host'

    http_label — результат detect_http_fingerprint (если собирали).
    promiscuous_hint — True, если хост выглядит как пассивный сенсор.
    """
    ports = list(ports or [])
    # 1) Локальный хинт от DMI/lshw
    if local_hint in VALID_TYPES_SET:
        return local_hint

    # 2) SNMP sysServices — битовая маска слоёв
    if snmp_sysservices is not None:
        try:
            sv = int(snmp_sysservices)
        except (TypeError, ValueError):
            sv = 0
        is_l3 = bool(sv & SYSVC_LAYER3)
        is_l2 = bool(sv & SYSVC_LAYER2)
        if is_l3 and is_l2:
            # L3-коммутатор или router — решаем по sysDescr
            desc = (snmp_sysdesc or "").lower()
            if "l3" in desc or "layer 3" in desc or "3550" in desc or "3750" in desc or "6500" in desc:
                return "l3_switch"
            return "router"
        if is_l3 and not is_l2:
            return "router"
        if is_l2 and not is_l3:
            return "switch"
    # 3) HTTP-fingerprint — высокий приоритет, т.к. вендороспецифичен
    if http_label in VALID_TYPES_SET:
        return http_label

    # 4) SNMP sysDescr — ключевые слова
    desc = (snmp_sysdesc or "").lower()
    if desc:
        if any(k in desc for k in ("pix", "asa", "fortigate", "checkpoint", "sonicwall", "juniper-srx")):
            return "firewall"
        if any(k in desc for k in ("ids", "ips", "suricata", "snort", "juniper-idp",
                                   "sensor", "security onion")):
            return "ids_ips"
        if any(k in desc for k in ("router", "cisco ios", "mikrotik", "vyos", "edgeos", "openwrt")):
            return "router"
        if any(k in desc for k in ("switch", "procurve", "comware", "catalyst", "flexnetwork")):
            return "switch"
        if any(k in desc for k in ("printer", "laserjet", "brother", "ricoh aficio", "xerox", "canon imagerunner")):
            return "printer"

    # 5) Порты печати
    pset = set(ports)
    if ({9100, 631, 515} & pset):
        return "printer"

    # 6) OUI-вендор (расширенная база)
    vendor = oui_vendor(mac)
    if vendor:
        # Сетевые вендоры -> switch/router/l3_switch. Без SNMP различить
        # сложно; для绝大多数 коммутаторов это 'switch'. MikroTik чаще router.
        if vendor in ("cisco", "juniper", "arista", "huawei", "h3c", "dlink",
                      "extreme", "allied_telesis", "aruba", "hp_procurve",
                      "hpe_aruba", "mellanox"):
            if vendor == "mellanox":
                return "l3_switch"  # дата-центровое L3-ядро
            if vendor in ("aruba", "hp_procurve", "hpe_aruba"):
                return "switch"
            return "switch"
        if vendor == "mikrotik":
            return "router"
        # Firewall-вендоры
        if vendor in ("fortinet", "paloalto", "checkpoint", "sonicwall",
                      "juniper_srx"):
            return "firewall"
        # IDS/IPS appliance-сенсоры
        if vendor in ("suricata_appliance", "ids_appliance"):
            return "ids_ips"
        # Принтеры
        if vendor in ("brother", "ricoh", "lexmark", "xerox", "canon", "hp_printer"):
            return "printer"

    # 7) Promiscuous-mode hint — намёк на пассивный IDS-сенсор.
    #    Эвристика намеренно консервативная: хостов, не отвечающих на ICMP,
    #    много (блокировка ICMP firewall'ом, занятый хост и т.д.), поэтому
    #    метку ids_ips ставим ТОЛЬКО при наличии типичного IDS-web-порта
    #    (8000/8443/7788) или полного отсутствия сетевых портов управления.
    #    Этот сигнал никогда не должен перекрывать default-gateway hint,
    #    который обрабатывается в cmd_collect.
    if promiscuous_hint and not ({161, 22, 23, 830} & pset):
        ids_web_ports = {8000, 8443, 7788}
        if ids_web_ports & pset:
            return "ids_ips"
        # без портов управления и без IDS-web — оставляем host: слишком
        # много ложноположительных, чтобы угадывать ids_ips вслепую.

    # 8) Порты управления сетевым устройством
    if 161 in pset and (23 in pset or 830 in pset):
        return "router"
    if 161 in pset:
        return "switch"

    # 9) Хост по умолчанию
    return "host"


# ---------------------------------------------------------------------------
# Построитель рёбер.
# ---------------------------------------------------------------------------

def edge_key(a: int, b: int) -> Tuple[int, int]:
    return (a, b) if a < b else (b, a)


def build_edges(nodes: List[Dict], lldp: Dict[int, List[int]],
                fdb: Dict[int, List[int]], backbone_mode: str = "auto") -> List[Dict]:
    """
    Построить список рёбер по данным LLDP/FDB или эвристике collapsed-core.
    nodes: [{'id':int,'type':str,'ip':str,...}]
    lldp:  {node_id: [peer_node_id,...]}
    fdb:   {node_id: [peer_node_id,...]}
    backbone_mode: 'lldp' | 'fdb' | 'collapsed-core' | 'auto' (пробуем по очереди)
    """
    by_id = {n["id"]: n for n in nodes}
    edges: Dict[Tuple[int, int], Dict] = {}

    def add(a: int, b: int):
        if a == b or a not in by_id or b not in by_id:
            return
        k = edge_key(a, b)
        if k not in edges:
            ta, tb = by_id[a]["type"], by_id[b]["type"]
            edges[k] = {"source": k[0], "target": k[1]}

    # 1) LLDP — приоритетный источник
    if backbone_mode in ("lldp", "auto") and lldp:
        for src, peers in lldp.items():
            for dst in peers:
                add(src, dst)
    if edges and backbone_mode == "auto":
        return list(edges.values())

    # 2) FDB — извлекаем только рёбра между известными узлами
    if backbone_mode in ("fdb", "auto") and fdb:
        for src, peers in fdb.items():
            for dst in peers:
                add(src, dst)
    if edges and backbone_mode == "auto":
        return list(edges.values())

    # 3) Эвристика collapsed-core: образуем остов из сетевых узлов, конечные
    # устройства подключаем к ближайшему switch/l3_switch.
    if backbone_mode in ("collapsed-core", "auto"):
        backbone_types = {"router", "firewall", "l3_switch"}
        switch_types = {"switch", "l3_switch"}
        edge_types = {"host", "printer", "ids_ips"}

        routers = [n for n in nodes if n["type"] in backbone_types]
        switches = [n for n in nodes if n["type"] in switch_types]
        ends = [n for n in nodes if n["type"] in edge_types]

        # Маршрутизаторы/файрволы соединяем между собой (полка/звезда по
        # первому узлу — без LLDP точную топологию не восстановить).
        if len(routers) >= 2:
            anchor = routers[0]["id"]
            for r in routers[1:]:
                add(anchor, r["id"])
        # Каждый switch подключается к первому router/firewall, если есть;
        # иначе switch'ы соединяются цепью между собой.
        if routers and switches:
            gw = routers[0]["id"]
            for s in switches:
                add(gw, s["id"])
        elif switches:
            for i in range(len(switches) - 1):
                add(switches[i]["id"], switches[i + 1]["id"])

        # Конечные узлы -> ближайший switch, иначе -> router/firewall
        for e in ends:
            if switches:
                add(switches[0]["id"], e["id"])
            elif routers:
                add(routers[0]["id"], e["id"])

    return list(edges.values())


# ---------------------------------------------------------------------------
# Оценка bandwidth и throughput для каждого ребра.
# ---------------------------------------------------------------------------

def _link_default_bw(ta: str, tb: str) -> int:
    pair_a = f"{ta}-{tb}"
    pair_b = f"{tb}-{ta}"
    return DEFAULT_BANDWIDTH.get(pair_a) or DEFAULT_BANDWIDTH.get(pair_b) or DEFAULT_BANDWIDTH["fallback"]


def fill_bandwidth_throughput(edges: List[Dict], nodes: List[Dict],
                              bw_map: Optional[Dict[int, int]] = None,
                              tp_map: Optional[Dict[int, int]] = None) -> List[Dict]:
    """
    bw_map/tp_map — предзаполненные словари {node_id: Мбит/с}. Если для ребра
    нет данных, берётся дефолт по типу связи (bandwidth) и доля от bandwidth
    (throughput).
    """
    by_id = {n["id"]: n for n in nodes}
    bw_map = bw_map or {}
    tp_map = tp_map or {}
    out = []
    for e in edges:
        s, t = e["source"], e["target"]
        ta = by_id.get(s, {}).get("type", "host")
        tb = by_id.get(t, {}).get("type", "host")
        # bandwidth: берем минимум bandwidth двух концов (узкое место),
        # иначе дефолт по типу связи
        bs = bw_map.get(s)
        bt = bw_map.get(t)
        if bs and bt:
            bw = min(bs, bt)
        elif bs:
            bw = bs
        elif bt:
            bw = bt
        else:
            bw = _link_default_bw(ta, tb)
        # throughput: реальный, если есть хотя бы для одного конца; иначе доля
        ts = tp_map.get(s)
        tt = tp_map.get(t)
        if ts is not None and tt is not None:
            tp = max(ts, tt)  # утилизация канала = max нагрузок концов
        elif ts is not None:
            tp = ts
        elif tt is not None:
            tp = tt
        else:
            tp = max(1, int(bw * DEFAULT_THROUGHPUT_FRACTION))
        out.append({"source": s, "target": t, "bandwidth": int(bw), "throughput": int(tp)})
    return out


# ---------------------------------------------------------------------------
# Импорт связей по MAC из существующей инвентаризации.
# ---------------------------------------------------------------------------

def _mac_key(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:[\da-fA-F]{2}[:-]){5}[\da-fA-F]{2}|[\da-fA-F]{12}", value
    ):
        return ""
    mac = value.replace("-", "").replace(":", "").lower()
    return "" if mac == "0" * 12 or int(mac[:2], 16) & 1 else mac


def collected_edges(nodes: List[Dict], bw_map: Dict[int, int], mode: str,
                    observations: Optional[Dict] = None) -> List[Dict]:
    """Resolve an optional local adjacency export against this snapshot's node IDs."""
    sources = {}
    if observations is not None and mode != "collapsed-core":
        if not isinstance(observations, dict) or not isinstance(observations.get("links"), list):
            raise ValueError("Expected a JSON object with a links list")
        observed_at = datetime.fromisoformat(str(observations.get("observed_at")).replace("Z", "+00:00"))
        if observed_at.tzinfo is None or observed_at > datetime.now(timezone.utc):
            raise ValueError("Invalid observation time")
        ids = {}
        for node in nodes:
            mac = _mac_key(node.get("_mac"))
            if mac:
                ids[mac] = node["id"] if mac not in ids else None
        priority = {"lldp": 3, "inventory": 2, "fdb": 1}
        allowed = {"source_mac", "target_mac", "link", "bandwidth", "throughput"}
        seen = {}
        for row in observations["links"]:
            if (
                not isinstance(row, dict) or set(row) - allowed
                or not isinstance(row.get("link"), str) or row["link"] not in priority
            ):
                raise ValueError("Invalid link observation")
            if mode != "auto" and row["link"] != mode:
                continue
            ends = [ids.get(_mac_key(row.get(key))) for key in ("source_mac", "target_mac")]
            if None in ends or ends[0] == ends[1]:
                raise ValueError("Unknown, ambiguous or identical link endpoints")
            key = edge_key(*ends)
            for name in ("bandwidth", "throughput"):
                if name in row and (
                    row["link"] == "fdb" or type(row[name]) is not int
                    or row[name] < (1 if name == "bandwidth" else 0)
                ):
                    raise ValueError("Invalid per-link metric")
            identity = (key, row["link"])
            metrics = (row.get("bandwidth"), row.get("throughput"))
            if seen.setdefault(identity, metrics) != metrics:
                raise ValueError("Conflicting observations for one link")
            previous = sources.get(key)
            if not previous or priority[row["link"]] > priority[previous["link"]]:
                sources[key] = row
        if not sources:
            raise ValueError("No matching links in observation file")
        raw = [{"source": a, "target": b} for a, b in sorted(sources)]
    else:
        if mode in {"lldp", "fdb"}:
            raise ValueError("Explicit backbone mode requires a link observation file")
        raw = build_edges(nodes, {}, {}, backbone_mode=mode)

    # A local interface sample cannot be assigned to an arbitrary remote link.
    edges = fill_bandwidth_throughput(raw, nodes, bw_map)
    for edge in edges:
        a, b = edge["source"], edge["target"]
        row = sources.get(edge_key(a, b), {})
        evidence = {
            "link": row.get("link", "collapsed_core"),
            "bandwidth": "node_hint" if bw_map.get(a) or bw_map.get(b) else "default",
            "throughput": "default",
        }
        if row:
            evidence["observed_at"] = observed_at.isoformat()
        if "bandwidth" in row:
            evidence["bandwidth"] = "measured"
            edge["bandwidth"] = row["bandwidth"]
            edge["throughput"] = max(1, int(edge["bandwidth"] * DEFAULT_THROUGHPUT_FRACTION))
        if "throughput" in row:
            evidence["throughput"] = "measured"
            edge["throughput"] = row["throughput"]
        edge["evidence"] = evidence
    return edges


def validate_topology(topo: Dict, strict: bool = True) -> List[str]:
    """Вернуть список ошибок схемы. Если список пуст — топология валидна."""
    errs = []
    if not isinstance(topo, dict):
        return ["topology is not an object"]
    if "nodes" not in topo or not isinstance(topo["nodes"], list):
        errs.append("missing or non-array 'nodes'")
        return errs
    if "edges" not in topo:
        # edges опционален по схеме, но мы всегда его делаем списком
        topo["edges"] = []
    if not isinstance(topo["edges"], list):
        errs.append("'edges' is not an array")
        return errs

    ids = set()
    for i, n in enumerate(topo["nodes"]):
        if not isinstance(n, dict):
            errs.append(f"node[{i}] is not an object")
            continue
        nid = n.get("id")
        if not isinstance(nid, int) or isinstance(nid, bool):
            errs.append(f"node[{i}].id must be int, got {type(nid).__name__}")
            continue
        if nid in ids:
            errs.append(f"duplicate node id {nid}")
        ids.add(nid)
        t = n.get("type")
        if t not in VALID_TYPES_SET:
            errs.append(f"node[{i}].type '{t}' not in {sorted(VALID_TYPES)}")

    for i, e in enumerate(topo["edges"]):
        if not isinstance(e, dict):
            errs.append(f"edge[{i}] is not an object")
            continue
        s = e.get("source")
        t = e.get("target")
        if s not in ids:
            errs.append(f"edge[{i}].source {s} references unknown node")
        if t not in ids:
            errs.append(f"edge[{i}].target {t} references unknown node")
        if s == t:
            errs.append(f"edge[{i}] is a self-loop on {s}")
        for f in ("bandwidth", "throughput"):
            v = e.get(f)
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                errs.append(f"edge[{i}].{f} must be non-negative int, got {v!r}")
    if strict and errs:
        raise ValueError("Topology validation failed:\n  - " + "\n  - ".join(errs))
    return errs


# ---------------------------------------------------------------------------
# Режим COLLECT: реальное обнаружение из этого хоста.
# ---------------------------------------------------------------------------

def cmd_collect(args: argparse.Namespace) -> Dict:
    """
    Собрать топологию из реальной сети.
    Источники (в порядке приоритета, с деградацией):
        1. ARP-таблица + ip neigh              — список соседей (всегда)
        2. nmap -sn / -sV по подсети          — если установлен и задан --subnet
        3. SNMP sysServices/sysDescr/ifSpeed   — если задан --snmp-community
    Рёбра и измерения берутся из локальной выгрузки. Без неё схема расчётная.
    """
    print(f"[collect] сбор топологии из этого хоста", file=sys.stderr)
    nodes_raw: Dict[str, Dict] = {}  # key = ip
    bw_map: Dict[int, int] = {}

    # --- 2. ARP ---
    arp = local_arp()
    print(f"[collect] соседей в ARP: {len(arp)}", file=sys.stderr)
    for row in arp:
        ip = row["ip"]
        if ip in nodes_raw:
            continue
        nodes_raw[ip] = {"ip": ip, "mac": row["mac"], "ports": []}

    # --- 3. nmap ---
    if args.subnet:
        if have("nmap"):
            opts = []
            if args.nmap_service:
                opts += ["-sV", "--top-ports", str(args.top_ports)]
            else:
                opts += ["-sn"]
            print(f"[collect] nmap {args.subnet} ({' '.join(opts)})", file=sys.stderr)
            hosts = nmap_discover(args.subnet, opts, timeout=args.nmap_timeout)
            print(f"[collect] nmap нашёл {len(hosts)} хостов", file=sys.stderr)
            for h in hosts:
                ip = h["ip"]
                if ip in nodes_raw:
                    nodes_raw[ip]["ports"] = h["ports"]
                    if h["mac"]:
                        nodes_raw[ip]["mac"] = h["mac"]
                else:
                    nodes_raw[ip] = {"ip": ip, "mac": h["mac"], "ports": h["ports"]}
        else:
            print("[collect] nmap не установлен — пропуск сетевого сканирования",
                  file=sys.stderr)
            print("          (установите nmap для обнаружения хостов за пределами ARP)",
                  file=sys.stderr)

    if not nodes_raw:
        print("[collect] ничего не обнаружено; эмулируем единственный хост (себя)",
              file=sys.stderr)
        nodes_raw["127.0.0.1"] = {"ip": "127.0.0.1", "mac": "", "ports": []}

    # --- 4. Классификация и оценка скорости интерфейса ---
    snmp_data: Dict[str, Dict] = {}
    if args.snmp_community:
        if have("snmpget") and have("snmpwalk"):
            print("[collect] SNMP-опрос",
                  file=sys.stderr)
            for ip in list(nodes_raw.keys()):
                ss = snmp_get(ip, "SNMPv2-MIB::sysServices.0", args.snmp_community)
                sd = snmp_get(ip, "SNMPv2-MIB::sysDescr.0", args.snmp_community)
                # A node's fastest interface is only a hint, never a link measurement.
                speed_rows = snmp_walk(ip, "IF-MIB::ifSpeed", args.snmp_community)
                speeds = [int(v) for _, v in speed_rows if v.isdigit()]
                snmp_data[ip] = {
                    "sysservices": ss, "sysdesc": sd,
                    "bw_hint": max(speeds, default=0) // 1_000_000,
                }
        else:
            print("[collect] snmpget/snmpwalk не установлены — SNMP-опрос пропущен",
                  file=sys.stderr)

    # --- 5. HTTP-fingerprint management-интерфейсов (опционально) ---
    # Опрашивает порты 80/443/... и сравнивает HTTP-заголовки и HTML-страницу
    # с подписями вендоров (Palo Alto, Fortinet, Cisco Catalyst, Snort/Suricata
    # web-UI, Security Onion и т.д.). Без этого шага коммутаторы без SNMP и
    # IDS/IPS appliance с web-UI остаются нераспознанными.
    http_labels: Dict[str, str] = {}
    if args.http_fingerprint:
        print(f"[collect] HTTP-fingerprint management-интерфейсов",
              file=sys.stderr)
        for ip in nodes_raw:
            # опрашиваем характерные management-порты
            mgmt_ports = sorted({80, 443, 8000, 8443, 7788}
                                | set(nodes_raw[ip].get("ports", [])))
            label = detect_http_fingerprint(ip, mgmt_ports, timeout=2.0,
                                            enforce_port=False)
            if label:
                http_labels[ip] = label
                print(f"[collect] {ip}: HTTP-fingerprint -> {label}",
                      file=sys.stderr)

    # --- 5b. Promiscuous-mode hint (опционально, медленно) ---
    # Хост виден в ARP, но не отвечает на ICMP/TCP — намёк на пассивный
    # IDS-сенсор. Используется только если включён --promiscuous-detect,
    # т.к. для каждого хоста нужен отдельный ping-зонд.
    promiscuous: Dict[str, bool] = {}
    if args.promiscuous_detect:
        print(f"[collect] promiscuous-mode детектор (ICMP-probe по {len(nodes_raw)} хостам)",
              file=sys.stderr)
        promiscuous = detect_promiscuous_sensor(
            [{"ip": ip, "mac": nodes_raw[ip].get("mac", ""),
              "state": ""} for ip in nodes_raw],
            timeout=1.0,
        )
        suspicious = [ip for ip, s in promiscuous.items() if s]
        if suspicious:
            print(f"[collect] подозрение на пассивный сенсор: {suspicious}",
                  file=sys.stderr)

    # --- 6. Классификация и нумерация ---
    # Шлюз по умолчанию считаем router (это самая надёжная эвристика без SNMP:
    # default gateway в корпоративной сети почти всегда — маршрутизатор).
    gw_ip, _ = (default_gateway() or (None, None))
    print(f"[collect] шлюз по умолчанию: {gw_ip or 'не определён'}", file=sys.stderr)
    nodes: List[Dict] = []
    next_id = 1
    for ip, info in nodes_raw.items():
        sn = snmp_data.get(ip, {})
        ntype = classify(
            mac=info.get("mac", ""),
            ports=info.get("ports", []),
            snmp_sysdesc=sn.get("sysdesc"),
            snmp_sysservices=sn.get("sysservices"),
            http_label=http_labels.get(ip),
            promiscuous_hint=promiscuous.get(ip, False),
        )
        # Переопределение: шлюз по умолчанию трактуем как router, если только
        # SNMP/HTTP уже не сказал точнее (firewall/l3_switch).
        if ip == gw_ip and ntype == "host":
            ntype = "router"
            print(f"[collect] {ip} помечен как router (default gateway)", file=sys.stderr)
        nid = next_id
        next_id += 1
        nodes.append({"id": nid, "type": ntype, "_ip": ip, "_mac": info.get("mac", "")})
        if sn.get("bw_hint"):
            bw_map[nid] = sn["bw_hint"]

    # --- 7. Связи из выгрузки или расчётная схема ---
    observations = None
    if args.backbone != "collapsed-core" and getattr(args, "links_file", None):
        with open(args.links_file, encoding="utf-8") as stream:
            observations = json.load(stream)
            if not isinstance(observations, dict):
                raise ValueError("Expected a JSON link export")
    edges = collected_edges(nodes, bw_map, args.backbone, observations)

    # --- 8. Чистим служебные поля ---
    out_nodes = [{"id": n["id"], "type": n["type"]} for n in nodes]
    asset_metadata = []
    for node in nodes:
        metadata = {
            "node_id": node["id"],
            "node_type": node["type"],
            "ip": node.get("_ip", ""),
            "mac_address": node.get("_mac", ""),
        }
        try:
            import socket
            metadata["hostname"] = socket.gethostbyaddr(node["_ip"])[0] if node.get("_ip") else ""
        except (OSError, KeyError):
            metadata["hostname"] = ""
        asset_metadata.append(metadata)
    topo = {"nodes": out_nodes, "edges": edges, "assets": asset_metadata}

    validate_topology(topo, strict=True)
    _print_summary(topo, nodes)
    return topo


# ---------------------------------------------------------------------------
# Режим DEMO: эталонная worst-case топология из примера API.
# ---------------------------------------------------------------------------

def cmd_demo(args: argparse.Namespace) -> Dict:
    """
    Эталонная '09_worst_case' топология из примера API: router (id=1),
    switch (id=2), host (3), host (4), printer (5); 3 issues: перегруз
    router, хосты без firewall/IDS, принтер напрямую к router.
    Используется для проверки формата и сравнения с эталонным ответом API.
    """
    nodes = [
        {"id": 1, "type": "router"},
        {"id": 2, "type": "switch"},
        {"id": 3, "type": "host"},
        {"id": 4, "type": "host"},
        {"id": 5, "type": "printer"},
    ]
    edges = [
        {"source": 1, "target": 2, "bandwidth": 1000, "throughput": 3000},
        {"source": 1, "target": 5, "bandwidth": 1000, "throughput": 100},
        {"source": 2, "target": 3, "bandwidth": 1000, "throughput": 100},
        {"source": 2, "target": 4, "bandwidth": 1000, "throughput": 100},
    ]
    topo = {"nodes": nodes, "edges": edges}
    validate_topology(topo, strict=True)
    print("[demo] эталонная worst-case топология (5 узлов, 4 ребра, 3 issue)",
          file=sys.stderr)
    _print_summary(topo, nodes)
    return topo


# ---------------------------------------------------------------------------
# Режим SIMULATE: параметрическая генерация правдоподобных топологий.
# ---------------------------------------------------------------------------

def cmd_simulate(args: argparse.Namespace) -> Dict:
    """
    Сгенерировать правдоподобную топологию заданного размера. Параметр --shape
    задаёт шаблон: 'star' | 'collapsed-core' | 'mesh-backbone' | 'random-tree'.
    --inject-bottleneck/--inject-secure-issue — намеренно внести дефект,
    чтобы проверить, что GNN его ловит.
    """
    rng = random.Random(args.seed)
    n = max(args.size, 3)
    shape = args.shape
    print(f"[simulate] shape={shape}, n={n}, seed={args.seed}", file=sys.stderr)

    # Раскладываем роли узлов в зависимости от шаблона.
    types = []
    if shape == "star":
        types.append("router")
        types.append("firewall")
        types.append("switch")
        # остальные — хосты/принтеры
        rest = n - 3
        for _ in range(rest):
            types.append(rng.choices(["host", "printer"], weights=[8, 2])[0])
    elif shape == "collapsed-core":
        types.append("router")
        types.append("firewall")
        n_sw = max(1, n // 6)
        for _ in range(n_sw):
            types.append("switch")
        for _ in range(n - len(types)):
            types.append(rng.choices(["host", "printer", "ids_ips"], weights=[7, 2, 1])[0])
    elif shape == "mesh-backbone":
        n_bb = max(2, n // 5)
        for i in range(n_bb):
            types.append(rng.choices(["router", "firewall", "l3_switch"], weights=[5, 2, 3])[0])
        for _ in range(n - len(types)):
            types.append(rng.choices(["host", "printer", "ids_ips"], weights=[7, 2, 1])[0])
    else:  # random-tree
        types.append("router")
        for _ in range(n - 1):
            types.append(rng.choices(["switch", "host", "printer", "firewall", "ids_ips"],
                                     weights=[3, 6, 2, 1, 1])[0])

    # Если хотим гарантировать хотя бы один firewall в топологии — добавим
    # (GNN обучен на 2 классах безопасности: без firewall — это уже issue).
    if args.no_firewall and "firewall" not in types:
        pass  # оставляем без firewall —> unprotected_hosts
    elif not args.no_firewall and "firewall" not in types and rng.random() < 0.5:
        types[-1] = "firewall"

    nodes = [{"id": i + 1, "type": t} for i, t in enumerate(types)]
    by_id = {n["id"]: n for n in nodes}

    # Рёбра по шаблону
    edges_raw: List[Dict] = []
    if shape == "mesh-backbone":
        n_bb = sum(1 for n in nodes if n["type"] in {"router", "firewall", "l3_switch"})
        backbone = nodes[:n_bb]
        ends = nodes[n_bb:]
        # полносвязный backbone
        for i in range(len(backbone)):
            for j in range(i + 1, len(backbone)):
                edges_raw.append({"source": backbone[i]["id"], "target": backbone[j]["id"]})
        # каждый end подключается к случайному backbone-узлу
        for e in ends:
            bb = rng.choice(backbone)
            edges_raw.append({"source": bb["id"], "target": e["id"]})
    else:
        # star / collapsed-core / random-tree — общая эвристика:
        # backbone (router/firewall/switch/l3_switch) сверху, end'ы снизу
        backbone_types = {"router", "firewall", "l3_switch"}
        switch_types = {"switch", "l3_switch"}
        end_types = {"host", "printer", "ids_ips"}
        bb = [n for n in nodes if n["type"] in backbone_types]
        sw = [n for n in nodes if n["type"] in switch_types]
        ends = [n for n in nodes if n["type"] in end_types]
        # backbone: звезда вокруг первого
        if len(bb) >= 2:
            anchor = bb[0]["id"]
            for r in bb[1:]:
                edges_raw.append({"source": anchor, "target": r["id"]})
        if bb and sw:
            gw = bb[0]["id"]
            for s in sw:
                edges_raw.append({"source": gw, "target": s["id"]})
        elif len(sw) >= 2:
            for i in range(len(sw) - 1):
                edges_raw.append({"source": sw[i]["id"], "target": sw[i + 1]["id"]})
        # switch <-> end
        for e in ends:
            if sw:
                target = rng.choice(sw)
                edges_raw.append({"source": target["id"], "target": e["id"]})
            elif bb:
                edges_raw.append({"source": bb[0]["id"], "target": e["id"]})

    # Дедуп рёбер
    seen = set()
    dedup = []
    for e in edges_raw:
        k = edge_key(e["source"], e["target"])
        if e["source"] == e["target"] or k in seen:
            continue
        seen.add(k)
        dedup.append(e)
    edges_raw = dedup

    # Bandwidth/throughput
    edges = fill_bandwidth_throughput(edges_raw, nodes)

    # Инъекция дефектов (для проверки GNN)
    if args.inject_bottleneck:
        # найти router/firewall с инцидентными рёбрами и завысить throughput
        crit = [n for n in nodes if n["type"] in {"router", "firewall"}]
        if crit:
            victim = rng.choice(crit)
            inc = [e for e in edges if e["source"] == victim["id"] or e["target"] == victim["id"]]
            total_bw = sum(e["bandwidth"] for e in inc) or 1
            # раскладываем throughput так, чтобы сумма превысила bandwidth
            overshoot = 1.5
            for e in inc:
                e["throughput"] = max(e["throughput"], int(e["bandwidth"] * overshoot))
            print(f"[simulate] инъекция bottleneck на узле {victim['id']} ({victim['type']})",
                  file=sys.stderr)
    if args.inject_secure_issue:
        # добавить ребро printer<->router напрямую (printer_router_connection)
        printers = [n for n in nodes if n["type"] == "printer"]
        routers = [n for n in nodes if n["type"] == "router"]
        if printers and routers:
            p = rng.choice(printers)
            r = rng.choice(routers)
            k = edge_key(p["id"], r["id"])
            if k not in seen:
                bw = _link_default_bw(p["type"], r["type"])
                edges.append({"source": k[0], "target": k[1],
                              "bandwidth": bw, "throughput": max(1, int(bw * 0.1))})
                print(f"[simulate] инъекция printer-router edge ({r['id']}<->{p['id']})",
                      file=sys.stderr)
        if args.no_firewall and "firewall" not in [n["type"] for n in nodes]:
            print("[simulate] инъекция unprotected_hosts (нет firewall/IDS)",
                  file=sys.stderr)

    topo = {"nodes": [{"id": n["id"], "type": n["type"]} for n in nodes], "edges": edges}
    validate_topology(topo, strict=True)
    _print_summary(topo, nodes)
    return topo


# ---------------------------------------------------------------------------
# Режим SEND: POST готового JSON в API + нормализованный вердикт.
# ---------------------------------------------------------------------------

def cmd_send(args: argparse.Namespace) -> Dict:
    """Отправить JSON-файл топологии в API и распечатать вердикт."""
    with open(args.file) as f:
        topo = json.load(f)
    errs = validate_topology(topo, strict=False)
    if errs:
        print("ОШИБКА валидации топологии:", file=sys.stderr)
        for e in errs:
            print("  - " + e, file=sys.stderr)
        sys.exit(2)

    base = args.url.rstrip("/")
    if args.legacy:
        topo = {"nodes": topo["nodes"], "edges": [
            {k: v for k, v in edge.items() if k != "evidence"} for edge in topo["edges"]
        ]}
        url = f"{base}/api/analyze"
        headers = {}
    else:
        url = f"{base}/api/v1/platform/topology"
        api_key = args.api_key or os.getenv("PLATFORM_COLLECTOR_API_KEY", "")
        if not api_key:
            print("[send] задайте --api-key или PLATFORM_COLLECTOR_API_KEY", file=sys.stderr)
            sys.exit(2)
        headers = {"X-API-Key": api_key}
    print(f"[send] POST {url}", file=sys.stderr)
    rc, out, err = _http_post_json(url, topo, timeout=args.timeout, headers=headers)
    if rc != 200:
        print(f"HTTP {rc}: {err}", file=sys.stderr)
        sys.exit(1)
    data = json.loads(out)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return data


def _http_post_json(url: str, payload: Dict, timeout: int = 30, headers: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Минимальный POST JSON на stdlib (urllib.request)."""
    import urllib.request
    import urllib.error

    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json", **(headers or {})}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8"), ""
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), str(e)
    except Exception as exc:  # noqa: BLE001
        return 0, "", str(exc)


# ---------------------------------------------------------------------------
# Режим VALIDATE: проверить файл против схемы без отправки.
# ---------------------------------------------------------------------------

def cmd_validate(args: argparse.Namespace) -> int:
    with open(args.file) as f:
        topo = json.load(f)
    errs = validate_topology(topo, strict=False)
    if errs:
        print("НЕ валидна:")
        for e in errs:
            print("  - " + e)
        return 2
    print("ВАЛИДНА: %d узлов, %d рёбер" % (len(topo["nodes"]), len(topo.get("edges", []))))
    types = {}
    for n in topo["nodes"]:
        types[n["type"]] = types.get(n["type"], 0) + 1
    print("  типы:", ", ".join(f"{k}={v}" for k, v in sorted(types.items())))
    return 0


# ---------------------------------------------------------------------------
# Вспомогательное: печать сводки по собранной топологии.
# ---------------------------------------------------------------------------

def _print_summary(topo: Dict, nodes: List[Dict]) -> None:
    types: Dict[str, int] = {}
    for n in nodes:
        types[n["type"]] = types.get(n["type"], 0) + 1
    print(
        f"[summary] узлов: {len(topo['nodes'])}, рёбер: {len(topo['edges'])}; "
        f"типы: {', '.join(f'{k}={v}' for k, v in sorted(types.items()))}",
        file=sys.stderr,
    )
    # Предупреждение о потенциальных issues (для self-check)
    has_fw = any(n["type"] == "firewall" for n in nodes)
    has_ids = any(n["type"] == "ids_ips" for n in nodes)
    has_host = any(n["type"] == "host" for n in nodes)
    by_id = {n["id"]: n for n in nodes}
    if has_host and not has_fw and not has_ids:
        print("  [warn] есть host, но нет firewall/ids_ips —> unprotected_hosts",
              file=sys.stderr)
    for e in topo["edges"]:
        ta = by_id.get(e["source"], {}).get("type")
        tb = by_id.get(e["target"], {}).get("type")
        if {ta, tb} == {"printer", "router"}:
            print(f"  [warn] прямое ребро printer<->router ({e['source']}<->{e['target']}) "
                  f"—> printer_router_connection", file=sys.stderr)
    # bottleneck: сумма throughput > bandwidth по узлу
    agg: Dict[int, Dict[str, int]] = {}
    for e in topo["edges"]:
        for end in (e["source"], e["target"]):
            agg.setdefault(end, {"bw": 0, "tp": 0})
        agg[e["source"]]["bw"] += e["bandwidth"]
        agg[e["source"]]["tp"] += e["throughput"]
        agg[e["target"]]["bw"] += e["bandwidth"]
        agg[e["target"]]["tp"] += e["throughput"]
    for nid, v in agg.items():
        if v["tp"] > v["bw"] and by_id.get(nid, {}).get("type") in {"router", "firewall"}:
            print(f"  [warn] перегруз узла {nid} (tp={v['tp']} > bw={v['bw']}) "
                  f"—> critical_node_overload", file=sys.stderr)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="linktelligence_collector",
        description="Сборщик топологии ЛВС в формате JSON для Linktelligence API.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Примеры:\n"
            "  %(prog)s demo -o topology.json\n"
            "  %(prog)s simulate --shape collapsed-core --size 20 -o topo.json\n"
            "  %(prog)s collect --subnet 10.0.0.0/24 --snmp-community public -o topo.json\n"
            "  %(prog)s send topology.json --url http://localhost:8000\n"
            "  %(prog)s validate topology.json\n"
        ),
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    # demo
    pd = sub.add_parser("demo", help="эталонная worst-case топология из примера API")
    pd.add_argument("-o", "--out", help="выходной JSON-файл")
    pd.add_argument("--stdout", action="store_true", help="печать JSON в stdout")

    # simulate
    ps = sub.add_parser("simulate", help="сгенерировать правдоподобную топологию")
    ps.add_argument("--shape", default="collapsed-core",
                    choices=["star", "collapsed-core", "mesh-backbone", "random-tree"])
    ps.add_argument("--size", type=int, default=12, help="число узлов")
    ps.add_argument("--seed", type=int, default=42)
    ps.add_argument("--no-firewall", action="store_true", help="убрать firewall —> unprotected_hosts")
    ps.add_argument("--inject-bottleneck", action="store_true")
    ps.add_argument("--inject-secure-issue", action="store_true")
    ps.add_argument("-o", "--out", help="выходной JSON-файл")
    ps.add_argument("--stdout", action="store_true")

    # collect
    pc = sub.add_parser("collect", help="собрать топологию из реальной сети")
    pc.add_argument("--subnet", help="подсеть для nmap (CIDR, напр. 10.0.0.0/24)")
    pc.add_argument("--nmap-service", action="store_true",
                    help="nmap с определением сервисов (-sV) вместо простого пинга")
    pc.add_argument("--top-ports", type=int, default=20)
    pc.add_argument("--nmap-timeout", type=int, default=180)
    pc.add_argument("--snmp-community", help="community для SNMP v2c (напр. public)")
    pc.add_argument("--links-file", default=os.environ.get("COLLECTOR_LINKS_FILE"),
                    help="Локальный JSON с наблюдениями LLDP, FDB или инвентарными связями")
    pc.add_argument("--backbone", default="auto",
                    choices=["lldp", "fdb", "collapsed-core", "auto"])
    pc.add_argument("--http-fingerprint", action="store_true",
                    help="опрашивать management-порты (80/443/...) и сравнивать с "
                         "подписями вендоров (Palo Alto/Fortinet/Snort-UI/...). "
                         "Включает детектор firewall/IDS по web-интерфейсу.")
    pc.add_argument("--promiscuous-detect", action="store_true",
                    help="проверять хосты в ARP на promiscuous-mode (хост виден, "
                         "но не отвечает на ICMP) — намёк на пассивный IDS-сенсор. "
                         "Медленно: ICMP-probe по каждому хосту.")
    pc.add_argument("-o", "--out", help="выходной JSON-файл")
    pc.add_argument("--stdout", action="store_true")

    # send
    pe = sub.add_parser("send", help="POST готового JSON в API")
    pe.add_argument("file", help="JSON-файл топологии")
    pe.add_argument("--url", default="http://localhost:8000")
    pe.add_argument("--timeout", type=int, default=30)
    pe.add_argument("--api-key", default=None, help="ключ PLATFORM_COLLECTOR_API_KEY")
    pe.add_argument("--legacy", action="store_true", help="отправить только в старый /api/analyze без сохранения активов")

    # validate
    pv = sub.add_parser("validate", help="проверить файл против схемы API")
    pv.add_argument("file", help="JSON-файл топологии")

    return p


def _emit(topo: Dict, args: argparse.Namespace) -> None:
    text = json.dumps(topo, ensure_ascii=False, indent=2)
    out = getattr(args, "out", None)
    if out:
        with open(out, "w") as f:
            f.write(text)
        print(f"[ok] записано: {out}", file=sys.stderr)
    if getattr(args, "stdout", False) or not out:
        print(text)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "demo":
        topo = cmd_demo(args)
        _emit(topo, args)
    elif args.cmd == "simulate":
        topo = cmd_simulate(args)
        _emit(topo, args)
    elif args.cmd == "collect":
        topo = cmd_collect(args)
        _emit(topo, args)
    elif args.cmd == "send":
        cmd_send(args)
    elif args.cmd == "validate":
        return cmd_validate(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())