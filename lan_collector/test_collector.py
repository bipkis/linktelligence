#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Юнит-тесты классификатора и новых пробников Linktelligence collector.

Запуск:
    python lan_collector/test_collector.py
"""
import tempfile
from unittest.mock import patch
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from linktelligence_collector import (
    classify, oui_vendor, detect_http_fingerprint, parse_lldp_from_pcap,
    VALID_TYPES_SET, local_arp, collected_edges,
)

def run_checks():
    passed = 0
    failed = 0


    def check(name, got, expected):
        nonlocal passed, failed
        if got == expected:
            passed += 1
        else:
            failed += 1
            print(f"FAIL {name}: got {got!r}, expected {expected!r}")


    # --- 1. SNMP sysServices: L2-only -> switch ---
    check("sysServices L2-only -> switch",
          classify(mac="", ports=[], snmp_sysdesc=None, snmp_sysservices=2),
          "switch")

    # --- 2. SNMP sysServices: L3+L2 -> router (по умолчанию) ---
    check("sysServices L3+L2 -> router",
          classify(mac="", ports=[], snmp_sysdesc=None, snmp_sysservices=6),
          "router")

    # --- 3. SNMP sysServices: L3+L2 + sysDescr 'catalyst 3550' -> l3_switch ---
    check("sysServices L3+L2 + catalyst 3750 -> l3_switch",
          classify(mac="", ports=[], snmp_sysdesc="Cisco Catalyst 3750 L3 switch",
                   snmp_sysservices=6),
          "l3_switch")

    # --- 4. SNMP sysDescr: 'cisco catalyst 2960' -> switch ---
    check("sysDescr catalyst 2960 -> switch",
          classify(mac="", ports=[], snmp_sysdesc="Cisco Catalyst 2960",
                   snmp_sysservices=None),
          "switch")

    # --- 5. SNMP sysDescr: 'fortigate' -> firewall ---
    check("sysDescr fortigate -> firewall",
          classify(mac="", ports=[], snmp_sysdesc="FortiGate-100E",
                   snmp_sysservices=None),
          "firewall")

    # --- 6. SNMP sysDescr: 'snort' -> ids_ips ---
    check("sysDescr snort -> ids_ips",
          classify(mac="", ports=[], snmp_sysdesc="Snort IDS sensor v2.9",
                   snmp_sysservices=None),
          "ids_ips")

    # --- 7. Порты печати 9100 -> printer ---
    check("port 9100 -> printer",
          classify(mac="", ports=[9100, 80], snmp_sysdesc=None, snmp_sysservices=None),
          "printer")

    # --- 8. OUI Cisco 00:1b:54 без SNMP -> switch ---
    check("OUI cisco -> switch",
          classify(mac="00:1b:54:11:22:33", ports=[], snmp_sysdesc=None,
                   snmp_sysservices=None),
          "switch")

    # --- 9. OUI MikroTik 00:0c:42 -> router ---
    check("OUI mikrotik -> router",
          classify(mac="00:0c:42:aa:bb:cc", ports=[], snmp_sysdesc=None,
                   snmp_sysservices=None),
          "router")

    # --- 10. OUI Fortinet 00:24:38 -> firewall ---
    check("OUI fortinet -> firewall",
          classify(mac="00:24:38:11:22:33", ports=[], snmp_sysdesc=None,
                   snmp_sysservices=None),
          "firewall")

    # --- 11. OUI Palo Alto 00:86:9a -> firewall ---
    check("OUI paloalto -> firewall",
          classify(mac="00:86:9a:11:22:33", ports=[], snmp_sysdesc=None,
                   snmp_sysservices=None),
          "firewall")

    # --- 12. OUI Mellanox 00:02:c9 -> l3_switch ---
    check("OUI mellanox -> l3_switch",
          classify(mac="00:02:c9:11:22:33", ports=[], snmp_sysdesc=None,
                   snmp_sysservices=None),
          "l3_switch")

    # --- 13. OUI IDS appliance 00:c0:9f -> ids_ips ---
    check("OUI ids_appliance -> ids_ips",
          classify(mac="00:c0:9f:11:22:33", ports=[], snmp_sysdesc=None,
                   snmp_sysservices=None),
          "ids_ips")

    # --- 14. HTTP-fingerprint сигнал перекрывает OUI ---
    # если http_label='firewall', а OUI cisco — должно быть firewall
    check("http_label firewall overrides cisco OUI",
          classify(mac="00:1b:54:11:22:33", ports=[443], snmp_sysdesc=None,
                   snmp_sysservices=None, http_label="firewall"),
          "firewall")

    # --- 15. http_label ids_ips -> ids_ips ---
    check("http_label ids_ips",
          classify(mac="", ports=[443], snmp_sysdesc=None, snmp_sysservices=None,
                   http_label="ids_ips"),
          "ids_ips")

    # --- 16. Promiscuous hint без портов управления -> НЕ ids_ips (консервативно) ---
    # был ids_ips; сделано консервативнее, чтобы не было ложных на хостах без ICMP
    check("promiscuous hint alone -> host (консервативно)",
          classify(mac="", ports=[], snmp_sysdesc=None, snmp_sysservices=None,
                   promiscuous_hint=True),
          "host")

    # --- 16b. Promiscuous hint + IDS-web-порт 8000 -> ids_ips ---
    check("promiscuous + 8000 -> ids_ips",
          classify(mac="", ports=[8000], snmp_sysdesc=None, snmp_sysservices=None,
                   promiscuous_hint=True),
          "ids_ips")

    # --- 17. Promiscuous hint, но есть SNMP 161 -> НЕ ids_ips (управляемое устройство) ---
    check("promiscuous + snmp 161 -> switch (не ids)",
          classify(mac="", ports=[161], snmp_sysdesc=None, snmp_sysservices=None,
                   promiscuous_hint=True),
          "switch")

    # --- 18. Promiscuous hint + 8000 (Snort web-UI) -> ids_ips (см. тест 16b) ---

    # --- 19. Только порт 161 (без 23/830) -> switch ---
    check("only 161 -> switch",
          classify(mac="", ports=[161], snmp_sysdesc=None, snmp_sysservices=None),
          "switch")

    # --- 20. Ничего нет -> host ---
    check("default -> host",
          classify(mac="", ports=[], snmp_sysdesc=None, snmp_sysservices=None),
          "host")

    # --- 21. oui_vendor возвращает вендора ---
    check("oui_vendor cisco",
          oui_vendor("00:1b:54:11:22:33"), "cisco")
    check("oui_vendor unknown",
          oui_vendor("aa:bb:cc:11:22:33"), None)

    # --- 22. parse_lldp_from_pcap: синтетический дамп ---
    pcap_text = """
    16:01:23.456 aa:bb:cc:dd:ee:01 > 01:80:c2:00:00:0e, LLDP, length 50
    \t0x0000: 1086 ...
    16:01:24.789 aa:bb:cc:dd:ee:02 > 01:80:c2:00:00:0e, LLDP, length 48
    """
    with tempfile.TemporaryDirectory() as directory:
        pcap_path = os.path.join(directory, "test_lldp.txt")
        with open(pcap_path, "w") as f:
            f.write(pcap_text)
        lldp = parse_lldp_from_pcap(pcap_path)
    check("parse_lldp count", len(lldp), 2)
    check("parse_lldp first mac", lldp[0]["local_mac"] if lldp else None,
          "aa:bb:cc:dd:ee:01")

    # A guest NIC is not a switch. Stronger evidence can still identify one.
    vm = "00:0C:29:11:22:33"
    check("VMware OUI", oui_vendor(vm), "vmware")
    check("VM guest", classify(vm, [], None, None), "host")
    check("virtual switch with L2 evidence", classify(vm, [], None, 2), "switch")
    check("other Huawei prefix", oui_vendor("00:e0:fc:11:22:33"), "huawei")

    invalid = """192.0.2.1 dev eth0 FAILED
192.0.2.2 dev eth0 INCOMPLETE
192.0.2.3 dev eth0 lladdr 02:00:00:00:00:03 router FAILED
192.0.2.4 dev eth0 lladdr 00:00:00:00:00:00 STALE
"""
    valid = "192.0.2.5 dev eth0 lladdr 02:00:00:00:00:05 REACHABLE"
    with patch("linktelligence_collector.run", return_value=(0, invalid + valid, "")):
        check("resolved neighbours only", [r["ip"] for r in local_arp()], ["192.0.2.5"])
    with patch("linktelligence_collector.run", return_value=(0, invalid, "")) as run:
        check("no unresolved neighbours", local_arp(), [])
        check("no fallback after successful query", run.call_count, 1)

    nodes = [{"id": i, "type": role} for i, role in enumerate(
        ["router", "switch", "switch", "host"])]
    def pairs(graph):
        edges = collected_edges(graph, {}, "auto", None)
        return {(e["source"], e["target"]) for e in edges}
    check("ambiguous switch", pairs(nodes), {(0, 1), (0, 2)})
    check("reordered switches", pairs(nodes[::-1]), {(0, 1), (0, 2)})
    check("unique switch", pairs([nodes[0], nodes[1], nodes[3]]), {(0, 1), (1, 3)})
    check("router only", pairs([nodes[0], nodes[3]]), {(0, 3)})
    check("observed links override ambiguity", len(collected_edges(
        [dict(n, _mac=f"02:00:00:00:00:{n['id']:02x}") for n in nodes],
        {}, "auto", {"observed_at": "2025-01-01T00:00:00Z", "links": [{"source_mac": "02:00:00:00:00:02",
                                "target_mac": "02:00:00:00:00:03",
                                "link": "inventory"}]})), 1)

    # --- 23. Все возвращаемые типы — валидны ---
    for kwargs in [
        {"mac": "00:1b:54:11:22:33", "ports": [], "snmp_sysdesc": None, "snmp_sysservices": None},
        {"mac": "", "ports": [9100], "snmp_sysdesc": None, "snmp_sysservices": None},
        {"mac": "00:24:38:11:22:33", "ports": [], "snmp_sysdesc": None, "snmp_sysservices": None},
        {"mac": "", "ports": [], "snmp_sysdesc": "Cisco IOS router", "snmp_sysservices": None},
    ]:
        t = classify(**kwargs)
        if t not in VALID_TYPES_SET:
            failed += 1
            print(f"FAIL invalid type {t!r} for {kwargs}")
        else:
            passed += 1

    return passed, failed


def test_collector_checks():
    passed, failed = run_checks()
    assert failed == 0, f"{failed} collector checks failed ({passed} passed)"


if __name__ == "__main__":
    passed, failed = run_checks()
    print(f"\n{'='*40}\nИТОГ: {passed} passed, {failed} failed")
    raise SystemExit(0 if failed == 0 else 1)
