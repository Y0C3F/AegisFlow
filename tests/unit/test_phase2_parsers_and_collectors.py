"""Unit tests for CSV, JSON, PCAP parsers and NetFlow v5/v9/IPFIX binary collectors."""

from __future__ import annotations

import io
import socket
import struct
import sys
from pathlib import Path

import dpkt
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aegisflow.collectors.ipfix import IPFIXDecoder
from aegisflow.collectors.netflow_v5 import parse_netflow_v5_packet
from aegisflow.collectors.netflow_v9 import NetFlowV9Decoder
from aegisflow.parsers.csv_parser import parse_csv_content
from aegisflow.parsers.json_parser import parse_json_content
from aegisflow.parsers.pcap_parser import parse_pcap_bytes


def test_csv_parser_with_custom_vendor_mapping_and_invalid_rows():
    csv_data = (
        "sa,da,sp,dp,proto,octets,pkts\n"
        "10.10.1.5,10.20.2.8,54321,443,6,24500,20\n"
        "bad-ip,10.20.2.8,54321,443,6,100,1\n"
    )
    flows, errors = parse_csv_content(
        csv_data,
        column_map={"src_ip": "sa", "dst_ip": "da", "src_port": "sp", "dst_port": "dp", "bytes_count": "octets", "packets_count": "pkts"},
    )
    assert len(flows) == 1
    assert flows[0].protocol == "TCP"
    assert flows[0].bytes_count == 24500
    assert len(errors) == 1
    assert errors[0]["row"] == 3


def test_json_and_ndjson_parser():
    ndjson = (
        '{"src_ip":"192.168.1.10","dst_ip":"8.8.8.8","src_port":51000,"dst_port":53,"protocol":"17","bytes":180,"packets":2}\n'
        '{"src_ip":"192.168.1.10","dst_ip":"1.1.1.1","src_port":51001,"dst_port":443,"protocol":"TCP","bytes":4200,"packets":8}\n'
    )
    flows, errors = parse_json_content(ndjson)
    assert len(flows) == 2
    assert not errors
    assert flows[0].protocol == "UDP"
    assert flows[1].dst_ip == "1.1.1.1"


def test_pcap_parser_aggregates_tcp_packets():
    buf = io.BytesIO()
    writer = dpkt.pcap.Writer(buf)
    tcp = dpkt.tcp.TCP(sport=50000, dport=443, flags=dpkt.tcp.TH_SYN, data=b"hello")
    ip = dpkt.ip.IP(src=socket.inet_aton("10.0.0.1"), dst=socket.inet_aton("10.0.0.2"), p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(data=ip)
    writer.writepkt(bytes(eth), ts=1700000000.0)
    writer.writepkt(bytes(eth), ts=1700000002.0)
    pcap_bytes = buf.getvalue()
    writer.close()

    flows, errors = parse_pcap_bytes(pcap_bytes)
    assert len(flows) == 1
    assert not errors
    assert flows[0].packets_count == 2
    assert flows[0].protocol == "TCP"
    assert flows[0].duration_ms == 2000.0


def test_netflow_v5_valid_and_malformed():
    header = struct.pack("!HHIIIIBBH", 5, 1, 10000, 1700000000, 0, 1, 0, 0, 0)
    record = struct.pack(
        "!IIIHHIIIIHHBBBBHHBBH",
        int.from_bytes(socket.inet_aton("10.1.1.10"), "big"),
        int.from_bytes(socket.inet_aton("10.2.2.20"), "big"),
        0,
        1,
        2,
        15,
        9000,
        9000,
        10000,
        55555,
        443,
        0,
        0x12,
        6,
        0,
        0,
        0,
        24,
        24,
        0,
    )
    flows = parse_netflow_v5_packet(header + record, exporter_ip="10.1.1.1")
    assert len(flows) == 1
    assert flows[0].src_ip == "10.1.1.10"
    assert flows[0].dst_port == 443
    assert flows[0].bytes_count == 9000

    with pytest.raises(ValueError):
        parse_netflow_v5_packet(b"\x00\x05\x00\x01")


def test_netflow_v9_template_and_data_flowset():
    decoder = NetFlowV9Decoder()
    # Template FlowSet (id=0): template 256 with 6 fields (src_ip, dst_ip, sport, dport, proto, bytes)
    tpl_fields = struct.pack("!HHHHHHHHHHHHHH", 256, 6, 8, 4, 12, 4, 7, 2, 11, 2, 4, 1, 1, 4)
    tpl_fs = struct.pack("!HH", 0, 4 + len(tpl_fields)) + tpl_fields
    data_rec = socket.inet_aton("10.5.5.1") + socket.inet_aton("10.5.5.2") + struct.pack("!HHBI", 40000, 22, 6, 1234)
    data_fs = struct.pack("!HH", 256, 4 + len(data_rec)) + data_rec
    pkt = struct.pack("!HHIIII", 9, 2, 5000, 1700000000, 1, 99) + tpl_fs + data_fs

    flows, warnings = decoder.parse_packet(pkt, exporter_ip="10.5.5.254")
    assert not warnings
    assert len(flows) == 1
    assert flows[0].dst_port == 22
    assert flows[0].bytes_count == 1234


def test_ipfix_template_and_data_set():
    decoder = IPFIXDecoder()
    tpl_fields = struct.pack("!HHHHHHHHHHHH", 256, 5, 8, 4, 12, 4, 11, 2, 4, 1, 1, 4)
    tpl_set = struct.pack("!HH", 2, 4 + len(tpl_fields)) + tpl_fields
    data_rec = socket.inet_aton("172.16.0.10") + socket.inet_aton("8.8.4.4") + struct.pack("!HBI", 53, 17, 512)
    data_set = struct.pack("!HH", 256, 4 + len(data_rec)) + data_rec
    total_len = 16 + len(tpl_set) + len(data_set)
    pkt = struct.pack("!HHIII", 10, total_len, 1700000000, 1, 1) + tpl_set + data_set

    flows, warnings = decoder.parse_packet(pkt, exporter_ip="172.16.0.1")
    assert not warnings
    assert len(flows) == 1
    assert flows[0].protocol == "UDP"
    assert flows[0].dst_ip == "8.8.4.4"
