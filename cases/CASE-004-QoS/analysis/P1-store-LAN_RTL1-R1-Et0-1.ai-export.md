# Packet capture analysis: Port 19090 fixed: p95 4,211 ms before, 36 ms after

Almnjoy Labs Packet Analyzer 0.2.0 · TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3). · full detail (real addresses)

## How to read this (for the AI)

- This file was produced by the Almnjoy Labs Packet Analyzer from one or more packet captures. A deterministic engine
  (tshark, the Wireshark dissector, plus pandas) computed every number here. Treat the numbers as ground truth;
  do not invent figures that are not in this file. If you need a number that is not here, say what to measure.
- Every finding has a Wireshark display filter (and example frame numbers). Quote the filter when you rely on a finding
  so the person can verify it in Wireshark.
- Findings marked **artifact** come from where the capture started or stopped. They are not failures.
- Timings are as seen at the capture point. One capture shows *that* something happened; captures at both ends show *where*.
- The person's own question is below. Answer it first, then say what else in the data matters and what to capture next.

## The person's question

> Card checkouts on port 19090 time out when the end-of-day batch on port 9000 runs. Did QoS fix it?

- Ports: 19090, 9000

## Capture

- Source: P1-store-LAN_RTL1-R1-Et0-1.pcap (pcap)
- Packets: 529, duration 27.954 s, 221.0 KB

## Verdict (engine)

**problem**: Port 19090 fixed: p95 4,211 ms before, 36 ms after

The service you asked about is healthy in this capture: responses are fast and nothing is being resent on it.

- Compared with the baseline capture: critical findings 6 -> 3.
- 10.1.40.10:19090: clients waited 23 ms median / 36 ms p95 while the server took 21.1 ms to answer
- 44 of 190 data segments were retransmissions (23%; 67 retransmitted frames including SYN/FIN/ACK) across 10 connections
- Also: 1 DHCP Discover(s) never got an Offer; VLAN 100 root is running default priority; VLAN 200 root is running default priority

Key numbers: Frames 529; Duration 28.0 s; TCP connections 23; Data resent 20.4%; Worst p95 (19090) 36 ms; Trees whose root moved 0 of 3; TC windows 0; Critical findings 3

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[critical] Heavy packet loss on 10.1.40.10:9000** (tcp)
   44 of 190 data segments were retransmissions (23%; 67 retransmitted frames including SYN/FIN/ACK) across 10 connections. Longest single stall 15.1 s.
   Filter: `tcp.port==9000 && ip.addr==10.1.40.10 && tcp.analysis.retransmission` · frames 76, 77, 78, 79, 89, 90, 91, 111
2. **[critical] Retransmission timeouts are backing off (classic loss stall)** (tcp)
   In stream 1 the client's request was sent 6 times over 15.1 s. 3 connection(s) show 3+ resends of the same segment. Each timeout doubles the wait, which is what turns a few drops into multi-second delays.
   Filter: `tcp.stream eq 1` · frames 43
3. **[critical] 1 DHCP Discover(s) never got an Offer** (dhcp)
   1 client(s) kept asking and no DHCP server answered on this segment (and no relay was seen forwarding). Check the helper-address / relay on the SVI, the DHCP server scope, and that the client VLAN is allowed on the trunk.
   Filter: `dhcp.option.dhcp==1` · frames 426
4. **[warning] VLAN 100 root is running default priority** (l2)
   RTL1-SW1 (32768) is root with the default priority, so the lowest MAC won. Set the root on purpose (spanning-tree ... root primary / priority 24576) on the switch that should carry that tree.
   Filter: `stp.root.prio == 32768`
5. **[warning] VLAN 200 root is running default priority** (l2)
   RTL1-SW1 (32768) is root with the default priority, so the lowest MAC won. Set the root on purpose (spanning-tree ... root primary / priority 24576) on the switch that should carry that tree.
   Filter: `stp.root.prio == 32768`
6. **[warning] VLAN 300 root is running default priority** (l2)
   RTL1-SW1 (32768) is root with the default priority, so the lowest MAC won. Set the root on purpose (spanning-tree ... root primary / priority 24576) on the switch that should carry that tree.
   Filter: `stp.root.prio == 32768`
7. **[info] 10.1.40.10:9000 is one-way bulk traffic** (transactions)
   Clients pushed 183,396 bytes over 10 connection(s) and the server sent no data back (upload/batch style), so it is measured as throughput and loss, not request/response latency.
   Filter: `tcp.port==9000`
8. **[info] 23 conversation(s) across 2 service(s)** (flows)
   : 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 65 kbps, 95% of bytes. Traffic by pattern: request / response 94%, polling every ~2 s 5%, other IP 0%.
   Filter: `(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)`
9. **[info] DTP is still negotiating trunks** (l2)
   1 DTP frame(s). Harmless on a lab trunk; in production hard-set trunks with `switchport nonegotiate` so a rogue device cannot negotiate one.
   Filter: `dtp`
10. **[ok] 10.1.40.10:19090 responds normally** (transactions)
   13 transactions, client-felt 23 ms median / 36 ms p95, server think 21 ms.
11. **[ok] Spanning-tree root stable** (l2)
   No root change in the capture. VLAN 100: RTL1-SW1 (32768), VLAN 200: RTL1-SW1 (32768), VLAN 300: RTL1-SW1 (32768).
12. **[artifact] 2 unanswered SYN at the very end of the capture** (tcp)
   These SYNs were sent in the last 3 seconds of the capture, so the reply most likely just was not captured. Not counted as a failure.

## Before vs after

Before: P1-store-LAN_RTL1-R1-Et0-1.pcap, after: P1-store-LAN_RTL1-R1-Et0-1.pcap

**Per service**

| port | felt_p50_before | felt_p95_before | tx_before | felt_p50_after | felt_p95_after | tx_after | retx_rate_before | rst_before | retx_rate_after | rst_after |
|---|---|---|---|---|---|---|---|---|---|---|
| 9000 |  |  | 0 |  |  | 0 | 0.4153 | 20 | 0.2316 | 0 |
| 19090 | 2.5099399999999967 | 4.21116055 | 9 | 0.02322700000000033 | 0.035814399999999566 | 13 | 0.3704 | 1 | 0.0 | 0 |

## Details by area

### Capture overview

529 frames over 28.0 s (221.0 KB), 9 addresses, 23 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| TCP | 477 | 90.2% |
| STP | 42 | 7.9% |
| LOOP | 3 | 0.6% |
| DHCP | 3 | 0.6% |
| LLDP | 2 | 0.4% |
| CDP | 1 | 0.2% |
| DTP | 1 | 0.2% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 10.1.40.10 <-> 192.168.100.10 | 477 | 215.8 KB |
| 01:00:0c:cc:cc:cd <-> aa:bb:cc:00:1c:00 | 42 | 2.8 KB |
| aa:bb:cc:00:1a:10 <-> aa:bb:cc:00:1a:10 | 3 | 192 B |
| 0.0.0.0 <-> 255.255.255.255 | 3 | 1.0 KB |
| 01:00:0c:cc:cc:cc <-> aa:bb:cc:00:1c:00 | 1 | 60 B |
| 01:00:0c:cc:cc:cc <-> aa:bb:cc:00:1a:10 | 1 | 412 B |
| 01:80:c2:00:00:0e <-> aa:bb:cc:00:1c:00 | 1 | 379 B |
| 01:80:c2:00:00:0e <-> aa:bb:cc:00:1a:10 | 1 | 365 B |

### Transactions (request to response)

13 request/response exchanges across 1 service(s). Slowest: 41 ms on stream 20.

**Latency by service**

| Service | Transactions | Server think p50 | Client-felt p50 | Client-felt p95 | Client-felt max | From SYN p50 | No response | App failures |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10:19090 | 13 | 21 ms | 23 ms | 36 ms | 41 ms | 49 ms | 0 | 0 |

**Slowest transactions**

| At (s) | Stream | Request | Status | Server think | Client-felt | Resends | Filter |
|---|---|---|---|---|---|---|---|
| 26.42 | 20 | checkout load-13 | APPROVED_DEMO | 39 ms | 41 ms | 0 | tcp.stream eq 20 |
| 24.39 | 19 | checkout load-12 | APPROVED_DEMO | 30 ms | 32 ms | 0 | tcp.stream eq 19 |
| 16.38 | 15 | checkout load-8 | APPROVED_DEMO | 24 ms | 27 ms | 0 | tcp.stream eq 15 |
| 18.38 | 16 | checkout load-9 | APPROVED_DEMO | 22 ms | 26 ms | 0 | tcp.stream eq 16 |
| 14.37 | 12 | checkout load-7 | APPROVED_DEMO | 24 ms | 26 ms | 0 | tcp.stream eq 12 |
| 20.37 | 17 | checkout load-10 | APPROVED_DEMO | 22 ms | 23 ms | 0 | tcp.stream eq 17 |
| 12.37 | 9 | checkout load-6 | APPROVED_DEMO | 21 ms | 23 ms | 0 | tcp.stream eq 9 |
| 8.37 | 7 | checkout load-4 | APPROVED_DEMO | 20 ms | 22 ms | 0 | tcp.stream eq 7 |
| 5.37 | 5 | checkout load-2 | APPROVED_DEMO | 20 ms | 22 ms | 0 | tcp.stream eq 5 |
| 6.37 | 6 | checkout load-3 | APPROVED_DEMO | 20 ms | 21 ms | 0 | tcp.stream eq 6 |
| 2.39 | 4 | checkout load-1 | APPROVED_DEMO | 18 ms | 19 ms | 0 | tcp.stream eq 4 |
| 22.37 | 18 | checkout load-11 | APPROVED_DEMO | 16 ms | 18 ms | 0 | tcp.stream eq 18 |
| 10.37 | 8 | checkout load-5 | APPROVED_DEMO | 14 ms | 15 ms | 0 | tcp.stream eq 8 |

### TCP health

23 TCP connections, 68 retransmissions, 0 resets. Handshake RTT median 27 ms.

**By service (server:port)**

| Service | Conns | Data segs | Retransmits | Retx rate | Dup ACKs | Resets | Worst stall | Handshake p50 |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10:9000 | 10 | 190 | 67 | 23.2% | 50 | 0 | 15.1 s | 1.71 s |
| 10.1.40.10:19090 | 13 | 26 | 1 | 0.0% | 0 | 0 | - | 23 ms |

**Worst connections**

| Stream | Client | Server | Frames | Retx | Dup ACK | RST | Longest stall | Filter |
|---|---|---|---|---|---|---|---|---|
| 1 | 192.168.100.10:33524 | 10.1.40.10:9000 | 27 | 7 | 2 | 0 | 15.1 s | tcp.stream eq 1 |
| 0 | 192.168.100.10:33508 | 10.1.40.10:9000 | 56 | 14 | 6 | 0 | 12.1 s | tcp.stream eq 0 |
| 10 | 192.168.100.10:48026 | 10.1.40.10:9000 | 35 | 9 | 7 | 0 | 11.2 s | tcp.stream eq 10 |
| 3 | 192.168.100.10:33548 | 10.1.40.10:9000 | 58 | 10 | 9 | 0 | 10.8 s | tcp.stream eq 3 |
| 2 | 192.168.100.10:33532 | 10.1.40.10:9000 | 61 | 6 | 12 | 0 | 10.3 s | tcp.stream eq 2 |
| 13 | 192.168.100.10:48044 | 10.1.40.10:9000 | 40 | 6 | 5 | 0 | 6.80 s | tcp.stream eq 13 |
| 11 | 192.168.100.10:48028 | 10.1.40.10:9000 | 31 | 9 | 5 | 0 | 5.32 s | tcp.stream eq 11 |
| 14 | 192.168.100.10:48048 | 10.1.40.10:9000 | 36 | 6 | 4 | 0 | - | tcp.stream eq 14 |
| 5 | 192.168.100.10:59924 | 10.1.40.10:19090 | 11 | 1 | 0 | 0 | - | tcp.stream eq 5 |
| 4 | 192.168.100.10:59916 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 4 |
| 6 | 192.168.100.10:58452 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 6 |
| 7 | 192.168.100.10:58458 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 7 |

### Link and Layer 2

0 link-level event(s). STP hello every 0.0 s. 

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| LLDP | 2 | RTL1-R1.almnjoy.lab, RTL1-SW1.almnjoy.lab |
| CDP | 1 | RTL1-R1.almnjoy.lab |

### DHCP

1 DHCP exchange(s): No answer 1.

**DHCP exchanges (by transaction ID)**

| At (s) | Client MAC | Messages | Result | Server | Assigned | DORA time |
|---|---|---|---|---|---|---|
| 20.82 | 52:54:00:16:33:91 | Discover > Discover > Discover | No answer | - | - | n/a |

### Spanning tree and Layer 2 control plane

Trees seen: VLAN 100, VLAN 200, VLAN 300. Roots stable. 

**Root bridge per tree (bridge name from CDP/LLDP, priority in brackets)**

| Tree | Root at start | Root at end | Change window |
|---|---|---|---|
| VLAN 100 | RTL1-SW1 (32768) | same | stable |
| VLAN 200 | RTL1-SW1 (32768) | same | stable |
| VLAN 300 | RTL1-SW1 (32768) | same | stable |

**Port role and state per speaker, start vs end of capture**

| Tree | Speaker | Link | Start | End | Changes |
|---|---|---|---|---|---|
| VLAN 100 | RTL1-SW1 Et0/0 | - | Designated / Forwarding | Designated / Forwarding | 0 |
| VLAN 200 | RTL1-SW1 Et0/0 | - | Designated / Forwarding | Designated / Forwarding | 0 |
| VLAN 300 | RTL1-SW1 Et0/0 | - | Designated / Forwarding | Designated / Forwarding | 0 |

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | RTL1-R1 | Ethernet0/1 | aa:bb:cc:00:1a:10 |
| - | LLDP | RTL1-R1 | Et0/1 | aa:bb:cc:00:1a:10 |
| - | LLDP | RTL1-SW1 | Et0/0 | aa:bb:cc:00:1c:00 |

### Traffic patterns

: 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 65 kbps, 95% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10 | TCP 9000 | Request / response | 10 | 1 | 204.2 KB | 94.6% | 65 kbps | 195.1 KB / 9.1 KB |
| 10.1.40.10 | TCP 19090 | Polling every ~2 s | 13 | 1 | 11.6 KB | 5.4% | 4 kbps | 6.0 KB / 5.6 KB |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 192.168.100.10:33508 | 10.1.40.10 | TCP 9000 | Request / response | 56 | 37.6 KB | 23.3 s | 13 kbps | tcp.stream eq 0 |
| 192.168.100.10:33532 | 10.1.40.10 | TCP 9000 | Request / response | 61 | 34.3 KB | 15.3 s | 18 kbps | tcp.stream eq 2 |
| 192.168.100.10:33548 | 10.1.40.10 | TCP 9000 | Request / response | 58 | 34.0 KB | 15.4 s | 18 kbps | tcp.stream eq 3 |
| 192.168.100.10:48044 | 10.1.40.10 | TCP 9000 | Request / response | 40 | 23.1 KB | 10.7 s | 18 kbps | tcp.stream eq 13 |
| 192.168.100.10:33524 | 10.1.40.10 | TCP 9000 | Request / response | 27 | 20.4 KB | 15.1 s | 11 kbps | tcp.stream eq 1 |
| 192.168.100.10:48026 | 10.1.40.10 | TCP 9000 | Request / response | 35 | 19.9 KB | 14.5 s | 11 kbps | tcp.stream eq 10 |
| 192.168.100.10:48048 | 10.1.40.10 | TCP 9000 | Request / response | 36 | 19.9 KB | 11.0 s | 15 kbps | tcp.stream eq 14 |
| 192.168.100.10:48028 | 10.1.40.10 | TCP 9000 | Request / response | 31 | 14.9 KB | 8.9 s | 14 kbps | tcp.stream eq 11 |
| 192.168.100.10:59924 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 11 | 987 B | 1.1 s | 7 kbps | tcp.stream eq 5 |
| 192.168.100.10:47362 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 911 B | 0.1 s | 0 bps | tcp.stream eq 19 |
| 192.168.100.10:50006 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 911 B | 0.1 s | 0 bps | tcp.stream eq 20 |
| 192.168.100.10:47344 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 911 B | 0.1 s | 0 bps | tcp.stream eq 17 |
| 192.168.100.10:47356 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 911 B | 0.1 s | 0 bps | tcp.stream eq 18 |
| 192.168.100.10:58452 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 909 B | 0.1 s | 0 bps | tcp.stream eq 6 |
| 192.168.100.10:59916 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 909 B | 0.1 s | 0 bps | tcp.stream eq 4 |

### MTU and fragmentation

Largest frame 1058 B. SYN MSS 1000-1460.

## Appendix: all facts (JSON)

```json
{
 "source": "P1-store-LAN_RTL1-R1-Et0-1.pcap",
 "kind": "pcap",
 "focus": {
  "src": [],
  "dst": [],
  "ports": [
   19090,
   9000
  ],
  "question": "Card checkouts on port 19090 time out when the end-of-day batch on port 9000 runs. Did QoS fix it?",
  "intents": [
   "transactions",
   "tcp",
   "link"
  ],
  "auto": false,
  "protos": [],
  "when": "",
  "when_t": null,
  "display_filter": "(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)"
 },
 "overview": {
  "packets": 529,
  "duration_s": 27.954,
  "bytes": 226305.0,
  "bytes_h": "221.0 KB",
  "start": "",
  "avg_pps": 18.9,
  "focus_packets": 477,
  "tcp_streams": 23,
  "hosts": 9
 },
 "findings": [
  {
   "severity": "critical",
   "category": "tcp",
   "title": "Heavy packet loss on 10.1.40.10:9000",
   "detail": "44 of 190 data segments were retransmissions (23%; 67 retransmitted frames including SYN/FIN/ACK) across 10 connections. Longest single stall 15.1 s.",
   "evidence": "tcp.port==9000 && ip.addr==10.1.40.10 && tcp.analysis.retransmission",
   "frames": [
    76,
    77,
    78,
    79,
    89,
    90,
    91,
    111
   ],
   "metrics": {
    "retx": 67,
    "data_segs": 190,
    "retx_rate": 0.2316
   }
  },
  {
   "severity": "critical",
   "category": "tcp",
   "title": "Retransmission timeouts are backing off (classic loss stall)",
   "detail": "In stream 1 the client's request was sent 6 times over 15.1 s. 3 connection(s) show 3+ resends of the same segment. Each timeout doubles the wait, which is what turns a few drops into multi-second delays.",
   "evidence": "tcp.stream eq 1",
   "frames": [
    43
   ],
   "metrics": {
    "stream": 1,
    "resends": 6,
    "stall_s": 15.105
   }
  },
  {
   "severity": "critical",
   "category": "dhcp",
   "title": "1 DHCP Discover(s) never got an Offer",
   "detail": "1 client(s) kept asking and no DHCP server answered on this segment (and no relay was seen forwarding). Check the helper-address / relay on the SVI, the DHCP server scope, and that the client VLAN is allowed on the trunk.",
   "evidence": "dhcp.option.dhcp==1",
   "frames": [
    426
   ],
   "metrics": {
    "unanswered": 1,
    "clients": 1
   }
  },
  {
   "severity": "warning",
   "category": "l2",
   "title": "VLAN 100 root is running default priority",
   "detail": "RTL1-SW1 (32768) is root with the default priority, so the lowest MAC won. Set the root on purpose (spanning-tree ... root primary / priority 24576) on the switch that should carry that tree.",
   "evidence": "stp.root.prio == 32768",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "warning",
   "category": "l2",
   "title": "VLAN 200 root is running default priority",
   "detail": "RTL1-SW1 (32768) is root with the default priority, so the lowest MAC won. Set the root on purpose (spanning-tree ... root primary / priority 24576) on the switch that should carry that tree.",
   "evidence": "stp.root.prio == 32768",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "warning",
   "category": "l2",
   "title": "VLAN 300 root is running default priority",
   "detail": "RTL1-SW1 (32768) is root with the default priority, so the lowest MAC won. Set the root on purpose (spanning-tree ... root primary / priority 24576) on the switch that should carry that tree.",
   "evidence": "stp.root.prio == 32768",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "transactions",
   "title": "10.1.40.10:9000 is one-way bulk traffic",
   "detail": "Clients pushed 183,396 bytes over 10 connection(s) and the server sent no data back (upload/batch style), so it is measured as throughput and loss, not request/response latency.",
   "evidence": "tcp.port==9000",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "23 conversation(s) across 2 service(s)",
   "detail": ": 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 65 kbps, 95% of bytes. Traffic by pattern: request / response 94%, polling every ~2 s 5%, other IP 0%.",
   "evidence": "(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "l2",
   "title": "DTP is still negotiating trunks",
   "detail": "1 DTP frame(s). Harmless on a lab trunk; in production hard-set trunks with `switchport nonegotiate` so a rogue device cannot negotiate one.",
   "evidence": "dtp",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "transactions",
   "title": "10.1.40.10:19090 responds normally",
   "detail": "13 transactions, client-felt 23 ms median / 36 ms p95, server think 21 ms.",
   "evidence": "",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "l2",
   "title": "Spanning-tree root stable",
   "detail": "No root change in the capture. VLAN 100: RTL1-SW1 (32768), VLAN 200: RTL1-SW1 (32768), VLAN 300: RTL1-SW1 (32768).",
   "evidence": "",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "artifact",
   "category": "tcp",
   "title": "2 unanswered SYN at the very end of the capture",
   "detail": "These SYNs were sent in the last 3 seconds of the capture, so the reply most likely just was not captured. Not counted as a failure.",
   "evidence": "",
   "frames": [
    524,
    529
   ],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "529 frames over 28.0 s (221.0 KB), 9 addresses, 23 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      0.47,
      0.93,
      1.4,
      1.86,
      2.33,
      2.8,
      3.26,
      3.73,
      4.19,
      4.66,
      5.12,
      5.59,
      6.06,
      6.52,
      6.99,
      7.45,
      7.92,
      8.39,
      8.85,
      9.32,
      9.78,
      10.25,
      10.72,
      11.18,
      11.65,
      12.11,
      12.58,
      13.04,
      13.51,
      13.98,
      14.44,
      14.91,
      15.37,
      15.84,
      16.31,
      16.77,
      17.24,
      17.7,
      18.17,
      18.64,
      19.1,
      19.57,
      20.03,
      20.5,
      20.97,
      21.43,
      21.9,
      22.36,
      22.83,
      23.29,
      23.76,
      24.23,
      24.69,
      25.16,
      25.62,
      26.09,
      26.56,
      27.02,
      27.49
     ],
     "all": [
      3,
      0,
      1,
      0,
      3,
      75,
      12,
      3,
      15,
      10,
      5,
      10,
      5,
      10,
      1,
      1,
      0,
      11,
      6,
      0,
      8,
      6,
      10,
      0,
      4,
      8,
      12,
      3,
      9,
      8,
      22,
      6,
      5,
      7,
      6,
      14,
      30,
      6,
      14,
      28,
      22,
      3,
      9,
      14,
      1,
      2,
      2,
      14,
      9,
      0,
      5,
      12,
      15,
      3,
      6,
      7,
      20,
      0,
      0,
      8
     ],
     "focus": [
      0,
      0,
      0,
      0,
      0,
      75,
      12,
      3,
      12,
      9,
      4,
      10,
      2,
      10,
      1,
      1,
      0,
      8,
      6,
      0,
      7,
      3,
      10,
      0,
      4,
      5,
      12,
      3,
      9,
      8,
      19,
      5,
      5,
      7,
      3,
      14,
      30,
      6,
      10,
      28,
      22,
      3,
      6,
      14,
      0,
      2,
      2,
      11,
      9,
      0,
      4,
      9,
      15,
      2,
      6,
      4,
      19,
      0,
      0,
      8
     ],
     "retx": [
      0,
      0,
      0,
      0,
      0,
      4,
      3,
      0,
      2,
      0,
      0,
      1,
      2,
      0,
      0,
      0,
      0,
      1,
      0,
      0,
      4,
      1,
      0,
      0,
      2,
      1,
      0,
      1,
      3,
      3,
      6,
      1,
      0,
      3,
      0,
      3,
      1,
      3,
      3,
      3,
      1,
      0,
      2,
      1,
      0,
      1,
      0,
      4,
      0,
      0,
      2,
      1,
      0,
      0,
      2,
      0,
      0,
      0,
      0,
      3
     ],
     "rst": [
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0
     ],
     "bin_s": 0.466
    }
   },
   "tables": [
    {
     "title": "Protocol mix",
     "columns": [
      "Protocol",
      "Frames",
      "Share"
     ],
     "rows": [
      [
       "TCP",
       477,
       "90.2%"
      ],
      [
       "STP",
       42,
       "7.9%"
      ],
      [
       "LOOP",
       3,
       "0.6%"
      ],
      [
       "DHCP",
       3,
       "0.6%"
      ],
      [
       "LLDP",
       2,
       "0.4%"
      ],
      [
       "CDP",
       1,
       "0.2%"
      ],
      [
       "DTP",
       1,
       "0.2%"
      ]
     ]
    },
    {
     "title": "Top conversations",
     "columns": [
      "Hosts",
      "Frames",
      "Bytes"
     ],
     "rows": [
      [
       "10.1.40.10 <-> 192.168.100.10",
       477,
       "215.8 KB"
      ],
      [
       "01:00:0c:cc:cc:cd <-> aa:bb:cc:00:1c:00",
       42,
       "2.8 KB"
      ],
      [
       "aa:bb:cc:00:1a:10 <-> aa:bb:cc:00:1a:10",
       3,
       "192 B"
      ],
      [
       "0.0.0.0 <-> 255.255.255.255",
       3,
       "1.0 KB"
      ],
      [
       "01:00:0c:cc:cc:cc <-> aa:bb:cc:00:1c:00",
       1,
       "60 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> aa:bb:cc:00:1a:10",
       1,
       "412 B"
      ],
      [
       "01:80:c2:00:00:0e <-> aa:bb:cc:00:1c:00",
       1,
       "379 B"
      ],
      [
       "01:80:c2:00:00:0e <-> aa:bb:cc:00:1a:10",
       1,
       "365 B"
      ]
     ]
    }
   ]
  },
  "transactions": {
   "summary": "13 request/response exchanges across 1 service(s). Slowest: 41 ms on stream 20.",
   "data": {
    "services": [
     {
      "service": "10.1.40.10:19090",
      "count": 13,
      "felt": {
       "n": 13,
       "min": 0.0153,
       "p50": 0.0232,
       "p90": 0.0312,
       "p95": 0.0358,
       "max": 0.0411,
       "mean": 0.0243
      },
      "think": {
       "n": 13,
       "min": 0.0137,
       "p50": 0.0211,
       "p90": 0.0289,
       "p95": 0.0338,
       "max": 0.0394,
       "mean": 0.0223
      },
      "from_syn": {
       "n": 13,
       "min": 0.0334,
       "p50": 0.0493,
       "p90": 0.1054,
       "p95": 0.4873,
       "max": 1.0473,
       "mean": 0.1324
      },
      "slow": null,
      "no_response": 0,
      "app_fail": 0,
      "statuses": {
       "APPROVED_DEMO": 13
      }
     }
    ],
    "count": 13,
    "ladder_stream": 20
   },
   "tables": [
    {
     "title": "Latency by service",
     "columns": [
      "Service",
      "Transactions",
      "Server think p50",
      "Client-felt p50",
      "Client-felt p95",
      "Client-felt max",
      "From SYN p50",
      "No response",
      "App failures"
     ],
     "rows": [
      [
       "10.1.40.10:19090",
       13,
       "21 ms",
       "23 ms",
       "36 ms",
       "41 ms",
       "49 ms",
       0,
       0
      ]
     ]
    },
    {
     "title": "Slowest transactions",
     "columns": [
      "At (s)",
      "Stream",
      "Request",
      "Status",
      "Server think",
      "Client-felt",
      "Resends",
      "Filter"
     ],
     "rows": [
      [
       "26.42",
       20,
       "checkout load-13",
       "APPROVED_DEMO",
       "39 ms",
       "41 ms",
       0,
       "tcp.stream eq 20"
      ],
      [
       "24.39",
       19,
       "checkout load-12",
       "APPROVED_DEMO",
       "30 ms",
       "32 ms",
       0,
       "tcp.stream eq 19"
      ],
      [
       "16.38",
       15,
       "checkout load-8",
       "APPROVED_DEMO",
       "24 ms",
       "27 ms",
       0,
       "tcp.stream eq 15"
      ],
      [
       "18.38",
       16,
       "checkout load-9",
       "APPROVED_DEMO",
       "22 ms",
       "26 ms",
       0,
       "tcp.stream eq 16"
      ],
      [
       "14.37",
       12,
       "checkout load-7",
       "APPROVED_DEMO",
       "24 ms",
       "26 ms",
       0,
       "tcp.stream eq 12"
      ],
      [
       "20.37",
       17,
       "checkout load-10",
       "APPROVED_DEMO",
       "22 ms",
       "23 ms",
       0,
       "tcp.stream eq 17"
      ],
      [
       "12.37",
       9,
       "checkout load-6",
       "APPROVED_DEMO",
       "21 ms",
       "23 ms",
       0,
       "tcp.stream eq 9"
      ],
      [
       "8.37",
       7,
       "checkout load-4",
       "APPROVED_DEMO",
       "20 ms",
       "22 ms",
       0,
       "tcp.stream eq 7"
      ],
      [
       "5.37",
       5,
       "checkout load-2",
       "APPROVED_DEMO",
       "20 ms",
       "22 ms",
       0,
       "tcp.stream eq 5"
      ],
      [
       "6.37",
       6,
       "checkout load-3",
       "APPROVED_DEMO",
       "20 ms",
       "21 ms",
       0,
       "tcp.stream eq 6"
      ],
      [
       "2.39",
       4,
       "checkout load-1",
       "APPROVED_DEMO",
       "18 ms",
       "19 ms",
       0,
       "tcp.stream eq 4"
      ],
      [
       "22.37",
       18,
       "checkout load-11",
       "APPROVED_DEMO",
       "16 ms",
       "18 ms",
       0,
       "tcp.stream eq 18"
      ],
      [
       "10.37",
       8,
       "checkout load-5",
       "APPROVED_DEMO",
       "14 ms",
       "15 ms",
       0,
       "tcp.stream eq 8"
      ]
     ]
    }
   ]
  },
  "tcp": {
   "summary": "23 TCP connections, 68 retransmissions, 0 resets. Handshake RTT median 27 ms.",
   "data": {
    "streams": 23,
    "retx": 68,
    "dupack": 50,
    "rst": 0,
    "retx_data": 44,
    "handshake": {
     "n": 21,
     "min": 0.016,
     "p50": 0.0272,
     "p90": 3.4886,
     "p95": 3.5503,
     "max": 3.8543,
     "mean": 0.7496
    },
    "services": [
     {
      "service": "10.1.40.10:9000",
      "streams": 10,
      "retx": 67,
      "data_segs": 190,
      "retx_rate": 0.2316,
      "rst": 0,
      "worst_stall_s": 15.105
     },
     {
      "service": "10.1.40.10:19090",
      "streams": 13,
      "retx": 1,
      "data_segs": 26,
      "retx_rate": 0.0,
      "rst": 0,
      "worst_stall_s": 0.0
     }
    ],
    "one_way": [
     "10.1.40.10:9000"
    ]
   },
   "tables": [
    {
     "title": "By service (server:port)",
     "columns": [
      "Service",
      "Conns",
      "Data segs",
      "Retransmits",
      "Retx rate",
      "Dup ACKs",
      "Resets",
      "Worst stall",
      "Handshake p50"
     ],
     "rows": [
      [
       "10.1.40.10:9000",
       10,
       190,
       67,
       "23.2%",
       50,
       0,
       "15.1 s",
       "1.71 s"
      ],
      [
       "10.1.40.10:19090",
       13,
       26,
       1,
       "0.0%",
       0,
       0,
       "-",
       "23 ms"
      ]
     ]
    },
    {
     "title": "Worst connections",
     "columns": [
      "Stream",
      "Client",
      "Server",
      "Frames",
      "Retx",
      "Dup ACK",
      "RST",
      "Longest stall",
      "Filter"
     ],
     "rows": [
      [
       1,
       "192.168.100.10:33524",
       "10.1.40.10:9000",
       27,
       7,
       2,
       "0",
       "15.1 s",
       "tcp.stream eq 1"
      ],
      [
       0,
       "192.168.100.10:33508",
       "10.1.40.10:9000",
       56,
       14,
       6,
       "0",
       "12.1 s",
       "tcp.stream eq 0"
      ],
      [
       10,
       "192.168.100.10:48026",
       "10.1.40.10:9000",
       35,
       9,
       7,
       "0",
       "11.2 s",
       "tcp.stream eq 10"
      ],
      [
       3,
       "192.168.100.10:33548",
       "10.1.40.10:9000",
       58,
       10,
       9,
       "0",
       "10.8 s",
       "tcp.stream eq 3"
      ],
      [
       2,
       "192.168.100.10:33532",
       "10.1.40.10:9000",
       61,
       6,
       12,
       "0",
       "10.3 s",
       "tcp.stream eq 2"
      ],
      [
       13,
       "192.168.100.10:48044",
       "10.1.40.10:9000",
       40,
       6,
       5,
       "0",
       "6.80 s",
       "tcp.stream eq 13"
      ],
      [
       11,
       "192.168.100.10:48028",
       "10.1.40.10:9000",
       31,
       9,
       5,
       "0",
       "5.32 s",
       "tcp.stream eq 11"
      ],
      [
       14,
       "192.168.100.10:48048",
       "10.1.40.10:9000",
       36,
       6,
       4,
       "0",
       "-",
       "tcp.stream eq 14"
      ],
      [
       5,
       "192.168.100.10:59924",
       "10.1.40.10:19090",
       11,
       1,
       0,
       "0",
       "-",
       "tcp.stream eq 5"
      ],
      [
       4,
       "192.168.100.10:59916",
       "10.1.40.10:19090",
       10,
       0,
       0,
       "0",
       "-",
       "tcp.stream eq 4"
      ],
      [
       6,
       "192.168.100.10:58452",
       "10.1.40.10:19090",
       10,
       0,
       0,
       "0",
       "-",
       "tcp.stream eq 6"
      ],
      [
       7,
       "192.168.100.10:58458",
       "10.1.40.10:19090",
       10,
       0,
       0,
       "0",
       "-",
       "tcp.stream eq 7"
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). STP hello every 0.0 s. ",
   "data": {
    "stp": {
     "bpdus": 42,
     "hello_s": 0.0,
     "gaps": 0,
     "topology_changes": 0
    },
    "neighbors": [
     {
      "protocol": "LLDP",
      "frames": 2,
      "names": [
       "RTL1-R1.almnjoy.lab",
       "RTL1-SW1.almnjoy.lab"
      ]
     },
     {
      "protocol": "CDP",
      "frames": 1,
      "names": [
       "RTL1-R1.almnjoy.lab"
      ]
     }
    ],
    "events": []
   },
   "tables": [
    {
     "title": "Neighbors announced on this link",
     "columns": [
      "Protocol",
      "Frames",
      "Device"
     ],
     "rows": [
      [
       "LLDP",
       2,
       "RTL1-R1.almnjoy.lab, RTL1-SW1.almnjoy.lab"
      ],
      [
       "CDP",
       1,
       "RTL1-R1.almnjoy.lab"
      ]
     ]
    }
   ]
  },
  "dhcp": {
   "summary": "1 DHCP exchange(s): No answer 1.",
   "data": {
    "counts": {
     "Discover": 3
    },
    "transactions": 1,
    "results": {
     "No answer": 1
    },
    "dora": {
     "n": 0
    },
    "servers": []
   },
   "tables": [
    {
     "title": "DHCP exchanges (by transaction ID)",
     "columns": [
      "At (s)",
      "Client MAC",
      "Messages",
      "Result",
      "Server",
      "Assigned",
      "DORA time"
     ],
     "rows": [
      [
       "20.82",
       "52:54:00:16:33:91",
       "Discover > Discover > Discover",
       "No answer",
       "-",
       "-",
       "n/a"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "Trees seen: VLAN 100, VLAN 200, VLAN 300. Roots stable. ",
   "data": {
    "names": {
     "aa:bb:cc:00:1a:10": "RTL1-R1",
     "aa:bb:cc:00:1c:00": "RTL1-SW1"
    },
    "_ports": {
     "aa:bb:cc:00:1a:10": "Et0/1",
     "aa:bb:cc:00:1c:00": "Et0/0"
    },
    "trees": {
     "VLAN 100": {
      "start_root": "RTL1-SW1 (32768)",
      "end_root": "RTL1-SW1 (32768)",
      "end_root_mac": "aa:bb:cc:00:1c:00",
      "root_changes": 0
     },
     "VLAN 200": {
      "start_root": "RTL1-SW1 (32768)",
      "end_root": "RTL1-SW1 (32768)",
      "end_root_mac": "aa:bb:cc:00:1c:00",
      "root_changes": 0
     },
     "VLAN 300": {
      "start_root": "RTL1-SW1 (32768)",
      "end_root": "RTL1-SW1 (32768)",
      "end_root_mac": "aa:bb:cc:00:1c:00",
      "root_changes": 0
     }
    },
    "dur": 26.0098,
    "blocking": {
     "start": "nothing seen",
     "end": "nothing seen"
    },
    "timer_path": [],
    "tc_windows": [],
    "events": []
   },
   "tables": [
    {
     "title": "Root bridge per tree (bridge name from CDP/LLDP, priority in brackets)",
     "columns": [
      "Tree",
      "Root at start",
      "Root at end",
      "Change window"
     ],
     "rows": [
      [
       "VLAN 100",
       "RTL1-SW1 (32768)",
       "same",
       "stable"
      ],
      [
       "VLAN 200",
       "RTL1-SW1 (32768)",
       "same",
       "stable"
      ],
      [
       "VLAN 300",
       "RTL1-SW1 (32768)",
       "same",
       "stable"
      ]
     ]
    },
    {
     "title": "Port role and state per speaker, start vs end of capture",
     "columns": [
      "Tree",
      "Speaker",
      "Link",
      "Start",
      "End",
      "Changes"
     ],
     "rows": [
      [
       "VLAN 100",
       "RTL1-SW1 Et0/0",
       "-",
       "Designated / Forwarding",
       "Designated / Forwarding",
       0
      ],
      [
       "VLAN 200",
       "RTL1-SW1 Et0/0",
       "-",
       "Designated / Forwarding",
       "Designated / Forwarding",
       0
      ],
      [
       "VLAN 300",
       "RTL1-SW1 Et0/0",
       "-",
       "Designated / Forwarding",
       "Designated / Forwarding",
       0
      ]
     ]
    },
    {
     "title": "Who is on each end (CDP / LLDP)",
     "columns": [
      "Link",
      "Proto",
      "Device",
      "Its port",
      "Source MAC"
     ],
     "rows": [
      [
       "-",
       "CDP",
       "RTL1-R1",
       "Ethernet0/1",
       "aa:bb:cc:00:1a:10"
      ],
      [
       "-",
       "LLDP",
       "RTL1-R1",
       "Et0/1",
       "aa:bb:cc:00:1a:10"
      ],
      [
       "-",
       "LLDP",
       "RTL1-SW1",
       "Et0/0",
       "aa:bb:cc:00:1c:00"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": ": 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 65 kbps, 95% of bytes.",
   "data": {
    "conversations": 23,
    "services": [
     {
      "server": "10.1.40.10",
      "service": "TCP 9000",
      "pattern": "Request / response",
      "flows": 10,
      "clients": 1,
      "bytes": 209100.0,
      "share_pct": 94.6,
      "rate_bps": 65317.9214
     },
     {
      "server": "10.1.40.10",
      "service": "TCP 19090",
      "pattern": "Polling every ~2 s",
      "flows": 13,
      "clients": 1,
      "bytes": 11903.0,
      "share_pct": 5.4,
      "rate_bps": 3942.6243
     }
    ],
    "patterns": {
     "Request / response": 94.5,
     "Polling every ~2 s": 5.4,
     "Other IP": 0.1
    },
    "rtp": [],
    "headline": ": 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 65 kbps, 95% of bytes",
    "points": [
     "Traffic by pattern: request / response 94%, polling every ~2 s 5%, other IP 0%.",
     "10.1.40.10 TCP 9000: request / response, 10 conversation(s), 204.2 KB (95%), 65 kbps",
     "10.1.40.10 TCP 19090: polling every ~2 s, 13 conversation(s), 11.6 KB (5%), 4 kbps"
    ]
   },
   "tables": [
    {
     "title": "What the traffic is (grouped by server and port)",
     "columns": [
      "Server",
      "Service",
      "Looks like",
      "Conversations",
      "Clients",
      "Bytes",
      "Share",
      "Avg rate",
      "Client -> server / back"
     ],
     "rows": [
      [
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       10,
       1,
       "204.2 KB",
       "94.6%",
       "65 kbps",
       "195.1 KB / 9.1 KB"
      ],
      [
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       13,
       1,
       "11.6 KB",
       "5.4%",
       "4 kbps",
       "6.0 KB / 5.6 KB"
      ]
     ]
    },
    {
     "title": "Largest individual conversations",
     "columns": [
      "Client",
      "Server",
      "Service",
      "Looks like",
      "Packets",
      "Bytes",
      "Lasted",
      "Rate",
      "Filter"
     ],
     "rows": [
      [
       "192.168.100.10:33508",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       56,
       "37.6 KB",
       "23.3 s",
       "13 kbps",
       "tcp.stream eq 0"
      ],
      [
       "192.168.100.10:33532",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       61,
       "34.3 KB",
       "15.3 s",
       "18 kbps",
       "tcp.stream eq 2"
      ],
      [
       "192.168.100.10:33548",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       58,
       "34.0 KB",
       "15.4 s",
       "18 kbps",
       "tcp.stream eq 3"
      ],
      [
       "192.168.100.10:48044",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       40,
       "23.1 KB",
       "10.7 s",
       "18 kbps",
       "tcp.stream eq 13"
      ],
      [
       "192.168.100.10:33524",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       27,
       "20.4 KB",
       "15.1 s",
       "11 kbps",
       "tcp.stream eq 1"
      ],
      [
       "192.168.100.10:48026",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       35,
       "19.9 KB",
       "14.5 s",
       "11 kbps",
       "tcp.stream eq 10"
      ],
      [
       "192.168.100.10:48048",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       36,
       "19.9 KB",
       "11.0 s",
       "15 kbps",
       "tcp.stream eq 14"
      ],
      [
       "192.168.100.10:48028",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       31,
       "14.9 KB",
       "8.9 s",
       "14 kbps",
       "tcp.stream eq 11"
      ],
      [
       "192.168.100.10:59924",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       11,
       "987 B",
       "1.1 s",
       "7 kbps",
       "tcp.stream eq 5"
      ],
      [
       "192.168.100.10:47362",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "911 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 19"
      ],
      [
       "192.168.100.10:50006",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "911 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 20"
      ],
      [
       "192.168.100.10:47344",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "911 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 17"
      ],
      [
       "192.168.100.10:47356",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "911 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 18"
      ],
      [
       "192.168.100.10:58452",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "909 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 6"
      ],
      [
       "192.168.100.10:59916",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "909 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 4"
      ]
     ]
    }
   ]
  },
  "mtu": {
   "summary": "Largest frame 1058 B. SYN MSS 1000-1460.",
   "data": {
    "frag_needed": 0,
    "fragments": 0,
    "max_frame": 1058,
    "mss_min": 1000.0,
    "mss_max": 1460.0
   },
   "tables": []
  }
 },
 "warnings": [],
 "compare": {
  "before": "P1-store-LAN_RTL1-R1-Et0-1.pcap",
  "after": "P1-store-LAN_RTL1-R1-Et0-1.pcap",
  "rows": [
   {
    "port": "9000",
    "felt_p50_before": null,
    "felt_p95_before": null,
    "tx_before": 0,
    "felt_p50_after": null,
    "felt_p95_after": null,
    "tx_after": 0,
    "retx_rate_before": 0.4153,
    "rst_before": 20,
    "retx_rate_after": 0.2316,
    "rst_after": 0
   },
   {
    "port": "19090",
    "felt_p50_before": 2.5099,
    "felt_p95_before": 4.2112,
    "tx_before": 9,
    "felt_p50_after": 0.0232,
    "felt_p95_after": 0.0358,
    "tx_after": 13,
    "retx_rate_before": 0.3704,
    "rst_before": 1,
    "retx_rate_after": 0.0,
    "rst_after": 0
   }
  ],
  "verdict_before": "problem",
  "verdict_after": "problem",
  "crit_before": 6,
  "crit_after": 3
 },
 "verdict": {
  "status": "problem",
  "headline": "Port 19090 fixed: p95 4,211 ms before, 36 ms after",
  "points": [
   "Compared with the baseline capture: critical findings 6 -> 3.",
   "10.1.40.10:19090: clients waited 23 ms median / 36 ms p95 while the server took 21.1 ms to answer",
   "44 of 190 data segments were retransmissions (23%; 67 retransmitted frames including SYN/FIN/ACK) across 10 connections",
   "Also: 1 DHCP Discover(s) never got an Offer; VLAN 100 root is running default priority; VLAN 200 root is running default priority"
  ],
  "cause": "The service you asked about is healthy in this capture: responses are fast and nothing is being resent on it.",
  "counts": {
   "critical": 3,
   "warning": 3,
   "ok": 2,
   "artifact": 1
  }
 },
 "kpis": [
  {
   "label": "Frames"
  },
  {
   "label": "Duration"
  },
  {
   "label": "TCP connections"
  },
  {
   "label": "Data resent",
   "tone": "bad"
  },
  {
   "label": "Worst p95 (19090)",
   "tone": "good"
  },
  {
   "label": "Trees whose root moved",
   "tone": "good"
  },
  {
   "label": "TC windows",
   "tone": "good"
  },
  {
   "label": "Critical findings",
   "tone": "bad"
  }
 ]
}
```
