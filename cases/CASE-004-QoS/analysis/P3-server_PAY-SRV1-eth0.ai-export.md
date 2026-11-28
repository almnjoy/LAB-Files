# Packet capture analysis: Port 19090 fixed: p95 4,921 ms before, 27 ms after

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

- Source: P3-server_PAY-SRV1-eth0.pcap (pcap)
- Packets: 437, duration 36.108 s, 136.6 KB

## Verdict (engine)

**problem**: Port 19090 fixed: p95 4,921 ms before, 27 ms after

The service you asked about is healthy in this capture: responses are fast and nothing is being resent on it.

- Compared with the baseline capture: critical findings 5 -> 2.
- 10.1.40.10:19090: clients waited 22 ms median / 27 ms p95 while the server took 2.7 ms to answer
- 26 of 107 data segments were retransmissions (24%; 48 retransmitted frames including SYN/FIN/ACK) across 8 connections
- Also: 2 DHCP Discover(s) never got an Offer

Key numbers: Frames 437; Duration 36.1 s; TCP connections 23; Data resent 19.3%; Worst p95 (19090) 27 ms; Trees whose root moved 0 of 1; TC windows 0; Critical findings 2

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[critical] Heavy packet loss on 10.1.40.10:9000** (tcp)
   26 of 107 data segments were retransmissions (24%; 48 retransmitted frames including SYN/FIN/ACK) across 8 connections. Longest single stall 6.35 s.
   Filter: `tcp.port==9000 && ip.addr==10.1.40.10 && tcp.analysis.retransmission` · frames 109, 165, 172, 187, 189, 192, 194, 196
2. **[critical] 2 DHCP Discover(s) never got an Offer** (dhcp)
   1 client(s) kept asking and no DHCP server answered on this segment (and no relay was seen forwarding). Check the helper-address / relay on the SVI, the DHCP server scope, and that the client VLAN is allowed on the trunk.
   Filter: `dhcp.option.dhcp==1` · frames 2, 325
3. **[info] 10.1.40.10:9000 is one-way bulk traffic** (transactions)
   Clients pushed 103,080 bytes over 8 connection(s) and the server sent no data back (upload/batch style), so it is measured as throughput and loss, not request/response latency.
   Filter: `tcp.port==9000`
4. **[info] Gaps in sequence numbers** (tcp)
   18 'previous segment not captured' flags. 18 are mid-connection: either loss upstream of the capture point or the capture itself dropped packets (SPAN oversubscription). Retransmissions that follow confirm real loss.
   Filter: `tcp.analysis.lost_segment`
5. **[info] 23 conversation(s) across 2 service(s)** (flows)
   : 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 35 kbps, 91% of bytes. Traffic by pattern: request / response 91%, polling every ~2 s 9%.
   Filter: `(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)`
6. **[ok] 10.1.40.10:19090 responds normally** (transactions)
   14 transactions, client-felt 22 ms median / 27 ms p95, server think 2.7 ms.
7. **[ok] Spanning-tree root stable** (l2)
   No root change in the capture. CIST: HQ1-ACC-SW1 (24576).
8. **[ok] MST region consistent (TheMain rev 1)** (l2)
   1 bridge(s) advertise the same name, revision and VLAN map digest (2dc307c6a316...).
   Filter: `mstp.config_name == "TheMain"`
9. **[artifact] 1 unanswered SYN at the very end of the capture** (tcp)
   These SYNs were sent in the last 3 seconds of the capture, so the reply most likely just was not captured. Not counted as a failure.

## Before vs after

Before: P3-server_PAY-SRV1-eth0.pcap, after: P3-server_PAY-SRV1-eth0.pcap

**Per service**

| port | felt_p50_before | felt_p95_before | tx_before | felt_p50_after | felt_p95_after | tx_after | retx_rate_before | rst_before | retx_rate_after | rst_after |
|---|---|---|---|---|---|---|---|---|---|---|
| 9000 |  |  | 0 |  |  | 0 | 0.375 | 11 | 0.243 | 0 |
| 19090 | 1.9001479999999997 | 4.920997800000001 | 10 | 0.021500999999998882 | 0.027160750000001777 | 14 | 0.3333 | 1 | 0.0 | 0 |

## Details by area

### Capture overview

437 frames over 36.1 s (136.6 KB), 10 addresses, 23 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| TCP | 407 | 93.1% |
| STP | 18 | 4.1% |
| DHCP | 6 | 1.4% |
| OSPF | 4 | 0.9% |
| CDP | 1 | 0.2% |
| LLDP | 1 | 0.2% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 10.1.40.10 <-> 10.101.1.10 | 407 | 131.4 KB |
| 01:80:c2:00:00:00 <-> aa:bb:cc:00:0e:01 | 18 | 2.1 KB |
| 0.0.0.0 <-> 255.255.255.255 | 6 | 2.0 KB |
| 10.1.40.1 <-> 224.0.0.5 | 4 | 360 B |
| 01:00:0c:cc:cc:cc <-> aa:bb:cc:00:0e:01 | 1 | 453 B |
| 01:80:c2:00:00:0e <-> aa:bb:cc:00:0e:01 | 1 | 382 B |

### Transactions (request to response)

14 request/response exchanges across 1 service(s). Slowest: 28 ms on stream 11.

**Latency by service**

| Service | Transactions | Server think p50 | Client-felt p50 | Client-felt p95 | Client-felt max | From SYN p50 | No response | App failures |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10:19090 | 14 | 2.7 ms | 22 ms | 27 ms | 28 ms | 45 ms | 0 | 0 |

**Slowest transactions**

| At (s) | Stream | Request | Status | Server think | Client-felt | Resends | Filter |
|---|---|---|---|---|---|---|---|
| 22.14 | 11 | checkout load-8 | APPROVED_DEMO | 3.8 ms | 28 ms | 0 | tcp.stream eq 11 |
| 24.14 | 14 | checkout load-9 | APPROVED_DEMO | 2.7 ms | 27 ms | 0 | tcp.stream eq 14 |
| 14.12 | 7 | checkout load-4 | APPROVED_DEMO | 4.1 ms | 26 ms | 0 | tcp.stream eq 7 |
| 8.14 | 4 | checkout load-1 | APPROVED_DEMO | 2.1 ms | 24 ms | 0 | tcp.stream eq 4 |
| 11.13 | 5 | checkout load-2 | APPROVED_DEMO | 3.1 ms | 23 ms | 0 | tcp.stream eq 5 |
| 20.13 | 10 | checkout load-7 | APPROVED_DEMO | 2.2 ms | 22 ms | 0 | tcp.stream eq 10 |
| 18.13 | 9 | checkout load-6 | APPROVED_DEMO | 1.9 ms | 22 ms | 0 | tcp.stream eq 9 |
| 34.13 | 21 | checkout load-14 | APPROVED_DEMO | 2.7 ms | 21 ms | 0 | tcp.stream eq 21 |
| 32.20 | 20 | checkout load-13 | APPROVED_DEMO | 2.7 ms | 20 ms | 0 | tcp.stream eq 20 |
| 12.13 | 6 | checkout load-3 | APPROVED_DEMO | 2.8 ms | 19 ms | 0 | tcp.stream eq 6 |
| 28.12 | 18 | checkout load-11 | APPROVED_DEMO | 2.0 ms | 18 ms | 0 | tcp.stream eq 18 |
| 26.13 | 17 | checkout load-10 | APPROVED_DEMO | 2.7 ms | 17 ms | 0 | tcp.stream eq 17 |
| 30.16 | 19 | checkout load-12 | APPROVED_DEMO | 1.1 ms | 17 ms | 0 | tcp.stream eq 19 |
| 16.12 | 8 | checkout load-5 | APPROVED_DEMO | 2.3 ms | 16 ms | 0 | tcp.stream eq 8 |

### TCP health

23 TCP connections, 48 retransmissions, 0 resets. Handshake RTT median 0.9 ms.

**By service (server:port)**

| Service | Conns | Data segs | Retransmits | Retx rate | Dup ACKs | Resets | Worst stall | Handshake p50 |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10:9000 | 8 | 107 | 48 | 24.3% | 52 | 0 | 6.35 s | 1.3 ms |
| 10.1.40.10:19090 | 15 | 28 | 0 | 0.0% | 0 | 0 | - | 0.9 ms |

**Worst connections**

| Stream | Client | Server | Frames | Retx | Dup ACK | RST | Longest stall | Filter |
|---|---|---|---|---|---|---|---|---|
| 3 | 10.101.1.10:33548 | 10.1.40.10:9000 | 49 | 9 | 9 | 0 | 6.35 s | tcp.stream eq 3 |
| 1 | 10.101.1.10:33524 | 10.1.40.10:9000 | 11 | 1 | 2 | 0 | 1.05 s | tcp.stream eq 1 |
| 0 | 10.101.1.10:33508 | 10.1.40.10:9000 | 43 | 10 | 6 | 0 | - | tcp.stream eq 0 |
| 13 | 10.101.1.10:48028 | 10.1.40.10:9000 | 25 | 7 | 4 | 0 | - | tcp.stream eq 13 |
| 12 | 10.101.1.10:48026 | 10.1.40.10:9000 | 27 | 6 | 6 | 0 | - | tcp.stream eq 12 |
| 16 | 10.101.1.10:48048 | 10.1.40.10:9000 | 21 | 6 | 3 | 0 | - | tcp.stream eq 16 |
| 2 | 10.101.1.10:33532 | 10.1.40.10:9000 | 55 | 5 | 12 | 0 | - | tcp.stream eq 2 |
| 15 | 10.101.1.10:48044 | 10.1.40.10:9000 | 35 | 4 | 10 | 0 | - | tcp.stream eq 15 |
| 4 | 10.101.1.10:59916 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 4 |
| 5 | 10.101.1.10:59924 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 5 |
| 6 | 10.101.1.10:58452 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 6 |
| 7 | 10.101.1.10:58458 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 7 |

### Link and Layer 2

0 link-level event(s). STP hello every 2.0 s. OSPF hello every 9.66 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| LLDP | 1 | HQ1-ACC-SW1.almnjoy.lab |
| CDP | 1 | HQ1-ACC-SW1.almnjoy.lab |

### DHCP

2 DHCP exchange(s): No answer 2.

**DHCP exchanges (by transaction ID)**

| At (s) | Client MAC | Messages | Result | Server | Assigned | DORA time |
|---|---|---|---|---|---|---|
| 0.56 | 52:54:00:90:9b:c2 | Discover > Discover > Discover | No answer | - | - | n/a |
| 28.71 | 52:54:00:90:9b:c2 | Discover > Discover > Discover | No answer | - | - | n/a |

### Traffic patterns

: 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 35 kbps, 91% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10 | TCP 9000 | Request / response | 8 | 1 | 119.4 KB | 90.9% | 35 kbps | 109.7 KB / 9.7 KB |
| 10.1.40.10 | TCP 19090 | Polling every ~2 s | 15 | 1 | 12.0 KB | 9.1% | 3 kbps | 6.1 KB / 5.9 KB |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 10.101.1.10:33532 | 10.1.40.10 | TCP 9000 | Request / response | 55 | 27.9 KB | 15.3 s | 15 kbps | tcp.stream eq 2 |
| 10.101.1.10:33548 | 10.1.40.10 | TCP 9000 | Request / response | 49 | 24.5 KB | 15.4 s | 13 kbps | tcp.stream eq 3 |
| 10.101.1.10:33508 | 10.1.40.10 | TCP 9000 | Request / response | 43 | 22.1 KB | 27.2 s | 7 kbps | tcp.stream eq 0 |
| 10.101.1.10:48044 | 10.1.40.10 | TCP 9000 | Request / response | 35 | 15.0 KB | 11.8 s | 10 kbps | tcp.stream eq 15 |
| 10.101.1.10:48026 | 10.1.40.10 | TCP 9000 | Request / response | 27 | 10.6 KB | 11.5 s | 8 kbps | tcp.stream eq 12 |
| 10.101.1.10:48028 | 10.1.40.10 | TCP 9000 | Request / response | 25 | 9.5 KB | 12.2 s | 6 kbps | tcp.stream eq 13 |
| 10.101.1.10:48048 | 10.1.40.10 | TCP 9000 | Request / response | 21 | 5.3 KB | 10.5 s | 4 kbps | tcp.stream eq 16 |
| 10.101.1.10:33524 | 10.1.40.10 | TCP 9000 | Request / response | 11 | 4.6 KB | 15.1 s | 3 kbps | tcp.stream eq 1 |
| 10.101.1.10:50012 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 21 |
| 10.101.1.10:50006 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 20 |
| 10.101.1.10:47344 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 17 |
| 10.101.1.10:47356 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 18 |
| 10.101.1.10:47362 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 19 |
| 10.101.1.10:59916 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 869 B | 0.1 s | 0 bps | tcp.stream eq 4 |
| 10.101.1.10:59924 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 869 B | 0.1 s | 0 bps | tcp.stream eq 5 |

### Spanning tree and Layer 2 control plane

Trees seen: CIST. Roots stable. 

**Root bridge per tree (bridge name from CDP/LLDP, priority in brackets)**

| Tree | Root at start | Root at end | Change window |
|---|---|---|---|
| CIST | HQ1-ACC-SW1 (24576) | same | stable |

**Port role and state per speaker, start vs end of capture**

| Tree | Speaker | Link | Start | End | Changes |
|---|---|---|---|---|---|
| CIST | HQ1-ACC-SW1 Et1/0 | - | Designated / Forwarding | Designated / Forwarding | 0 |

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | HQ1-ACC-SW1 | Ethernet1/0 | aa:bb:cc:00:0e:01 |
| - | LLDP | HQ1-ACC-SW1 | Et1/0 | aa:bb:cc:00:0e:01 |

### MTU and fragmentation

Largest frame 1054 B. SYN MSS 1000-1460.

## Appendix: all facts (JSON)

```json
{
 "source": "P3-server_PAY-SRV1-eth0.pcap",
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
  "packets": 437,
  "duration_s": 36.108,
  "bytes": 139903.0,
  "bytes_h": "136.6 KB",
  "start": "",
  "avg_pps": 12.1,
  "focus_packets": 407,
  "tcp_streams": 23,
  "hosts": 10
 },
 "findings": [
  {
   "severity": "critical",
   "category": "tcp",
   "title": "Heavy packet loss on 10.1.40.10:9000",
   "detail": "26 of 107 data segments were retransmissions (24%; 48 retransmitted frames including SYN/FIN/ACK) across 8 connections. Longest single stall 6.35 s.",
   "evidence": "tcp.port==9000 && ip.addr==10.1.40.10 && tcp.analysis.retransmission",
   "frames": [
    109,
    165,
    172,
    187,
    189,
    192,
    194,
    196
   ],
   "metrics": {
    "retx": 48,
    "data_segs": 107,
    "retx_rate": 0.243
   }
  },
  {
   "severity": "critical",
   "category": "dhcp",
   "title": "2 DHCP Discover(s) never got an Offer",
   "detail": "1 client(s) kept asking and no DHCP server answered on this segment (and no relay was seen forwarding). Check the helper-address / relay on the SVI, the DHCP server scope, and that the client VLAN is allowed on the trunk.",
   "evidence": "dhcp.option.dhcp==1",
   "frames": [
    2,
    325
   ],
   "metrics": {
    "unanswered": 2,
    "clients": 1
   }
  },
  {
   "severity": "info",
   "category": "transactions",
   "title": "10.1.40.10:9000 is one-way bulk traffic",
   "detail": "Clients pushed 103,080 bytes over 8 connection(s) and the server sent no data back (upload/batch style), so it is measured as throughput and loss, not request/response latency.",
   "evidence": "tcp.port==9000",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "tcp",
   "title": "Gaps in sequence numbers",
   "detail": "18 'previous segment not captured' flags. 18 are mid-connection: either loss upstream of the capture point or the capture itself dropped packets (SPAN oversubscription). Retransmissions that follow confirm real loss.",
   "evidence": "tcp.analysis.lost_segment",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "23 conversation(s) across 2 service(s)",
   "detail": ": 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 35 kbps, 91% of bytes. Traffic by pattern: request / response 91%, polling every ~2 s 9%.",
   "evidence": "(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "transactions",
   "title": "10.1.40.10:19090 responds normally",
   "detail": "14 transactions, client-felt 22 ms median / 27 ms p95, server think 2.7 ms.",
   "evidence": "",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "l2",
   "title": "Spanning-tree root stable",
   "detail": "No root change in the capture. CIST: HQ1-ACC-SW1 (24576).",
   "evidence": "",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "l2",
   "title": "MST region consistent (TheMain rev 1)",
   "detail": "1 bridge(s) advertise the same name, revision and VLAN map digest (2dc307c6a316...).",
   "evidence": "mstp.config_name == \"TheMain\"",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "artifact",
   "category": "tcp",
   "title": "1 unanswered SYN at the very end of the capture",
   "detail": "These SYNs were sent in the last 3 seconds of the capture, so the reply most likely just was not captured. Not counted as a failure.",
   "evidence": "",
   "frames": [
    437
   ],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "437 frames over 36.1 s (136.6 KB), 10 addresses, 23 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      0.6,
      1.2,
      1.81,
      2.41,
      3.01,
      3.61,
      4.21,
      4.81,
      5.42,
      6.02,
      6.62,
      7.22,
      7.82,
      8.43,
      9.03,
      9.63,
      10.23,
      10.83,
      11.43,
      12.04,
      12.64,
      13.24,
      13.84,
      14.44,
      15.05,
      15.65,
      16.25,
      16.85,
      17.45,
      18.05,
      18.66,
      19.26,
      19.86,
      20.46,
      21.06,
      21.66,
      22.27,
      22.87,
      23.47,
      24.07,
      24.67,
      25.28,
      25.88,
      26.48,
      27.08,
      27.68,
      28.28,
      28.89,
      29.49,
      30.09,
      30.69,
      31.29,
      31.9,
      32.5,
      33.1,
      33.7,
      34.3,
      34.9,
      35.51
     ],
     "all": [
      2,
      1,
      0,
      0,
      1,
      1,
      0,
      1,
      0,
      0,
      1,
      1,
      0,
      24,
      9,
      8,
      8,
      7,
      10,
      0,
      10,
      1,
      0,
      14,
      1,
      6,
      14,
      2,
      6,
      8,
      17,
      8,
      9,
      18,
      9,
      6,
      16,
      11,
      8,
      10,
      26,
      9,
      6,
      12,
      2,
      2,
      18,
      2,
      5,
      10,
      13,
      6,
      10,
      14,
      1,
      7,
      16,
      12,
      7,
      11
     ],
     "focus": [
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
      24,
      8,
      6,
      8,
      6,
      10,
      0,
      10,
      0,
      0,
      14,
      0,
      6,
      14,
      0,
      6,
      8,
      16,
      8,
      8,
      18,
      8,
      6,
      16,
      10,
      8,
      10,
      25,
      9,
      6,
      12,
      1,
      2,
      18,
      0,
      4,
      10,
      12,
      6,
      9,
      14,
      0,
      7,
      16,
      10,
      7,
      11
     ],
     "retx": [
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
      1,
      0,
      0,
      0,
      0,
      0,
      1,
      2,
      4,
      3,
      3,
      3,
      2,
      7,
      6,
      6,
      2,
      0,
      1,
      0,
      2,
      0,
      2,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      1,
      0,
      2,
      0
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
     "bin_s": 0.602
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
       407,
       "93.1%"
      ],
      [
       "STP",
       18,
       "4.1%"
      ],
      [
       "DHCP",
       6,
       "1.4%"
      ],
      [
       "OSPF",
       4,
       "0.9%"
      ],
      [
       "CDP",
       1,
       "0.2%"
      ],
      [
       "LLDP",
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
       "10.1.40.10 <-> 10.101.1.10",
       407,
       "131.4 KB"
      ],
      [
       "01:80:c2:00:00:00 <-> aa:bb:cc:00:0e:01",
       18,
       "2.1 KB"
      ],
      [
       "0.0.0.0 <-> 255.255.255.255",
       6,
       "2.0 KB"
      ],
      [
       "10.1.40.1 <-> 224.0.0.5",
       4,
       "360 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> aa:bb:cc:00:0e:01",
       1,
       "453 B"
      ],
      [
       "01:80:c2:00:00:0e <-> aa:bb:cc:00:0e:01",
       1,
       "382 B"
      ]
     ]
    }
   ]
  },
  "transactions": {
   "summary": "14 request/response exchanges across 1 service(s). Slowest: 28 ms on stream 11.",
   "data": {
    "services": [
     {
      "service": "10.1.40.10:19090",
      "count": 14,
      "felt": {
       "n": 14,
       "min": 0.0155,
       "p50": 0.0215,
       "p90": 0.0266,
       "p95": 0.0272,
       "max": 0.0275,
       "mean": 0.0214
      },
      "think": {
       "n": 14,
       "min": 0.0011,
       "p50": 0.0027,
       "p90": 0.0036,
       "p95": 0.0039,
       "max": 0.0041,
       "mean": 0.0026
      },
      "from_syn": {
       "n": 14,
       "min": 0.0307,
       "p50": 0.0448,
       "p90": 0.0593,
       "p95": 0.0604,
       "max": 0.0608,
       "mean": 0.0466
      },
      "slow": null,
      "no_response": 0,
      "app_fail": 0,
      "statuses": {
       "APPROVED_DEMO": 14
      }
     }
    ],
    "count": 14,
    "ladder_stream": 11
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
       14,
       "2.7 ms",
       "22 ms",
       "27 ms",
       "28 ms",
       "45 ms",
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
       "22.14",
       11,
       "checkout load-8",
       "APPROVED_DEMO",
       "3.8 ms",
       "28 ms",
       0,
       "tcp.stream eq 11"
      ],
      [
       "24.14",
       14,
       "checkout load-9",
       "APPROVED_DEMO",
       "2.7 ms",
       "27 ms",
       0,
       "tcp.stream eq 14"
      ],
      [
       "14.12",
       7,
       "checkout load-4",
       "APPROVED_DEMO",
       "4.1 ms",
       "26 ms",
       0,
       "tcp.stream eq 7"
      ],
      [
       "8.14",
       4,
       "checkout load-1",
       "APPROVED_DEMO",
       "2.1 ms",
       "24 ms",
       0,
       "tcp.stream eq 4"
      ],
      [
       "11.13",
       5,
       "checkout load-2",
       "APPROVED_DEMO",
       "3.1 ms",
       "23 ms",
       0,
       "tcp.stream eq 5"
      ],
      [
       "20.13",
       10,
       "checkout load-7",
       "APPROVED_DEMO",
       "2.2 ms",
       "22 ms",
       0,
       "tcp.stream eq 10"
      ],
      [
       "18.13",
       9,
       "checkout load-6",
       "APPROVED_DEMO",
       "1.9 ms",
       "22 ms",
       0,
       "tcp.stream eq 9"
      ],
      [
       "34.13",
       21,
       "checkout load-14",
       "APPROVED_DEMO",
       "2.7 ms",
       "21 ms",
       0,
       "tcp.stream eq 21"
      ],
      [
       "32.20",
       20,
       "checkout load-13",
       "APPROVED_DEMO",
       "2.7 ms",
       "20 ms",
       0,
       "tcp.stream eq 20"
      ],
      [
       "12.13",
       6,
       "checkout load-3",
       "APPROVED_DEMO",
       "2.8 ms",
       "19 ms",
       0,
       "tcp.stream eq 6"
      ],
      [
       "28.12",
       18,
       "checkout load-11",
       "APPROVED_DEMO",
       "2.0 ms",
       "18 ms",
       0,
       "tcp.stream eq 18"
      ],
      [
       "26.13",
       17,
       "checkout load-10",
       "APPROVED_DEMO",
       "2.7 ms",
       "17 ms",
       0,
       "tcp.stream eq 17"
      ],
      [
       "30.16",
       19,
       "checkout load-12",
       "APPROVED_DEMO",
       "1.1 ms",
       "17 ms",
       0,
       "tcp.stream eq 19"
      ],
      [
       "16.12",
       8,
       "checkout load-5",
       "APPROVED_DEMO",
       "2.3 ms",
       "16 ms",
       0,
       "tcp.stream eq 8"
      ]
     ]
    }
   ]
  },
  "tcp": {
   "summary": "23 TCP connections, 48 retransmissions, 0 resets. Handshake RTT median 0.9 ms.",
   "data": {
    "streams": 23,
    "retx": 48,
    "dupack": 52,
    "rst": 0,
    "retx_data": 26,
    "handshake": {
     "n": 22,
     "min": 0.0006,
     "p50": 0.0009,
     "p90": 0.0018,
     "p95": 0.002,
     "max": 0.0022,
     "mean": 0.0011
    },
    "services": [
     {
      "service": "10.1.40.10:9000",
      "streams": 8,
      "retx": 48,
      "data_segs": 107,
      "retx_rate": 0.243,
      "rst": 0,
      "worst_stall_s": 6.349
     },
     {
      "service": "10.1.40.10:19090",
      "streams": 15,
      "retx": 0,
      "data_segs": 28,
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
       8,
       107,
       48,
       "24.3%",
       52,
       0,
       "6.35 s",
       "1.3 ms"
      ],
      [
       "10.1.40.10:19090",
       15,
       28,
       0,
       "0.0%",
       0,
       0,
       "-",
       "0.9 ms"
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
       3,
       "10.101.1.10:33548",
       "10.1.40.10:9000",
       49,
       9,
       9,
       "0",
       "6.35 s",
       "tcp.stream eq 3"
      ],
      [
       1,
       "10.101.1.10:33524",
       "10.1.40.10:9000",
       11,
       1,
       2,
       "0",
       "1.05 s",
       "tcp.stream eq 1"
      ],
      [
       0,
       "10.101.1.10:33508",
       "10.1.40.10:9000",
       43,
       10,
       6,
       "0",
       "-",
       "tcp.stream eq 0"
      ],
      [
       13,
       "10.101.1.10:48028",
       "10.1.40.10:9000",
       25,
       7,
       4,
       "0",
       "-",
       "tcp.stream eq 13"
      ],
      [
       12,
       "10.101.1.10:48026",
       "10.1.40.10:9000",
       27,
       6,
       6,
       "0",
       "-",
       "tcp.stream eq 12"
      ],
      [
       16,
       "10.101.1.10:48048",
       "10.1.40.10:9000",
       21,
       6,
       3,
       "0",
       "-",
       "tcp.stream eq 16"
      ],
      [
       2,
       "10.101.1.10:33532",
       "10.1.40.10:9000",
       55,
       5,
       12,
       "0",
       "-",
       "tcp.stream eq 2"
      ],
      [
       15,
       "10.101.1.10:48044",
       "10.1.40.10:9000",
       35,
       4,
       10,
       "0",
       "-",
       "tcp.stream eq 15"
      ],
      [
       4,
       "10.101.1.10:59916",
       "10.1.40.10:19090",
       10,
       0,
       0,
       "0",
       "-",
       "tcp.stream eq 4"
      ],
      [
       5,
       "10.101.1.10:59924",
       "10.1.40.10:19090",
       10,
       0,
       0,
       "0",
       "-",
       "tcp.stream eq 5"
      ],
      [
       6,
       "10.101.1.10:58452",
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
       "10.101.1.10:58458",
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
   "summary": "0 link-level event(s). STP hello every 2.0 s. OSPF hello every 9.66 s.",
   "data": {
    "stp": {
     "bpdus": 18,
     "hello_s": 2.0,
     "gaps": 0,
     "topology_changes": 0
    },
    "neighbors": [
     {
      "protocol": "LLDP",
      "frames": 1,
      "names": [
       "HQ1-ACC-SW1.almnjoy.lab"
      ]
     },
     {
      "protocol": "CDP",
      "frames": 1,
      "names": [
       "HQ1-ACC-SW1.almnjoy.lab"
      ]
     }
    ],
    "ospf": {
     "packets": 4,
     "hello_s": 9.66,
     "gaps": 0
    },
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
       1,
       "HQ1-ACC-SW1.almnjoy.lab"
      ],
      [
       "CDP",
       1,
       "HQ1-ACC-SW1.almnjoy.lab"
      ]
     ]
    }
   ]
  },
  "dhcp": {
   "summary": "2 DHCP exchange(s): No answer 2.",
   "data": {
    "counts": {
     "Discover": 6
    },
    "transactions": 2,
    "results": {
     "No answer": 2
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
       "0.56",
       "52:54:00:90:9b:c2",
       "Discover > Discover > Discover",
       "No answer",
       "-",
       "-",
       "n/a"
      ],
      [
       "28.71",
       "52:54:00:90:9b:c2",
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
  "flows": {
   "summary": ": 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 35 kbps, 91% of bytes.",
   "data": {
    "conversations": 23,
    "services": [
     {
      "server": "10.1.40.10",
      "service": "TCP 9000",
      "pattern": "Request / response",
      "flows": 8,
      "clients": 1,
      "bytes": 122264.0,
      "share_pct": 90.9,
      "rate_bps": 34946.4864
     },
     {
      "server": "10.1.40.10",
      "service": "TCP 19090",
      "pattern": "Polling every ~2 s",
      "flows": 15,
      "clients": 1,
      "bytes": 12250.0,
      "share_pct": 9.1,
      "rate_bps": 3499.5744
     }
    ],
    "patterns": {
     "Request / response": 90.9,
     "Polling every ~2 s": 9.1
    },
    "rtp": [],
    "headline": ": 23 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 35 kbps, 91% of bytes",
    "points": [
     "Traffic by pattern: request / response 91%, polling every ~2 s 9%.",
     "10.1.40.10 TCP 9000: request / response, 8 conversation(s), 119.4 KB (91%), 35 kbps",
     "10.1.40.10 TCP 19090: polling every ~2 s, 15 conversation(s), 12.0 KB (9%), 3 kbps"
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
       8,
       1,
       "119.4 KB",
       "90.9%",
       "35 kbps",
       "109.7 KB / 9.7 KB"
      ],
      [
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       15,
       1,
       "12.0 KB",
       "9.1%",
       "3 kbps",
       "6.1 KB / 5.9 KB"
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
       "10.101.1.10:33532",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       55,
       "27.9 KB",
       "15.3 s",
       "15 kbps",
       "tcp.stream eq 2"
      ],
      [
       "10.101.1.10:33548",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       49,
       "24.5 KB",
       "15.4 s",
       "13 kbps",
       "tcp.stream eq 3"
      ],
      [
       "10.101.1.10:33508",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       43,
       "22.1 KB",
       "27.2 s",
       "7 kbps",
       "tcp.stream eq 0"
      ],
      [
       "10.101.1.10:48044",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       35,
       "15.0 KB",
       "11.8 s",
       "10 kbps",
       "tcp.stream eq 15"
      ],
      [
       "10.101.1.10:48026",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       27,
       "10.6 KB",
       "11.5 s",
       "8 kbps",
       "tcp.stream eq 12"
      ],
      [
       "10.101.1.10:48028",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       25,
       "9.5 KB",
       "12.2 s",
       "6 kbps",
       "tcp.stream eq 13"
      ],
      [
       "10.101.1.10:48048",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       21,
       "5.3 KB",
       "10.5 s",
       "4 kbps",
       "tcp.stream eq 16"
      ],
      [
       "10.101.1.10:33524",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       11,
       "4.6 KB",
       "15.1 s",
       "3 kbps",
       "tcp.stream eq 1"
      ],
      [
       "10.101.1.10:50012",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "871 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 21"
      ],
      [
       "10.101.1.10:50006",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "871 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 20"
      ],
      [
       "10.101.1.10:47344",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "871 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 17"
      ],
      [
       "10.101.1.10:47356",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "871 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 18"
      ],
      [
       "10.101.1.10:47362",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "871 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 19"
      ],
      [
       "10.101.1.10:59916",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "869 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 4"
      ],
      [
       "10.101.1.10:59924",
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       10,
       "869 B",
       "0.1 s",
       "0 bps",
       "tcp.stream eq 5"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "Trees seen: CIST. Roots stable. ",
   "data": {
    "names": {
     "aa:bb:cc:00:0e:01": "HQ1-ACC-SW1",
     "aa:bb:cc:00:0e:00": "HQ1-ACC-SW1",
     "aa:bb:cc:00:0c:00": "HQ1-ACC-SW1"
    },
    "_ports": {
     "aa:bb:cc:00:0e:01": "Et1/0"
    },
    "trees": {
     "CIST": {
      "start_root": "HQ1-ACC-SW1 (24576)",
      "end_root": "HQ1-ACC-SW1 (24576)",
      "end_root_mac": "aa:bb:cc:00:0c:00",
      "root_changes": 0
     }
    },
    "dur": 34.0074,
    "blocking": {
     "start": "nothing seen",
     "end": "nothing seen"
    },
    "timer_path": [],
    "tc_windows": [],
    "regions": [
     {
      "name": "TheMain",
      "revision": "1",
      "digest": "2dc307c6a31621dc6311050884e69c4e",
      "bridges": [
       "HQ1-ACC-SW1"
      ]
     }
    ],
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
       "CIST",
       "HQ1-ACC-SW1 (24576)",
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
       "CIST",
       "HQ1-ACC-SW1 Et1/0",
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
       "HQ1-ACC-SW1",
       "Ethernet1/0",
       "aa:bb:cc:00:0e:01"
      ],
      [
       "-",
       "LLDP",
       "HQ1-ACC-SW1",
       "Et1/0",
       "aa:bb:cc:00:0e:01"
      ]
     ]
    }
   ]
  },
  "mtu": {
   "summary": "Largest frame 1054 B. SYN MSS 1000-1460.",
   "data": {
    "frag_needed": 0,
    "fragments": 0,
    "max_frame": 1054,
    "mss_min": 1000.0,
    "mss_max": 1460.0
   },
   "tables": []
  }
 },
 "warnings": [],
 "compare": {
  "before": "P3-server_PAY-SRV1-eth0.pcap",
  "after": "P3-server_PAY-SRV1-eth0.pcap",
  "rows": [
   {
    "port": "9000",
    "felt_p50_before": null,
    "felt_p95_before": null,
    "tx_before": 0,
    "felt_p50_after": null,
    "felt_p95_after": null,
    "tx_after": 0,
    "retx_rate_before": 0.375,
    "rst_before": 11,
    "retx_rate_after": 0.243,
    "rst_after": 0
   },
   {
    "port": "19090",
    "felt_p50_before": 1.9001,
    "felt_p95_before": 4.921,
    "tx_before": 10,
    "felt_p50_after": 0.0215,
    "felt_p95_after": 0.0272,
    "tx_after": 14,
    "retx_rate_before": 0.3333,
    "rst_before": 1,
    "retx_rate_after": 0.0,
    "rst_after": 0
   }
  ],
  "verdict_before": "problem",
  "verdict_after": "problem",
  "crit_before": 5,
  "crit_after": 2
 },
 "verdict": {
  "status": "problem",
  "headline": "Port 19090 fixed: p95 4,921 ms before, 27 ms after",
  "points": [
   "Compared with the baseline capture: critical findings 5 -> 2.",
   "10.1.40.10:19090: clients waited 22 ms median / 27 ms p95 while the server took 2.7 ms to answer",
   "26 of 107 data segments were retransmissions (24%; 48 retransmitted frames including SYN/FIN/ACK) across 8 connections",
   "Also: 2 DHCP Discover(s) never got an Offer"
  ],
  "cause": "The service you asked about is healthy in this capture: responses are fast and nothing is being resent on it.",
  "counts": {
   "critical": 2,
   "warning": 0,
   "ok": 3,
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
