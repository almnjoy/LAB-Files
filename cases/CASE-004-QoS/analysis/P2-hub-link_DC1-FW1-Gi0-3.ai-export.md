# Packet capture analysis: Port 19090 fixed: p95 4,922 ms before, 26 ms after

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

- Source: P2-hub-link_DC1-FW1-Gi0-3.pcap (pcap)
- Packets: 891, duration 34.022 s, 339.6 KB

## Verdict (engine)

**problem**: Port 19090 fixed: p95 4,922 ms before, 26 ms after

The service you asked about is healthy in this capture: responses are fast and nothing is being resent on it.

- Compared with the baseline capture: critical findings 4 -> 1.
- 10.1.40.10:19090: clients waited 22 ms median / 26 ms p95 while the server took 11.9 ms to answer
- 24 of 99 data segments were retransmissions (24%; 46 retransmitted frames including SYN/FIN/ACK) across 8 connections

Key numbers: Frames 891; Duration 34.0 s; TCP connections 22; Data resent 18.9%; Worst p95 (19090) 26 ms; Critical findings 1

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[critical] Heavy packet loss on 10.1.40.10:9000** (tcp)
   24 of 99 data segments were retransmissions (24%; 46 retransmitted frames including SYN/FIN/ACK) across 8 connections. Longest single stall 6.35 s.
   Filter: `tcp.port==9000 && ip.addr==10.1.40.10 && tcp.analysis.retransmission` · frames 237, 351, 365, 396, 400, 404, 408, 413
2. **[info] 10.1.40.10:9000 is one-way bulk traffic** (transactions)
   Clients pushed 95,176 bytes over 8 connection(s) and the server sent no data back (upload/batch style), so it is measured as throughput and loss, not request/response latency.
   Filter: `tcp.port==9000`
3. **[info] Gaps in sequence numbers** (tcp)
   18 'previous segment not captured' flags. 18 are mid-connection: either loss upstream of the capture point or the capture itself dropped packets (SPAN oversubscription). Retransmissions that follow confirm real loss.
   Filter: `tcp.analysis.lost_segment`
4. **[info] 22 conversation(s) across 2 service(s)** (flows)
   : 22 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 34 kbps, 90% of bytes. Traffic by pattern: request / response 90%, polling every ~2 s 10%.
   Filter: `(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)`
5. **[ok] 10.1.40.10:19090 responds normally** (transactions)
   14 transactions, client-felt 22 ms median / 26 ms p95, server think 12 ms.

## Before vs after

Before: P2-hub-link_DC1-FW1-Gi0-3.pcap, after: P2-hub-link_DC1-FW1-Gi0-3.pcap

**Per service**

| port | felt_p50_before | felt_p95_before | tx_before | felt_p50_after | felt_p95_after | tx_after | retx_rate_before | rst_before | retx_rate_after | rst_after |
|---|---|---|---|---|---|---|---|---|---|---|
| 9000 |  |  | 0 |  |  | 0 | 0.4345 | 20 | 0.2424 | 0 |
| 19090 | 1.899439499999998 | 4.922260650000002 | 10 | 0.022227499999999623 | 0.02565730000000066 | 14 | 0.3333 | 1 | 0.0 | 0 |

## Details by area

### Capture overview

891 frames over 34.0 s (339.6 KB), 10 addresses, 22 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| ESP | 481 | 54.0% |
| TCP | 389 | 43.7% |
| EIGRP | 14 | 1.6% |
| LOOP | 4 | 0.4% |
| LLDP | 2 | 0.2% |
| CDP | 1 | 0.1% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 100.100.255.6 <-> 203.0.113.5 | 467 | 212.7 KB |
| 10.1.40.10 <-> 10.101.1.10 | 389 | 122.4 KB |
| 100.200.255.18 <-> 203.0.113.5 | 14 | 2.1 KB |
| 203.0.113.1 <-> 224.0.0.10 | 7 | 518 B |
| 203.0.113.5 <-> 224.0.0.10 | 7 | 518 B |
| aa:bb:cc:00:26:00 <-> aa:bb:cc:00:26:00 | 4 | 240 B |
| 01:80:c2:00:00:0e <-> aa:bb:cc:00:26:00 | 2 | 794 B |
| 01:00:0c:cc:cc:cc <-> aa:bb:cc:00:26:00 | 1 | 415 B |

### Transactions (request to response)

14 request/response exchanges across 1 service(s). Slowest: 27 ms on stream 11.

**Latency by service**

| Service | Transactions | Server think p50 | Client-felt p50 | Client-felt p95 | Client-felt max | From SYN p50 | No response | App failures |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10:19090 | 14 | 12 ms | 22 ms | 26 ms | 27 ms | 46 ms | 0 | 0 |

**Slowest transactions**

| At (s) | Stream | Request | Status | Server think | Client-felt | Resends | Filter |
|---|---|---|---|---|---|---|---|
| 21.26 | 11 | checkout load-8 | APPROVED_DEMO | 13 ms | 27 ms | 0 | tcp.stream eq 11 |
| 19.25 | 10 | checkout load-7 | APPROVED_DEMO | 14 ms | 25 ms | 0 | tcp.stream eq 10 |
| 23.26 | 14 | checkout load-9 | APPROVED_DEMO | 12 ms | 25 ms | 0 | tcp.stream eq 14 |
| 7.26 | 4 | checkout load-1 | APPROVED_DEMO | 12 ms | 24 ms | 0 | tcp.stream eq 4 |
| 13.25 | 7 | checkout load-4 | APPROVED_DEMO | 12 ms | 24 ms | 0 | tcp.stream eq 7 |
| 10.25 | 5 | checkout load-2 | APPROVED_DEMO | 12 ms | 23 ms | 0 | tcp.stream eq 5 |
| 25.25 | 17 | checkout load-10 | APPROVED_DEMO | 14 ms | 23 ms | 0 | tcp.stream eq 17 |
| 17.25 | 9 | checkout load-6 | APPROVED_DEMO | 12 ms | 22 ms | 0 | tcp.stream eq 9 |
| 31.32 | 20 | checkout load-13 | APPROVED_DEMO | 12 ms | 22 ms | 0 | tcp.stream eq 20 |
| 33.25 | 21 | checkout load-14 | APPROVED_DEMO | 9.7 ms | 21 ms | 0 | tcp.stream eq 21 |
| 11.25 | 6 | checkout load-3 | APPROVED_DEMO | 11 ms | 20 ms | 0 | tcp.stream eq 6 |
| 27.24 | 18 | checkout load-11 | APPROVED_DEMO | 9.6 ms | 18 ms | 0 | tcp.stream eq 18 |
| 29.28 | 19 | checkout load-12 | APPROVED_DEMO | 8.4 ms | 17 ms | 0 | tcp.stream eq 19 |
| 15.24 | 8 | checkout load-5 | APPROVED_DEMO | 7.8 ms | 15 ms | 0 | tcp.stream eq 8 |

### TCP health

22 TCP connections, 46 retransmissions, 0 resets. Handshake RTT median 11 ms.

**By service (server:port)**

| Service | Conns | Data segs | Retransmits | Retx rate | Dup ACKs | Resets | Worst stall | Handshake p50 |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10:9000 | 8 | 99 | 46 | 24.2% | 45 | 0 | 6.35 s | 14 ms |
| 10.1.40.10:19090 | 14 | 28 | 0 | 0.0% | 0 | 0 | - | 11 ms |

**Worst connections**

| Stream | Client | Server | Frames | Retx | Dup ACK | RST | Longest stall | Filter |
|---|---|---|---|---|---|---|---|---|
| 3 | 10.101.1.10:33548 | 10.1.40.10:9000 | 49 | 9 | 9 | 0 | 6.35 s | tcp.stream eq 3 |
| 1 | 10.101.1.10:33524 | 10.1.40.10:9000 | 11 | 1 | 2 | 0 | 1.05 s | tcp.stream eq 1 |
| 0 | 10.101.1.10:33508 | 10.1.40.10:9000 | 39 | 8 | 6 | 0 | - | tcp.stream eq 0 |
| 13 | 10.101.1.10:48028 | 10.1.40.10:9000 | 25 | 7 | 4 | 0 | - | tcp.stream eq 13 |
| 12 | 10.101.1.10:48026 | 10.1.40.10:9000 | 27 | 6 | 6 | 0 | - | tcp.stream eq 12 |
| 16 | 10.101.1.10:48048 | 10.1.40.10:9000 | 20 | 6 | 2 | 0 | - | tcp.stream eq 16 |
| 2 | 10.101.1.10:33532 | 10.1.40.10:9000 | 55 | 5 | 12 | 0 | - | tcp.stream eq 2 |
| 15 | 10.101.1.10:48044 | 10.1.40.10:9000 | 23 | 4 | 4 | 0 | - | tcp.stream eq 15 |
| 4 | 10.101.1.10:59916 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 4 |
| 5 | 10.101.1.10:59924 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 5 |
| 6 | 10.101.1.10:58452 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 6 |
| 7 | 10.101.1.10:58458 | 10.1.40.10:19090 | 10 | 0 | 0 | 0 | - | tcp.stream eq 7 |

### Link and Layer 2

0 link-level event(s). 

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| LLDP | 2 | DC1-WAN-R1.almnjoy.lab |
| CDP | 1 | DC1-WAN-R1.almnjoy.lab |

### Traffic patterns

: 22 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 34 kbps, 90% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 10.1.40.10 | TCP 9000 | Request / response | 8 | 1 | 110.5 KB | 90.3% | 34 kbps | 101.4 KB / 9.1 KB |
| 10.1.40.10 | TCP 19090 | Polling every ~2 s | 14 | 1 | 11.9 KB | 9.7% | 4 kbps | 6.0 KB / 5.9 KB |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 10.101.1.10:33532 | 10.1.40.10 | TCP 9000 | Request / response | 55 | 27.9 KB | 15.3 s | 15 kbps | tcp.stream eq 2 |
| 10.101.1.10:33548 | 10.1.40.10 | TCP 9000 | Request / response | 49 | 24.5 KB | 15.4 s | 13 kbps | tcp.stream eq 3 |
| 10.101.1.10:33508 | 10.1.40.10 | TCP 9000 | Request / response | 39 | 19.8 KB | 23.3 s | 7 kbps | tcp.stream eq 0 |
| 10.101.1.10:48026 | 10.1.40.10 | TCP 9000 | Request / response | 27 | 10.6 KB | 11.5 s | 8 kbps | tcp.stream eq 12 |
| 10.101.1.10:48028 | 10.1.40.10 | TCP 9000 | Request / response | 25 | 9.5 KB | 12.2 s | 6 kbps | tcp.stream eq 13 |
| 10.101.1.10:48044 | 10.1.40.10 | TCP 9000 | Request / response | 23 | 8.3 KB | 10.3 s | 7 kbps | tcp.stream eq 15 |
| 10.101.1.10:48048 | 10.1.40.10 | TCP 9000 | Request / response | 20 | 5.2 KB | 10.2 s | 4 kbps | tcp.stream eq 16 |
| 10.101.1.10:33524 | 10.1.40.10 | TCP 9000 | Request / response | 11 | 4.6 KB | 15.1 s | 3 kbps | tcp.stream eq 1 |
| 10.101.1.10:50012 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 21 |
| 10.101.1.10:47344 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 17 |
| 10.101.1.10:47356 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 18 |
| 10.101.1.10:50006 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 20 |
| 10.101.1.10:47362 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 871 B | 0.1 s | 0 bps | tcp.stream eq 19 |
| 10.101.1.10:59916 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 869 B | 0.1 s | 0 bps | tcp.stream eq 4 |
| 10.101.1.10:59924 | 10.1.40.10 | TCP 19090 | Polling every ~2 s | 10 | 869 B | 0.1 s | 0 bps | tcp.stream eq 5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | DC1-WAN-R1 | Ethernet0/0 | aa:bb:cc:00:26:00 |
| - | LLDP | DC1-WAN-R1 | Et0/0 | aa:bb:cc:00:26:00 |

### MTU and fragmentation

Largest frame 1130 B. SYN MSS 1000-1380.

## Appendix: all facts (JSON)

```json
{
 "source": "P2-hub-link_DC1-FW1-Gi0-3.pcap",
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
  "packets": 891,
  "duration_s": 34.022,
  "bytes": 347733.0,
  "bytes_h": "339.6 KB",
  "start": "",
  "avg_pps": 26.2,
  "focus_packets": 389,
  "tcp_streams": 22,
  "hosts": 10
 },
 "findings": [
  {
   "severity": "critical",
   "category": "tcp",
   "title": "Heavy packet loss on 10.1.40.10:9000",
   "detail": "24 of 99 data segments were retransmissions (24%; 46 retransmitted frames including SYN/FIN/ACK) across 8 connections. Longest single stall 6.35 s.",
   "evidence": "tcp.port==9000 && ip.addr==10.1.40.10 && tcp.analysis.retransmission",
   "frames": [
    237,
    351,
    365,
    396,
    400,
    404,
    408,
    413
   ],
   "metrics": {
    "retx": 46,
    "data_segs": 99,
    "retx_rate": 0.2424
   }
  },
  {
   "severity": "info",
   "category": "transactions",
   "title": "10.1.40.10:9000 is one-way bulk traffic",
   "detail": "Clients pushed 95,176 bytes over 8 connection(s) and the server sent no data back (upload/batch style), so it is measured as throughput and loss, not request/response latency.",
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
   "title": "22 conversation(s) across 2 service(s)",
   "detail": ": 22 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 34 kbps, 90% of bytes. Traffic by pattern: request / response 90%, polling every ~2 s 10%.",
   "evidence": "(tcp.port==19090 || udp.port==19090 || tcp.port==9000 || udp.port==9000)",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "transactions",
   "title": "10.1.40.10:19090 responds normally",
   "detail": "14 transactions, client-felt 22 ms median / 26 ms p95, server think 12 ms.",
   "evidence": "",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "891 frames over 34.0 s (339.6 KB), 10 addresses, 22 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      0.57,
      1.13,
      1.7,
      2.27,
      2.84,
      3.4,
      3.97,
      4.54,
      5.1,
      5.67,
      6.24,
      6.8,
      7.37,
      7.94,
      8.51,
      9.07,
      9.64,
      10.21,
      10.77,
      11.34,
      11.91,
      12.47,
      13.04,
      13.61,
      14.18,
      14.74,
      15.31,
      15.88,
      16.44,
      17.01,
      17.58,
      18.15,
      18.71,
      19.28,
      19.85,
      20.41,
      20.98,
      21.55,
      22.11,
      22.68,
      23.25,
      23.82,
      24.38,
      24.95,
      25.52,
      26.08,
      26.65,
      27.22,
      27.78,
      28.35,
      28.92,
      29.49,
      30.05,
      30.62,
      31.19,
      31.75,
      32.32,
      32.89,
      33.46
     ],
     "all": [
      2,
      1,
      2,
      1,
      0,
      1,
      1,
      0,
      0,
      1,
      0,
      3,
      45,
      13,
      17,
      12,
      15,
      9,
      23,
      24,
      5,
      5,
      8,
      25,
      4,
      13,
      29,
      6,
      10,
      16,
      32,
      14,
      16,
      33,
      16,
      17,
      16,
      32,
      21,
      18,
      18,
      50,
      17,
      14,
      28,
      7,
      6,
      20,
      23,
      6,
      21,
      33,
      9,
      18,
      16,
      26,
      3,
      18,
      32,
      20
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
      22,
      6,
      8,
      6,
      8,
      2,
      10,
      10,
      0,
      0,
      2,
      12,
      0,
      6,
      14,
      0,
      4,
      8,
      15,
      7,
      8,
      16,
      8,
      8,
      7,
      15,
      10,
      9,
      9,
      25,
      7,
      6,
      12,
      1,
      0,
      10,
      10,
      0,
      10,
      16,
      2,
      8,
      7,
      12,
      0,
      8,
      15,
      10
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
      1,
      2,
      4,
      4,
      2,
      3,
      3,
      5,
      8,
      4,
      2,
      0,
      1,
      0,
      2,
      0,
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
     "bin_s": 0.567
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
       "ESP",
       481,
       "54.0%"
      ],
      [
       "TCP",
       389,
       "43.7%"
      ],
      [
       "EIGRP",
       14,
       "1.6%"
      ],
      [
       "LOOP",
       4,
       "0.4%"
      ],
      [
       "LLDP",
       2,
       "0.2%"
      ],
      [
       "CDP",
       1,
       "0.1%"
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
       "100.100.255.6 <-> 203.0.113.5",
       467,
       "212.7 KB"
      ],
      [
       "10.1.40.10 <-> 10.101.1.10",
       389,
       "122.4 KB"
      ],
      [
       "100.200.255.18 <-> 203.0.113.5",
       14,
       "2.1 KB"
      ],
      [
       "203.0.113.1 <-> 224.0.0.10",
       7,
       "518 B"
      ],
      [
       "203.0.113.5 <-> 224.0.0.10",
       7,
       "518 B"
      ],
      [
       "aa:bb:cc:00:26:00 <-> aa:bb:cc:00:26:00",
       4,
       "240 B"
      ],
      [
       "01:80:c2:00:00:0e <-> aa:bb:cc:00:26:00",
       2,
       "794 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> aa:bb:cc:00:26:00",
       1,
       "415 B"
      ]
     ]
    }
   ]
  },
  "transactions": {
   "summary": "14 request/response exchanges across 1 service(s). Slowest: 27 ms on stream 11.",
   "data": {
    "services": [
     {
      "service": "10.1.40.10:19090",
      "count": 14,
      "felt": {
       "n": 14,
       "min": 0.0155,
       "p50": 0.0222,
       "p90": 0.0248,
       "p95": 0.0257,
       "max": 0.0271,
       "mean": 0.0218
      },
      "think": {
       "n": 14,
       "min": 0.0078,
       "p50": 0.0119,
       "p90": 0.0135,
       "p95": 0.0139,
       "max": 0.0145,
       "mean": 0.0115
      },
      "from_syn": {
       "n": 14,
       "min": 0.0323,
       "p50": 0.0459,
       "p90": 0.0599,
       "p95": 0.0615,
       "max": 0.0646,
       "mean": 0.0482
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
       "12 ms",
       "22 ms",
       "26 ms",
       "27 ms",
       "46 ms",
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
       "21.26",
       11,
       "checkout load-8",
       "APPROVED_DEMO",
       "13 ms",
       "27 ms",
       0,
       "tcp.stream eq 11"
      ],
      [
       "19.25",
       10,
       "checkout load-7",
       "APPROVED_DEMO",
       "14 ms",
       "25 ms",
       0,
       "tcp.stream eq 10"
      ],
      [
       "23.26",
       14,
       "checkout load-9",
       "APPROVED_DEMO",
       "12 ms",
       "25 ms",
       0,
       "tcp.stream eq 14"
      ],
      [
       "7.26",
       4,
       "checkout load-1",
       "APPROVED_DEMO",
       "12 ms",
       "24 ms",
       0,
       "tcp.stream eq 4"
      ],
      [
       "13.25",
       7,
       "checkout load-4",
       "APPROVED_DEMO",
       "12 ms",
       "24 ms",
       0,
       "tcp.stream eq 7"
      ],
      [
       "10.25",
       5,
       "checkout load-2",
       "APPROVED_DEMO",
       "12 ms",
       "23 ms",
       0,
       "tcp.stream eq 5"
      ],
      [
       "25.25",
       17,
       "checkout load-10",
       "APPROVED_DEMO",
       "14 ms",
       "23 ms",
       0,
       "tcp.stream eq 17"
      ],
      [
       "17.25",
       9,
       "checkout load-6",
       "APPROVED_DEMO",
       "12 ms",
       "22 ms",
       0,
       "tcp.stream eq 9"
      ],
      [
       "31.32",
       20,
       "checkout load-13",
       "APPROVED_DEMO",
       "12 ms",
       "22 ms",
       0,
       "tcp.stream eq 20"
      ],
      [
       "33.25",
       21,
       "checkout load-14",
       "APPROVED_DEMO",
       "9.7 ms",
       "21 ms",
       0,
       "tcp.stream eq 21"
      ],
      [
       "11.25",
       6,
       "checkout load-3",
       "APPROVED_DEMO",
       "11 ms",
       "20 ms",
       0,
       "tcp.stream eq 6"
      ],
      [
       "27.24",
       18,
       "checkout load-11",
       "APPROVED_DEMO",
       "9.6 ms",
       "18 ms",
       0,
       "tcp.stream eq 18"
      ],
      [
       "29.28",
       19,
       "checkout load-12",
       "APPROVED_DEMO",
       "8.4 ms",
       "17 ms",
       0,
       "tcp.stream eq 19"
      ],
      [
       "15.24",
       8,
       "checkout load-5",
       "APPROVED_DEMO",
       "7.8 ms",
       "15 ms",
       0,
       "tcp.stream eq 8"
      ]
     ]
    }
   ]
  },
  "tcp": {
   "summary": "22 TCP connections, 46 retransmissions, 0 resets. Handshake RTT median 11 ms.",
   "data": {
    "streams": 22,
    "retx": 46,
    "dupack": 45,
    "rst": 0,
    "retx_data": 24,
    "handshake": {
     "n": 22,
     "min": 0.0077,
     "p50": 0.0111,
     "p90": 0.0157,
     "p95": 0.0158,
     "max": 0.0159,
     "mean": 0.0119
    },
    "services": [
     {
      "service": "10.1.40.10:9000",
      "streams": 8,
      "retx": 46,
      "data_segs": 99,
      "retx_rate": 0.2424,
      "rst": 0,
      "worst_stall_s": 6.347
     },
     {
      "service": "10.1.40.10:19090",
      "streams": 14,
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
       99,
       46,
       "24.2%",
       45,
       0,
       "6.35 s",
       "14 ms"
      ],
      [
       "10.1.40.10:19090",
       14,
       28,
       0,
       "0.0%",
       0,
       0,
       "-",
       "11 ms"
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
       39,
       8,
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
       20,
       6,
       2,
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
       23,
       4,
       4,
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
   "summary": "0 link-level event(s). ",
   "data": {
    "neighbors": [
     {
      "protocol": "LLDP",
      "frames": 2,
      "names": [
       "DC1-WAN-R1.almnjoy.lab"
      ]
     },
     {
      "protocol": "CDP",
      "frames": 1,
      "names": [
       "DC1-WAN-R1.almnjoy.lab"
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
       "DC1-WAN-R1.almnjoy.lab"
      ],
      [
       "CDP",
       1,
       "DC1-WAN-R1.almnjoy.lab"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": ": 22 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 34 kbps, 90% of bytes.",
   "data": {
    "conversations": 22,
    "services": [
     {
      "server": "10.1.40.10",
      "service": "TCP 9000",
      "pattern": "Request / response",
      "flows": 8,
      "clients": 1,
      "bytes": 113142.0,
      "share_pct": 90.3,
      "rate_bps": 33773.8624
     },
     {
      "server": "10.1.40.10",
      "service": "TCP 19090",
      "pattern": "Polling every ~2 s",
      "flows": 14,
      "clients": 1,
      "bytes": 12176.0,
      "share_pct": 9.7,
      "rate_bps": 3736.6065
     }
    ],
    "patterns": {
     "Request / response": 90.3,
     "Polling every ~2 s": 9.7
    },
    "rtp": [],
    "headline": ": 22 conversation(s), mostly request / response: TCP 9000 on 10.1.40.10, 34 kbps, 90% of bytes",
    "points": [
     "Traffic by pattern: request / response 90%, polling every ~2 s 10%.",
     "10.1.40.10 TCP 9000: request / response, 8 conversation(s), 110.5 KB (90%), 34 kbps",
     "10.1.40.10 TCP 19090: polling every ~2 s, 14 conversation(s), 11.9 KB (10%), 4 kbps"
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
       "110.5 KB",
       "90.3%",
       "34 kbps",
       "101.4 KB / 9.1 KB"
      ],
      [
       "10.1.40.10",
       "TCP 19090",
       "Polling every ~2 s",
       14,
       1,
       "11.9 KB",
       "9.7%",
       "4 kbps",
       "6.0 KB / 5.9 KB"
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
       39,
       "19.8 KB",
       "23.3 s",
       "7 kbps",
       "tcp.stream eq 0"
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
       "10.101.1.10:48044",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       23,
       "8.3 KB",
       "10.3 s",
       "7 kbps",
       "tcp.stream eq 15"
      ],
      [
       "10.101.1.10:48048",
       "10.1.40.10",
       "TCP 9000",
       "Request / response",
       20,
       "5.2 KB",
       "10.2 s",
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
   "summary": "",
   "data": {
    "names": {
     "aa:bb:cc:00:26:00": "DC1-WAN-R1"
    },
    "_ports": {
     "aa:bb:cc:00:26:00": "Et0/0"
    },
    "events": []
   },
   "tables": [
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
       "DC1-WAN-R1",
       "Ethernet0/0",
       "aa:bb:cc:00:26:00"
      ],
      [
       "-",
       "LLDP",
       "DC1-WAN-R1",
       "Et0/0",
       "aa:bb:cc:00:26:00"
      ]
     ]
    }
   ]
  },
  "mtu": {
   "summary": "Largest frame 1130 B. SYN MSS 1000-1380.",
   "data": {
    "frag_needed": 0,
    "fragments": 0,
    "max_frame": 1130,
    "mss_min": 1000.0,
    "mss_max": 1380.0
   },
   "tables": []
  }
 },
 "warnings": [],
 "compare": {
  "before": "P2-hub-link_DC1-FW1-Gi0-3.pcap",
  "after": "P2-hub-link_DC1-FW1-Gi0-3.pcap",
  "rows": [
   {
    "port": "9000",
    "felt_p50_before": null,
    "felt_p95_before": null,
    "tx_before": 0,
    "felt_p50_after": null,
    "felt_p95_after": null,
    "tx_after": 0,
    "retx_rate_before": 0.4345,
    "rst_before": 20,
    "retx_rate_after": 0.2424,
    "rst_after": 0
   },
   {
    "port": "19090",
    "felt_p50_before": 1.8994,
    "felt_p95_before": 4.9223,
    "tx_before": 10,
    "felt_p50_after": 0.0222,
    "felt_p95_after": 0.0257,
    "tx_after": 14,
    "retx_rate_before": 0.3333,
    "rst_before": 1,
    "retx_rate_after": 0.0,
    "rst_after": 0
   }
  ],
  "verdict_before": "problem",
  "verdict_after": "problem",
  "crit_before": 4,
  "crit_after": 1
 },
 "verdict": {
  "status": "problem",
  "headline": "Port 19090 fixed: p95 4,922 ms before, 26 ms after",
  "points": [
   "Compared with the baseline capture: critical findings 4 -> 1.",
   "10.1.40.10:19090: clients waited 22 ms median / 26 ms p95 while the server took 11.9 ms to answer",
   "24 of 99 data segments were retransmissions (24%; 46 retransmitted frames including SYN/FIN/ACK) across 8 connections"
  ],
  "cause": "The service you asked about is healthy in this capture: responses are fast and nothing is being resent on it.",
  "counts": {
   "critical": 1,
   "warning": 0,
   "ok": 1,
   "artifact": 0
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
   "label": "Critical findings",
   "tone": "bad"
  }
 ]
}
```
