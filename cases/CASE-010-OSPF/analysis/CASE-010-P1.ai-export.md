# Packet capture analysis: Packet breakdown: 9 packets, 8 kinds of message (OSPF)

Almnjoy Labs Packet Analyzer 0.2.0 · TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3). · **sanitized**: IPs, MACs and names are pseudonyms; the person has a local map to translate them back.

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

> Break down the individual OSPF messages (hellos, DB descriptions, LS requests, LS updates, LS acks) and the LSAs they carry. Show what we can see in each packet.


## Capture

- Source: capture-71524c1d (pcap)
- Packets: 50, duration 80.001 s, 5.3 KB

## Verdict (engine)

**info**: Packet breakdown: 9 packets, 8 kinds of message (OSPF)

- Adjacency built at T+41.07: database exchange in 484 ms

Key numbers: Frames 50; Duration 80.0 s; OSPF routers 2; OSPF packets 31; LSAs flooded 7; LSAs flushed 0; Critical findings 0

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[info] 9 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.1), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update (Network LSA), OSPF LS Update, OSPF LS Acknowledge.
   Filter: `ospf`
2. **[info] Adjacency built at T+41.07: database exchange in 484 ms** (ospf)
   Exchange from T+41.074 to T+41.558 (484 ms): 6 LS Update, 5 DB Description, 2 LS Request. Master/slave: R4 (198.18.2.4) is master (higher router ID wins the MS bit), R3 (198.18.1.3) adopts its DD sequence 9615. MTU in the DBDs: 1500.
   Filter: `ospf.msg >= 2` · frames 16, 18, 19, 20, 21, 22, 23, 24
3. **[info] 3 conversation(s) across 2 service(s)** (flows)
   3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 249 bps, 65% of bytes. Traffic by pattern: control plane / multicast hellos 65%, other IP 35%.
   Filter: `ip`
4. **[ok] R3 sends a hello every 9.2 s** (ospf)
   10 hellos, median gap 9.17 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.3`
5. **[ok] R4 sends a hello every 9.2 s** (ospf)
   6 hellos, median gap 9.21 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.4`

## Details by area

### Capture overview

50 frames over 80.0 s (5.3 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 31 | 62.0% |
| LOOP | 17 | 34.0% |
| CDP | 2 | 4.0% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.3 <-> 224.0.0.5 | 12 | 1.3 KB |
| 198.18.0.3 <-> 198.18.0.4 | 11 | 1.2 KB |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 9 | 540 B |
| 198.18.0.4 <-> 224.0.0.5 | 8 | 1000 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 8 | 480 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 1 | 408 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 1 | 408 B |

### Packet breakdown

9 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+4.257s | OSPF Hello (area 0.0.0.1) | R3 -> 224.0.0.5 | 114 | 2 |
| 2 | T+41.071s | OSPF Hello (area 0.0.0.1) | R4 -> 224.0.0.5 | 110 | 14 |
| 3 | T+41.074s | OSPF DB Description (I/M/MS: start) | R4 -> R3 | 78 | 16 |
| 4 | T+41.075s | OSPF DB Description (summary) | R3 -> R4 | 218 | 19 |
| 5 | T+41.078s | OSPF LS Request | R3 -> R4 | 82 | 21 |
| 6 | T+41.078s | OSPF DB Description (empty) | R3 -> R4 | 78 | 22 |
| 7 | T+41.079s | OSPF LS Update (Network LSA) | R4 -> R3 | 190 | 23 |
| 8 | T+41.080s | OSPF LS Update | R3 -> R4 | 98 | 25 |
| 9 | T+43.581s | OSPF LS Acknowledge | R3 -> 224.0.0.5 | 138 | 31 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.1): R3 -> 224.0.0.5

T+4.257s (+4.257 s), frame 2, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x0062 (98) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xac17 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x8684 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF Hello Packet _(offset 58, 24 B)_
    - Network Mask: 255.255.255.0 _(offset 58, 4 B)_
    - Hello Interval [sec]: 10 _(offset 62, 2 B)_
    - Options: 0x12, (L) LLS Data block, (E) External Routing _(offset 64, 1 B)_
      - 0... .... = DN: Not set _(offset 64, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 64, 1 B)_
      - ..0. .... = (DC) Demand Circuits: Not supported _(offset 64, 1 B)_
      - ...1 .... = (L) LLS Data block: Present _(offset 64, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 64, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 64, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 64, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 64, 1 B)_
    - Router Priority: 1 _(offset 65, 1 B)_
    - Router Dead Interval [sec]: 40 _(offset 66, 4 B)_
    - Designated Router: 198.18.0.3 _(offset 70, 4 B)_
    - Backup Designated Router: 198.18.0.4 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.2.4 _(offset 78, 4 B)_
  - OSPF LLS Data Block _(offset 82, 32 B)_
    - Checksum: 0x7fc6 _(offset 82, 2 B)_
    - LLS Data Length: 32 bytes _(offset 84, 2 B)_
    - Extended options TLV _(offset 86, 8 B)_
      - TLV Type: 1 _(offset 86, 2 B)_
      - TLV Length: 4 _(offset 88, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 90, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 90, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 90, 4 B)_
    - Local Interface ID _(offset 94, 8 B)_
      - TLV Type: 18 _(offset 94, 2 B)_
      - TLV Length: 4 _(offset 96, 2 B)_
      - Local Interface ID: 00000002 _(offset 98, 4 B)_
    - Unknown LLS TLV _(offset 102, 12 B)_
      - TLV Type: 32768 _(offset 102, 2 B)_
      - TLV Length: 8 _(offset 104, 2 B)_

#### #2 OSPF Hello (area 0.0.0.1): R4 -> 224.0.0.5

T+41.071s (+41.071 s), frame 14, 110 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 96 _(offset 16, 2 B)_
  - Identification: 0x006b (107) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xac11 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xe495 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF Hello Packet _(offset 58, 20 B)_
    - Network Mask: 255.255.255.0 _(offset 58, 4 B)_
    - Hello Interval [sec]: 10 _(offset 62, 2 B)_
    - Options: 0x12, (L) LLS Data block, (E) External Routing _(offset 64, 1 B)_
      - 0... .... = DN: Not set _(offset 64, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 64, 1 B)_
      - ..0. .... = (DC) Demand Circuits: Not supported _(offset 64, 1 B)_
      - ...1 .... = (L) LLS Data block: Present _(offset 64, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 64, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 64, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 64, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 64, 1 B)_
    - Router Priority: 1 _(offset 65, 1 B)_
    - Router Dead Interval [sec]: 40 _(offset 66, 4 B)_
    - Designated Router: 0.0.0.0 _(offset 70, 4 B)_
    - Backup Designated Router: 0.0.0.0 _(offset 74, 4 B)_
  - OSPF LLS Data Block _(offset 78, 32 B)_
    - Checksum: 0x7fc6 _(offset 78, 2 B)_
    - LLS Data Length: 32 bytes _(offset 80, 2 B)_
    - Extended options TLV _(offset 82, 8 B)_
      - TLV Type: 1 _(offset 82, 2 B)_
      - TLV Length: 4 _(offset 84, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 86, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 86, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 86, 4 B)_
    - Local Interface ID _(offset 90, 8 B)_
      - TLV Type: 18 _(offset 90, 2 B)_
      - TLV Length: 4 _(offset 92, 2 B)_
      - Local Interface ID: 00000002 _(offset 94, 4 B)_
    - Unknown LLS TLV _(offset 98, 12 B)_
      - TLV Type: 32768 _(offset 98, 2 B)_
      - TLV Length: 8 _(offset 100, 2 B)_

#### #3 OSPF DB Description (I/M/MS: start): R4 -> R3

T+41.074s (+41.074 s), frame 16, 78 bytes

Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.3**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x006d (109) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x6032 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.3 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7862 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 8 B)_
    - Interface MTU: 1500 _(offset 58, 2 B)_
    - Options: 0x52, (O) Opaque, (L) LLS Data block, (E) External Routing _(offset 60, 1 B)_
      - 0... .... = DN: Not set _(offset 60, 1 B)_
      - .1.. .... = (O) Opaque: Set _(offset 60, 1 B)_
      - ..0. .... = (DC) Demand Circuits: Not supported _(offset 60, 1 B)_
      - ...1 .... = (L) LLS Data block: Present _(offset 60, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 60, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 60, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 60, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 60, 1 B)_
    - DB Description: 0x07, (I) Init, (M) More, (MS) Master _(offset 61, 1 B)_
      - .... 0... = (R) OOBResync: Not set _(offset 61, 1 B)_
      - .... .1.. = (I) Init: Set _(offset 61, 1 B)_
      - .... ..1. = (M) More: Set _(offset 61, 1 B)_
      - .... ...1 = (MS) Master: Yes _(offset 61, 1 B)_
    - DD Sequence: 9615 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #4 OSPF DB Description (summary): R3 -> R4

T+41.075s (+41.075 s), frame 19, 218 bytes

A page of the table of contents: LSA headers only (type, ID, advertising router, sequence, age), so the neighbor can see what it is missing.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 204 _(offset 16, 2 B)_
  - Identification: 0x006d (109) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x5fa6 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 172 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x9a69 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 148 B)_
    - Interface MTU: 1500 _(offset 58, 2 B)_
    - Options: 0x52, (O) Opaque, (L) LLS Data block, (E) External Routing _(offset 60, 1 B)_
      - 0... .... = DN: Not set _(offset 60, 1 B)_
      - .1.. .... = (O) Opaque: Set _(offset 60, 1 B)_
      - ..0. .... = (DC) Demand Circuits: Not supported _(offset 60, 1 B)_
      - ...1 .... = (L) LLS Data block: Present _(offset 60, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 60, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 60, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 60, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 60, 1 B)_
    - DB Description: 0x02, (M) More _(offset 61, 1 B)_
      - .... 0... = (R) OOBResync: Not set _(offset 61, 1 B)_
      - .... .0.. = (I) Init: Not set _(offset 61, 1 B)_
      - .... ..1. = (M) More: Set _(offset 61, 1 B)_
      - .... ...0 = (MS) Master: No _(offset 61, 1 B)_
    - DD Sequence: 9615 _(offset 62, 4 B)_
  - LSA-type 1 (Router-LSA), len 36 _(offset 66, 20 B)_
    - .000 0000 0001 0010 = LS Age (seconds): 18 _(offset 66, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 66, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 68, 1 B)_
      - 0... .... = DN: Not set _(offset 68, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 68, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 68, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 68, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 68, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 68, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 68, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 68, 1 B)_
    - LS Type: Router-LSA (1) _(offset 69, 1 B)_
    - Link State ID: 198.18.1.3 _(offset 70, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 74, 4 B)_
    - Sequence Number: 0x80000006 _(offset 78, 4 B)_
    - Checksum: 0x2bb3 _(offset 82, 2 B)_
    - Length: 36 _(offset 84, 2 B)_
  - LSA-type 1 (Router-LSA), len 96 _(offset 86, 20 B)_
    - .000 0000 0110 1000 = LS Age (seconds): 104 _(offset 86, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 86, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 88, 1 B)_
      - 0... .... = DN: Not set _(offset 88, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 88, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 88, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 88, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 88, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 88, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 88, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 88, 1 B)_
    - LS Type: Router-LSA (1) _(offset 89, 1 B)_
    - Link State ID: 198.18.2.4 _(offset 90, 4 B)_
    - Advertising Router: 198.18.2.4 _(offset 94, 4 B)_
    - Sequence Number: 0x8000000a _(offset 98, 4 B)_
    - Checksum: 0x340f _(offset 102, 2 B)_
    - Length: 96 _(offset 104, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 106, 20 B)_
    - .000 0001 0001 1010 = LS Age (seconds): 282 _(offset 106, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 106, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 108, 1 B)_
      - 0... .... = DN: Not set _(offset 108, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 108, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 108, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 108, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 108, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 108, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 108, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 108, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 109, 1 B)_
    - Link State ID: 198.18.3.2 _(offset 110, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 114, 4 B)_
    - Sequence Number: 0x80000001 _(offset 118, 4 B)_
    - Checksum: 0x41dc _(offset 122, 2 B)_
    - Length: 28 _(offset 124, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 126, 20 B)_
    - .000 0001 0100 0010 = LS Age (seconds): 322 _(offset 126, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 126, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 128, 1 B)_
      - 0... .... = DN: Not set _(offset 128, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 128, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 128, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 128, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 128, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 128, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 128, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 128, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 129, 1 B)_
    - Link State ID: 198.18.1.3 _(offset 130, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 134, 4 B)_
    - Sequence Number: 0x80000001 _(offset 138, 4 B)_
    - Checksum: 0xae75 _(offset 142, 2 B)_
    - Length: 28 _(offset 144, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 146, 20 B)_
    - .000 0001 0001 1010 = LS Age (seconds): 282 _(offset 146, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 146, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 148, 1 B)_
      - 0... .... = DN: Not set _(offset 148, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 148, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 148, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 148, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 148, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 148, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 148, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 148, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 149, 1 B)_
    - Link State ID: 198.18.4.0 _(offset 150, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 154, 4 B)_
    - Sequence Number: 0x80000001 _(offset 158, 4 B)_
    - Checksum: 0xf016 _(offset 162, 2 B)_
    - Length: 28 _(offset 164, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 166, 20 B)_
    - .000 0001 0100 0010 = LS Age (seconds): 322 _(offset 166, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 166, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 168, 1 B)_
      - 0... .... = DN: Not set _(offset 168, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 168, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 168, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 168, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 168, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 168, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 168, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 168, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 169, 1 B)_
    - Link State ID: 198.18.5.0 _(offset 170, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 174, 4 B)_
    - Sequence Number: 0x80000001 _(offset 178, 4 B)_
    - Checksum: 0x13f2 _(offset 182, 2 B)_
    - Length: 28 _(offset 184, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 186, 20 B)_
    - .000 0001 0001 1010 = LS Age (seconds): 282 _(offset 186, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 186, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 188, 1 B)_
      - 0... .... = DN: Not set _(offset 188, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 188, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 188, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 188, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 188, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 188, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 188, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 188, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 189, 1 B)_
    - Link State ID: 198.18.6.0 _(offset 190, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 194, 4 B)_
    - Sequence Number: 0x80000001 _(offset 198, 4 B)_
    - Checksum: 0x2d28 _(offset 202, 2 B)_
    - Length: 28 _(offset 204, 2 B)_
  - OSPF LLS Data Block _(offset 206, 12 B)_
    - Checksum: 0xfff6 _(offset 206, 2 B)_
    - LLS Data Length: 12 bytes _(offset 208, 2 B)_
    - Extended options TLV _(offset 210, 8 B)_
      - TLV Type: 1 _(offset 210, 2 B)_
      - TLV Length: 4 _(offset 212, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 214, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 214, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 214, 4 B)_

#### #5 OSPF LS Request: R3 -> R4

T+41.078s (+41.078 s), frame 21, 82 bytes

I am missing these LSAs (or have older copies): send them. Type, Link State ID and advertising router for each.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 68 _(offset 16, 2 B)_
  - Identification: 0x006e (110) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x602d [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Request (3) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xb5a9 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - Link State Request _(offset 58, 12 B)_
    - LS Type: Router-LSA (1) _(offset 58, 4 B)_
    - Link State ID: 198.18.2.4 _(offset 62, 4 B)_
    - Advertising Router: 198.18.2.4 _(offset 66, 4 B)_
  - Link State Request _(offset 70, 12 B)_
    - LS Type: Network-LSA (2) _(offset 70, 4 B)_
    - Link State ID: 198.18.0.3 _(offset 74, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 78, 4 B)_

#### #6 OSPF DB Description (empty): R3 -> R4

T+41.078s (+41.078 s), frame 22, 78 bytes

The slave's acknowledgement of a DBD, or the last page (M bit clear).

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x006f (111) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x6030 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7a6a [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 8 B)_
    - Interface MTU: 1500 _(offset 58, 2 B)_
    - Options: 0x52, (O) Opaque, (L) LLS Data block, (E) External Routing _(offset 60, 1 B)_
      - 0... .... = DN: Not set _(offset 60, 1 B)_
      - .1.. .... = (O) Opaque: Set _(offset 60, 1 B)_
      - ..0. .... = (DC) Demand Circuits: Not supported _(offset 60, 1 B)_
      - ...1 .... = (L) LLS Data block: Present _(offset 60, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 60, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 60, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 60, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 60, 1 B)_
    - DB Description: 0x00 _(offset 61, 1 B)_
      - .... 0... = (R) OOBResync: Not set _(offset 61, 1 B)_
      - .... .0.. = (I) Init: Not set _(offset 61, 1 B)_
      - .... ..0. = (M) More: Not set _(offset 61, 1 B)_
      - .... ...0 = (MS) Master: No _(offset 61, 1 B)_
    - DD Sequence: 9616 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #7 OSPF LS Update (Network LSA): R4 -> R3

T+41.079s (+41.079 s), frame 23, 190 bytes

Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.3**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 176 _(offset 16, 2 B)_
  - Identification: 0x0070 (112) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x5fbf [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.3 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 156 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x14bc [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 132 B)_
    - Number of LSAs: 2 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 96 _(offset 62, 96 B)_
      - .000 0000 0000 1110 = LS Age (seconds): 14 _(offset 62, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 62, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 64, 1 B)_
        - 0... .... = DN: Not set _(offset 64, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 64, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 64, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 64, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 64, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 64, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 64, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 64, 1 B)_
      - LS Type: Router-LSA (1) _(offset 65, 1 B)_
      - Link State ID: 198.18.2.4 _(offset 66, 4 B)_
      - Advertising Router: 198.18.2.4 _(offset 70, 4 B)_
      - Sequence Number: 0x8000000c _(offset 74, 4 B)_
      - Checksum: 0xfa78 _(offset 78, 2 B)_
      - Length: 96 _(offset 80, 2 B)_
      - Flags: 0x00 _(offset 82, 1 B)_
        - 0... .... = (H) Host: No _(offset 82, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 82, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 82, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 82, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 82, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 82, 1 B)_
        - .... ...0 = (B) Area border router: No _(offset 82, 1 B)_
      - Number of Links: 6 _(offset 84, 2 B)_
      - Type: Stub     ID: 198.18.2.4         Data: 255.255.255.255 Metric: 1 _(offset 86, 12 B)_
        - Link ID: 198.18.2.4 - IP network/subnet number _(offset 86, 4 B)_
        - Link Data: 255.255.255.255 _(offset 90, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 1 _(offset 96, 2 B)_
      - Type: Stub     ID: 198.18.7.0      Data: 255.255.255.0   Metric: 1 _(offset 98, 12 B)_
        - Link ID: 198.18.7.0 - IP network/subnet number _(offset 98, 4 B)_
        - Link Data: 255.255.255.0 _(offset 102, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 106, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 107, 1 B)_
        - 0 Metric: 1 _(offset 108, 2 B)_
      - Type: Stub     ID: 198.18.8.0      Data: 255.255.255.0   Metric: 1 _(offset 110, 12 B)_
        - Link ID: 198.18.8.0 - IP network/subnet number _(offset 110, 4 B)_
        - Link Data: 255.255.255.0 _(offset 114, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 118, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 119, 1 B)_
        - 0 Metric: 1 _(offset 120, 2 B)_
      - Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1 _(offset 122, 12 B)_
        - Link ID: 198.18.9.0 - IP network/subnet number _(offset 122, 4 B)_
        - Link Data: 255.255.255.0 _(offset 126, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 130, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 131, 1 B)_
        - 0 Metric: 1 _(offset 132, 2 B)_
      - Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1 _(offset 134, 12 B)_
        - Link ID: 198.18.10.0 - IP network/subnet number _(offset 134, 4 B)_
        - Link Data: 255.255.255.0 _(offset 138, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 142, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 143, 1 B)_
        - 0 Metric: 1 _(offset 144, 2 B)_
      - Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10 _(offset 146, 12 B)_
        - Link ID: 198.18.0.0 - IP network/subnet number _(offset 146, 4 B)_
        - Link Data: 255.255.255.0 _(offset 150, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 154, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 155, 1 B)_
        - 0 Metric: 10 _(offset 156, 2 B)_
    - LSA-type 2 (Network-LSA), len 32 _(offset 158, 32 B)_
      - .000 0000 0110 1011 = LS Age (seconds): 107 _(offset 158, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 158, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 160, 1 B)_
        - 0... .... = DN: Not set _(offset 160, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 160, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 160, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 160, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 160, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 160, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 160, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 160, 1 B)_
      - LS Type: Network-LSA (2) _(offset 161, 1 B)_
      - Link State ID: 198.18.0.3 _(offset 162, 4 B)_
      - Advertising Router: 198.18.1.3 _(offset 166, 4 B)_
      - Sequence Number: 0x80000002 _(offset 170, 4 B)_
      - Checksum: 0x5a87 _(offset 174, 2 B)_
      - Length: 32 _(offset 176, 2 B)_
      - Netmask: 255.255.255.0 _(offset 178, 4 B)_
      - Attached Router: 198.18.1.3 _(offset 182, 4 B)_
      - Attached Router: 198.18.2.4 _(offset 186, 4 B)_

#### #8 OSPF LS Update: R3 -> R4

T+41.080s (+41.080 s), frame 25, 98 bytes

Carries full LSAs. The only message that actually changes a database.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 84 _(offset 16, 2 B)_
  - Identification: 0x0070 (112) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x601b [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 64 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xeea9 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 40 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 36 _(offset 62, 36 B)_
      - .000 0000 0001 0011 = LS Age (seconds): 19 _(offset 62, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 62, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 64, 1 B)_
        - 0... .... = DN: Not set _(offset 64, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 64, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 64, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 64, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 64, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 64, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 64, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 64, 1 B)_
      - LS Type: Router-LSA (1) _(offset 65, 1 B)_
      - Link State ID: 198.18.1.3 _(offset 66, 4 B)_
      - Advertising Router: 198.18.1.3 _(offset 70, 4 B)_
      - Sequence Number: 0x80000006 _(offset 74, 4 B)_
      - Checksum: 0x2bb3 _(offset 78, 2 B)_
      - Length: 36 _(offset 80, 2 B)_
      - Flags: 0x01, (B) Area border router _(offset 82, 1 B)_
        - 0... .... = (H) Host: No _(offset 82, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 82, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 82, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 82, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 82, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 82, 1 B)_
        - .... ...1 = (B) Area border router: Yes _(offset 82, 1 B)_
      - Number of Links: 1 _(offset 84, 2 B)_
      - Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10 _(offset 86, 12 B)_
        - Link ID: 198.18.0.0 - IP network/subnet number _(offset 86, 4 B)_
        - Link Data: 255.255.255.0 _(offset 90, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 10 _(offset 96, 2 B)_

#### #9 OSPF LS Acknowledge: R3 -> 224.0.0.5

T+43.581s (+43.581 s), frame 31, 138 bytes

LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 124 _(offset 16, 2 B)_
  - Identification: 0x0075 (117) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xabec [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 104 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x5c41 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 1 (Router-LSA), len 96 _(offset 58, 20 B)_
    - .000 0000 0000 1110 = LS Age (seconds): 14 _(offset 58, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 58, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 60, 1 B)_
      - 0... .... = DN: Not set _(offset 60, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 60, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 60, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 60, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 60, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 60, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 60, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 60, 1 B)_
    - LS Type: Router-LSA (1) _(offset 61, 1 B)_
    - Link State ID: 198.18.2.4 _(offset 62, 4 B)_
    - Advertising Router: 198.18.2.4 _(offset 66, 4 B)_
    - Sequence Number: 0x8000000c _(offset 70, 4 B)_
    - Checksum: 0xfa78 _(offset 74, 2 B)_
    - Length: 96 _(offset 76, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 78, 20 B)_
    - .000 0000 0110 1011 = LS Age (seconds): 107 _(offset 78, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 78, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 80, 1 B)_
      - 0... .... = DN: Not set _(offset 80, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 80, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 80, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 80, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 80, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 80, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 80, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 80, 1 B)_
    - LS Type: Network-LSA (2) _(offset 81, 1 B)_
    - Link State ID: 198.18.0.3 _(offset 82, 4 B)_
    - Advertising Router: 198.18.1.3 _(offset 86, 4 B)_
    - Sequence Number: 0x80000002 _(offset 90, 4 B)_
    - Checksum: 0x5a87 _(offset 94, 2 B)_
    - Length: 32 _(offset 96, 2 B)_
  - LSA-type 1 (Router-LSA), len 96 _(offset 98, 20 B)_
    - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 98, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 98, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 100, 1 B)_
      - 0... .... = DN: Not set _(offset 100, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 100, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 100, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 100, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 100, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 100, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 100, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 100, 1 B)_
    - LS Type: Router-LSA (1) _(offset 101, 1 B)_
    - Link State ID: 198.18.2.4 _(offset 102, 4 B)_
    - Advertising Router: 198.18.2.4 _(offset 106, 4 B)_
    - Sequence Number: 0x8000000d _(offset 110, 4 B)_
    - Checksum: 0x2e12 _(offset 114, 2 B)_
    - Length: 96 _(offset 116, 2 B)_
  - LSA-type 1 (Router-LSA), len 96 _(offset 118, 20 B)_
    - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 118, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 118, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 120, 1 B)_
      - 0... .... = DN: Not set _(offset 120, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 120, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 120, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 120, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 120, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 120, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 120, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 120, 1 B)_
    - LS Type: Router-LSA (1) _(offset 121, 1 B)_
    - Link State ID: 198.18.2.4 _(offset 122, 4 B)_
    - Advertising Router: 198.18.2.4 _(offset 126, 4 B)_
    - Sequence Number: 0x8000000e _(offset 130, 4 B)_
    - Checksum: 0x2c13 _(offset 134, 2 B)_
    - Length: 96 _(offset 136, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 31 OSPF packet(s): 16 Hello, 6 LS Update, 5 DB Description, 2 LS Request, 2 LS Acknowledge.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R3 (198.18.1.3) | T+4.26 | T+79.64 | 10 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.3 / 198.18.0.4 | 198.18.2.4 |
| R4 (198.18.2.4) | T+41.07 | T+41.07 | 1 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | none |
| R4 (198.18.2.4) | T+41.07 | T+78.53 | 5 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.3 / 198.18.0.4 | 198.18.1.3 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+41.08 | R4 (198.18.2.4) | Router 198.18.2.4 | 198.18.2.4 | 0x8000000c | 14 | newer copy, replaces the old one; links: stub 198.18.2.4, stub 198.18.7.0, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.0.0 | 23 |
| T+41.08 | R4 (198.18.2.4) | Network 198.18.0.3/255.255.255.0 | 198.18.1.3 | 0x80000002 | 107 | newer copy, replaces the old one | 23 |
| T+41.08 | R3 (198.18.1.3) | Router 198.18.1.3 | 198.18.1.3 | 0x80000006 | 19 | newer copy, replaces the old one; links: stub 198.18.0.0 | 25 |
| T+41.12 | R4 (198.18.2.4) | Router 198.18.2.4 | 198.18.2.4 | 0x8000000d | 1 | newer copy, replaces the old one; links: stub 198.18.2.4, stub 198.18.7.0, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, transit 198.18.0.3 | 26 |
| T+41.13 | R3 (198.18.1.3) | Router 198.18.1.3 | 198.18.1.3 | 0x80000007 | 1 | newer copy, replaces the old one; links: transit 198.18.0.3 | 27 |
| T+41.16 | R3 (198.18.1.3) | Network 198.18.0.3/255.255.255.0 | 198.18.1.3 | 0x80000003 | 1 | newer copy, replaces the old one | 28 |
| T+41.56 | R4 (198.18.2.4) | Router 198.18.2.4 | 198.18.2.4 | 0x8000000e | 1 | newer copy, replaces the old one; links: stub 198.18.2.4, stub 198.18.7.0, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, transit 198.18.0.3 | 30 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+4.257s | 4.26 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 2 |
| T+13.408s | 13.41 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 5 |
| T+22.523s | 22.52 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 44 | 8 |
| T+31.819s | 31.82 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 44 | 11 |
| T+41.071s | 41.07 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 0.0.0.0 | 44 | 14 |
| T+41.073s | 41.07 | R3 (198.18.1.3) -> 198.18.0.4 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 15 |
| T+41.074s | 41.07 | R4 (198.18.2.4) -> 198.18.0.3 | DB Description: DD seq 9615 I M MS | 32 | 16 |
| T+41.074s | 41.07 | R4 (198.18.2.4) -> 198.18.0.3 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 17 |
| T+41.075s | 41.08 | R3 (198.18.1.3) -> 198.18.0.4 | DB Description: DD seq 9866 I M MS | 32 | 18 |
| T+41.075s | 41.08 | R3 (198.18.1.3) -> 198.18.0.4 | DB Description: DD seq 9615 M | 172 | 19 |
| T+41.077s | 41.08 | R4 (198.18.2.4) -> 198.18.0.3 | DB Description: DD seq 9616 MS | 92 | 20 |
| T+41.078s | 41.08 | R3 (198.18.1.3) -> 198.18.0.4 | LS Request: 2 request(s) | 48 | 21 |
| T+41.078s | 41.08 | R3 (198.18.1.3) -> 198.18.0.4 | DB Description: DD seq 9616 | 32 | 22 |
| T+41.079s | 41.08 | R4 (198.18.2.4) -> 198.18.0.3 | LS Update: 2 LSA(s) | 156 | 23 |
| T+41.079s | 41.08 | R4 (198.18.2.4) -> 198.18.0.3 | LS Request: 1 request(s) | 36 | 24 |
| T+41.080s | 41.08 | R3 (198.18.1.3) -> 198.18.0.4 | LS Update: 1 LSA(s) | 64 | 25 |
| T+41.124s | 41.12 | R4 (198.18.2.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 124 | 26 |
| T+41.125s | 41.13 | R3 (198.18.1.3) -> 224.0.0.5 | LS Update: 1 LSA(s) | 64 | 27 |
| T+41.158s | 41.16 | R3 (198.18.1.3) -> 224.0.0.5 | LS Update: 1 LSA(s) | 60 | 28 |
| T+41.504s | 41.50 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 29 |
| T+41.558s | 41.56 | R4 (198.18.2.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 124 | 30 |
| T+43.581s | 43.58 | R3 (198.18.1.3) -> 224.0.0.5 | LS Acknowledge: 4 LSA(s) | 104 | 31 |
| T+43.582s | 43.58 | R4 (198.18.2.4) -> 224.0.0.5 | LS Acknowledge: 3 LSA(s) | 84 | 32 |
| T+50.136s | 50.14 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 37 |
| T+51.379s | 51.38 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 38 |
| T+59.382s | 59.38 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 40 |
| T+60.546s | 60.55 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 42 |
| T+68.591s | 68.59 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 44 |
| T+69.694s | 69.69 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 45 |
| T+78.529s | 78.53 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 48 |
| T+79.636s | 79.64 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 49 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 0.05 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 2 | name-01, name-02 |

### Traffic patterns

3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 249 bps, 65% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 2.3 KB | 65.1% | 249 bps | 2.3 KB / 0 B |
| 198.18.0.4 | OSPF | Other IP | 1 | 1 | 1.2 KB | 34.9% | 10 kbps | 668 B / 590 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.3: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 12 | 1.3 KB | 75.4 s | 143 bps | ip.addr==198.18.0.3 && ip.addr==224.0.0.5 |
| 198.18.0.3: | 198.18.0.4 | OSPF | Other IP | 11 | 1.2 KB | 0.0 s | 0 bps | ip.addr==198.18.0.3 && ip.addr==198.18.0.4 |
| 198.18.0.4: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 8 | 1000 B | 37.5 s | 214 bps | ip.addr==198.18.0.4 && ip.addr==224.0.0.5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R3 | Ethernet0/0 | 02:00:5e:00:00:02 |
| - | CDP | R4 | Ethernet0/0 | 02:00:5e:00:00:01 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-71524c1d",
 "kind": "pcap",
 "focus": {
  "src": [],
  "dst": [],
  "ports": [],
  "question": "Break down the individual OSPF messages (hellos, DB descriptions, LS requests, LS updates, LS acks) and the LSAs they carry. Show what we can see in each packet.",
  "intents": [
   "breakdown",
   "ospf",
   "link"
  ],
  "auto": false,
  "protos": [
   "ospf"
  ],
  "when": "",
  "when_t": null,
  "display_filter": ""
 },
 "overview": {
  "packets": 50,
  "duration_s": 80.001,
  "bytes": 5442.0,
  "bytes_h": "5.3 KB",
  "start": "",
  "avg_pps": 0.6,
  "focus_packets": 50,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "info",
   "category": "breakdown",
   "title": "9 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.1), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update (Network LSA), OSPF LS Update, OSPF LS Acknowledge.",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Adjacency built at T+41.07: database exchange in 484 ms",
   "detail": "Exchange from T+41.074 to T+41.558 (484 ms): 6 LS Update, 5 DB Description, 2 LS Request. Master/slave: R4 (198.18.2.4) is master (higher router ID wins the MS bit), R3 (198.18.1.3) adopts its DD sequence 9615. MTU in the DBDs: 1500.",
   "evidence": "ospf.msg >= 2",
   "frames": [
    16,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "3 conversation(s) across 2 service(s)",
   "detail": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 249 bps, 65% of bytes. Traffic by pattern: control plane / multicast hellos 65%, other IP 35%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R3 sends a hello every 9.2 s",
   "detail": "10 hellos, median gap 9.17 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.3",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R4 sends a hello every 9.2 s",
   "detail": "6 hellos, median gap 9.21 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.4",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "50 frames over 80.0 s (5.3 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      1.33,
      2.67,
      4.0,
      5.33,
      6.67,
      8.0,
      9.33,
      10.67,
      12.0,
      13.33,
      14.67,
      16.0,
      17.33,
      18.67,
      20.0,
      21.33,
      22.67,
      24.0,
      25.33,
      26.67,
      28.0,
      29.33,
      30.67,
      32.0,
      33.33,
      34.67,
      36.0,
      37.33,
      38.67,
      40.0,
      41.33,
      42.67,
      44.0,
      45.33,
      46.67,
      48.0,
      49.33,
      50.67,
      52.0,
      53.33,
      54.67,
      56.0,
      57.33,
      58.67,
      60.0,
      61.33,
      62.67,
      64.0,
      65.33,
      66.67,
      68.0,
      69.33,
      70.67,
      72.0,
      73.33,
      74.67,
      76.0,
      77.33,
      78.67
     ],
     "all": [
      1,
      0,
      0,
      1,
      1,
      0,
      0,
      1,
      0,
      0,
      1,
      1,
      0,
      0,
      1,
      0,
      1,
      0,
      0,
      1,
      0,
      0,
      1,
      1,
      0,
      0,
      1,
      0,
      0,
      0,
      16,
      2,
      2,
      1,
      2,
      0,
      0,
      2,
      1,
      0,
      0,
      1,
      0,
      0,
      2,
      1,
      0,
      0,
      0,
      1,
      0,
      1,
      2,
      0,
      0,
      0,
      1,
      0,
      1,
      2
     ],
     "focus": [],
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
     "bin_s": 1.333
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
       "OSPF",
       31,
       "62.0%"
      ],
      [
       "LOOP",
       17,
       "34.0%"
      ],
      [
       "CDP",
       2,
       "4.0%"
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
       "198.18.0.3 <-> 224.0.0.5",
       12,
       "1.3 KB"
      ],
      [
       "198.18.0.3 <-> 198.18.0.4",
       11,
       "1.2 KB"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       9,
       "540 B"
      ],
      [
       "198.18.0.4 <-> 224.0.0.5",
       8,
       "1000 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       8,
       "480 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01",
       1,
       "408 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02",
       1,
       "408 B"
      ]
     ]
    }
   ]
  },
  "breakdown": {
   "summary": "9 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.",
   "data": {
    "cards": [
     {
      "n": 1,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 4.257,
      "clock": "T+4.257s",
      "from": "R3",
      "to": "224.0.0.5",
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "frame": 2,
      "link": "",
      "len": 114,
      "summary": "Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 01:00:5e:00:00:05",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:02",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.3, Dst: 224.0.0.5",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 100",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0062 (98)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0xac17 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.3",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 224.0.0.5",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 80,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: Hello Packet (1)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 48",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.3",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x8684 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "ospf.hello",
          "text": "OSPF Hello Packet",
          "pos": 58,
          "size": 24,
          "children": [
           {
            "name": "ospf.hello.network_mask",
            "text": "Network Mask: 255.255.255.0",
            "pos": 58,
            "size": 4
           },
           {
            "name": "ospf.hello.hello_interval",
            "text": "Hello Interval [sec]: 10",
            "pos": 62,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x12, (L) LLS Data block, (E) External Routing",
            "pos": 64,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..0. .... = (DC) Demand Circuits: Not supported",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...1 .... = (L) LLS Data block: Present",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 64,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.hello.router_priority",
            "text": "Router Priority: 1",
            "pos": 65,
            "size": 1
           },
           {
            "name": "ospf.hello.router_dead_interval",
            "text": "Router Dead Interval [sec]: 40",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.hello.designated_router",
            "text": "Designated Router: 198.18.0.3",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.hello.backup_designated_router",
            "text": "Backup Designated Router: 198.18.0.4",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.hello.active_neighbor",
            "text": "Active Neighbor: 198.18.2.4",
            "pos": 78,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 82,
          "size": 32,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0x7fc6",
            "pos": 82,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 32 bytes",
            "pos": 84,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 86,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 86,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 88,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 90,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 90,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 90,
                "size": 4
               }
              ]
             }
            ]
           },
           {
            "name": "",
            "text": "Local Interface ID",
            "pos": 94,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 18",
              "pos": 94,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 96,
              "size": 2
             },
             {
              "name": "ospf.v3.lls.ll_id",
              "text": "Local Interface ID: 00000002",
              "pos": 98,
              "size": 4
             }
            ]
           },
           {
            "name": "",
            "text": "Unknown LLS TLV",
            "pos": 102,
            "size": 12,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 32768",
              "pos": 102,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 8",
              "pos": 104,
              "size": 2
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 2,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 41.071,
      "clock": "T+41.071s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 14,
      "link": "",
      "len": 110,
      "summary": "Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 01:00:5e:00:00:05",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:01",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.4, Dst: 224.0.0.5",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 96",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x006b (107)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0xac11 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.4",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 224.0.0.5",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 76,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: Hello Packet (1)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 44",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.2.4",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xe495 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "ospf.hello",
          "text": "OSPF Hello Packet",
          "pos": 58,
          "size": 20,
          "children": [
           {
            "name": "ospf.hello.network_mask",
            "text": "Network Mask: 255.255.255.0",
            "pos": 58,
            "size": 4
           },
           {
            "name": "ospf.hello.hello_interval",
            "text": "Hello Interval [sec]: 10",
            "pos": 62,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x12, (L) LLS Data block, (E) External Routing",
            "pos": 64,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..0. .... = (DC) Demand Circuits: Not supported",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...1 .... = (L) LLS Data block: Present",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 64,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 64,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.hello.router_priority",
            "text": "Router Priority: 1",
            "pos": 65,
            "size": 1
           },
           {
            "name": "ospf.hello.router_dead_interval",
            "text": "Router Dead Interval [sec]: 40",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.hello.designated_router",
            "text": "Designated Router: 0.0.0.0",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.hello.backup_designated_router",
            "text": "Backup Designated Router: 0.0.0.0",
            "pos": 74,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 78,
          "size": 32,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0x7fc6",
            "pos": 78,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 32 bytes",
            "pos": 80,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 82,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 82,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 84,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 86,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 86,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 86,
                "size": 4
               }
              ]
             }
            ]
           },
           {
            "name": "",
            "text": "Local Interface ID",
            "pos": 90,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 18",
              "pos": 90,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 92,
              "size": 2
             },
             {
              "name": "ospf.v3.lls.ll_id",
              "text": "Local Interface ID: 00000002",
              "pos": 94,
              "size": 4
             }
            ]
           },
           {
            "name": "",
            "text": "Unknown LLS TLV",
            "pos": 98,
            "size": 12,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 32768",
              "pos": 98,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 8",
              "pos": 100,
              "size": 2
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 3,
      "kind": "OSPF DB Description (I/M/MS: start)",
      "t": 41.074,
      "clock": "T+41.074s",
      "from": "R4",
      "to": "R3",
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "frame": 16,
      "link": "",
      "len": 78,
      "summary": "Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 02:00:5e:00:00:02",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:01",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.3",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 64",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x006d (109)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0x6032 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.4",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.3",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 44,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: DB Description (2)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 32",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.2.4",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x7862 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF DB Description",
          "pos": 58,
          "size": 8,
          "children": [
           {
            "name": "ospf.db.interface_mtu",
            "text": "Interface MTU: 1500",
            "pos": 58,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x52, (O) Opaque, (L) LLS Data block, (E) External Routing",
            "pos": 60,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".1.. .... = (O) Opaque: Set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..0. .... = (DC) Demand Circuits: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...1 .... = (L) LLS Data block: Present",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 60,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.dbd",
            "text": "DB Description: 0x07, (I) Init, (M) More, (MS) Master",
            "pos": 61,
            "size": 1,
            "children": [
             {
              "name": "ospf.dbd.r",
              "text": ".... 0... = (R) OOBResync: Not set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.i",
              "text": ".... .1.. = (I) Init: Set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.m",
              "text": ".... ..1. = (M) More: Set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.ms",
              "text": ".... ...1 = (MS) Master: Yes",
              "pos": 61,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.db.dd_sequence",
            "text": "DD Sequence: 9615",
            "pos": 62,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 66,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 66,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 68,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 70,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 70,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 72,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 74,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 74,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 74,
                "size": 4
               }
              ]
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 4,
      "kind": "OSPF DB Description (summary)",
      "t": 41.075,
      "clock": "T+41.075s",
      "from": "R3",
      "to": "R4",
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "frame": 19,
      "link": "",
      "len": 218,
      "summary": "A page of the table of contents: LSA headers only (type, ID, advertising router, sequence, age), so the neighbor can see what it is missing.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 02:00:5e:00:00:01",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:02",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 204",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x006d (109)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0x5fa6 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.3",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.4",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 184,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: DB Description (2)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 172",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.3",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x9a69 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF DB Description",
          "pos": 58,
          "size": 148,
          "children": [
           {
            "name": "ospf.db.interface_mtu",
            "text": "Interface MTU: 1500",
            "pos": 58,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x52, (O) Opaque, (L) LLS Data block, (E) External Routing",
            "pos": 60,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".1.. .... = (O) Opaque: Set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..0. .... = (DC) Demand Circuits: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...1 .... = (L) LLS Data block: Present",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 60,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.dbd",
            "text": "DB Description: 0x02, (M) More",
            "pos": 61,
            "size": 1,
            "children": [
             {
              "name": "ospf.dbd.r",
              "text": ".... 0... = (R) OOBResync: Not set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.i",
              "text": ".... .0.. = (I) Init: Not set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.m",
              "text": ".... ..1. = (M) More: Set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.ms",
              "text": ".... ...0 = (MS) Master: No",
              "pos": 61,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.db.dd_sequence",
            "text": "DD Sequence: 9615",
            "pos": 62,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 36",
          "pos": 66,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0001 0010 = LS Age (seconds): 18",
            "pos": 66,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 66,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 68,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 68,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 68,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 69,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.1.3",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 78,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x2bb3",
            "pos": 82,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 36",
            "pos": 84,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 96",
          "pos": 86,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0110 1000 = LS Age (seconds): 104",
            "pos": 86,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 86,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 88,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 88,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 88,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 89,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.2.4",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.4",
            "pos": 94,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000a",
            "pos": 98,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x340f",
            "pos": 102,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 96",
            "pos": 104,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 106,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0001 1010 = LS Age (seconds): 282",
            "pos": 106,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 106,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 108,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 108,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 108,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 109,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.3.2",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 114,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 118,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x41dc",
            "pos": 122,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 124,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 126,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0100 0010 = LS Age (seconds): 322",
            "pos": 126,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 126,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 128,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 128,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 128,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 129,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.1.3",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 134,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 138,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xae75",
            "pos": 142,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 144,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 146,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0001 1010 = LS Age (seconds): 282",
            "pos": 146,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 146,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 148,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 148,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 148,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 149,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.4.0",
            "pos": 150,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 154,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 158,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xf016",
            "pos": 162,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 164,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 166,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0100 0010 = LS Age (seconds): 322",
            "pos": 166,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 166,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 168,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 168,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 168,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 169,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.5.0",
            "pos": 170,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 174,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 178,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x13f2",
            "pos": 182,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 184,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 186,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0001 1010 = LS Age (seconds): 282",
            "pos": 186,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 186,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 188,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 188,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 188,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 189,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.6.0",
            "pos": 190,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 194,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 198,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x2d28",
            "pos": 202,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 204,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 206,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 206,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 208,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 210,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 210,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 212,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 214,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 214,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 214,
                "size": 4
               }
              ]
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 5,
      "kind": "OSPF LS Request",
      "t": 41.078,
      "clock": "T+41.078s",
      "from": "R3",
      "to": "R4",
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "frame": 21,
      "link": "",
      "len": 82,
      "summary": "I am missing these LSAs (or have older copies): send them. Type, Link State ID and advertising router for each.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 02:00:5e:00:00:01",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:02",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 68",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x006e (110)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0x602d [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.3",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.4",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 48,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: LS Request (3)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 48",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.3",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xb5a9 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 58,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 58,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.2.4",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.4",
            "pos": 66,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 70,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Network-LSA (2)",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.0.3",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 78,
            "size": 4
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 6,
      "kind": "OSPF DB Description (empty)",
      "t": 41.078,
      "clock": "T+41.078s",
      "from": "R3",
      "to": "R4",
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "frame": 22,
      "link": "",
      "len": 78,
      "summary": "The slave's acknowledgement of a DBD, or the last page (M bit clear).",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 02:00:5e:00:00:01",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:02",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 64",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x006f (111)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0x6030 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.3",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.4",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 44,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: DB Description (2)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 32",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.3",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x7a6a [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF DB Description",
          "pos": 58,
          "size": 8,
          "children": [
           {
            "name": "ospf.db.interface_mtu",
            "text": "Interface MTU: 1500",
            "pos": 58,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x52, (O) Opaque, (L) LLS Data block, (E) External Routing",
            "pos": 60,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".1.. .... = (O) Opaque: Set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..0. .... = (DC) Demand Circuits: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...1 .... = (L) LLS Data block: Present",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 60,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.dbd",
            "text": "DB Description: 0x00",
            "pos": 61,
            "size": 1,
            "children": [
             {
              "name": "ospf.dbd.r",
              "text": ".... 0... = (R) OOBResync: Not set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.i",
              "text": ".... .0.. = (I) Init: Not set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.m",
              "text": ".... ..0. = (M) More: Not set",
              "pos": 61,
              "size": 1
             },
             {
              "name": "ospf.dbd.ms",
              "text": ".... ...0 = (MS) Master: No",
              "pos": 61,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.db.dd_sequence",
            "text": "DD Sequence: 9616",
            "pos": 62,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 66,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 66,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 68,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 70,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 70,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 72,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 74,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 74,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 74,
                "size": 4
               }
              ]
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 7,
      "kind": "OSPF LS Update (Network LSA)",
      "t": 41.079,
      "clock": "T+41.079s",
      "from": "R4",
      "to": "R3",
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "frame": 23,
      "link": "",
      "len": 190,
      "summary": "Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 02:00:5e:00:00:02",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:01",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.3",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 176",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0070 (112)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0x5fbf [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.4",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.3",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 156,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: LS Update (4)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 156",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.2.4",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x14bc [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "LS Update Packet",
          "pos": 58,
          "size": 132,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 2",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 96",
            "pos": 62,
            "size": 96,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 1110 = LS Age (seconds): 14",
              "pos": 62,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 62,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 64,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 64,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Router-LSA (1)",
              "pos": 65,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.2.4",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.4",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x8000000c",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xfa78",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 96",
              "pos": 80,
              "size": 2
             },
             {
              "name": "ospf.v2.router.lsa.flags",
              "text": "Flags: 0x00",
              "pos": 82,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.router.lsa.flags.h",
                "text": "0... .... = (H) Host: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.s",
                "text": "..0. .... = (S) Shortcut-capable ABR: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.n",
                "text": "...0 .... = (N) NSSA translation: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.w",
                "text": ".... 0... = (W) Wild-card multicast receiver: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.v",
                "text": ".... .0.. = (V) Virtual link endpoint: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.e",
                "text": ".... ..0. = (E) AS boundary router: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.b",
                "text": ".... ...0 = (B) Area border router: No",
                "pos": 82,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa.number_of_links",
              "text": "Number of Links: 6",
              "pos": 84,
              "size": 2
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.2.4         Data: 255.255.255.255 Metric: 1",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.2.4 - IP network/subnet number",
                "pos": 86,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.255",
                "pos": 90,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 94,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 95,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 1",
                "pos": 96,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.7.0      Data: 255.255.255.0   Metric: 1",
              "pos": 98,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.7.0 - IP network/subnet number",
                "pos": 98,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 102,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 106,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 107,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 1",
                "pos": 108,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.8.0      Data: 255.255.255.0   Metric: 1",
              "pos": 110,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.8.0 - IP network/subnet number",
                "pos": 110,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 114,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 119,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 1",
                "pos": 120,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1",
              "pos": 122,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.9.0 - IP network/subnet number",
                "pos": 122,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 126,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 130,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 131,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 1",
                "pos": 132,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1",
              "pos": 134,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.10.0 - IP network/subnet number",
                "pos": 134,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 138,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 142,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 143,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 1",
                "pos": 144,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10",
              "pos": 146,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.0 - IP network/subnet number",
                "pos": 146,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 150,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 154,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 155,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 10",
                "pos": 156,
                "size": 2
               }
              ]
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 2 (Network-LSA), len 32",
            "pos": 158,
            "size": 32,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0110 1011 = LS Age (seconds): 107",
              "pos": 158,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 158,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 160,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 160,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 160,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Network-LSA (2)",
              "pos": 161,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.0.3",
              "pos": 162,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.1.3",
              "pos": 166,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000002",
              "pos": 170,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x5a87",
              "pos": 174,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 32",
              "pos": 176,
              "size": 2
             },
             {
              "name": "ospf.lsa.network.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 178,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.1.3",
              "pos": 182,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.2.4",
              "pos": 186,
              "size": 4
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 8,
      "kind": "OSPF LS Update",
      "t": 41.08,
      "clock": "T+41.080s",
      "from": "R3",
      "to": "R4",
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "frame": 25,
      "link": "",
      "len": 98,
      "summary": "Carries full LSAs. The only message that actually changes a database.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 02:00:5e:00:00:01",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:02",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.3, Dst: 198.18.0.4",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 84",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0070 (112)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0x601b [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.3",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.4",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 64,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: LS Update (4)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 64",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.3",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xeea9 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "LS Update Packet",
          "pos": 58,
          "size": 40,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 1",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 36",
            "pos": 62,
            "size": 36,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0001 0011 = LS Age (seconds): 19",
              "pos": 62,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 62,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 64,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 64,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 64,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Router-LSA (1)",
              "pos": 65,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.1.3",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.1.3",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000006",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x2bb3",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 36",
              "pos": 80,
              "size": 2
             },
             {
              "name": "ospf.v2.router.lsa.flags",
              "text": "Flags: 0x01, (B) Area border router",
              "pos": 82,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.router.lsa.flags.h",
                "text": "0... .... = (H) Host: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.s",
                "text": "..0. .... = (S) Shortcut-capable ABR: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.n",
                "text": "...0 .... = (N) NSSA translation: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.w",
                "text": ".... 0... = (W) Wild-card multicast receiver: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.v",
                "text": ".... .0.. = (V) Virtual link endpoint: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.e",
                "text": ".... ..0. = (E) AS boundary router: No",
                "pos": 82,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.b",
                "text": ".... ...1 = (B) Area border router: Yes",
                "pos": 82,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa.number_of_links",
              "text": "Number of Links: 1",
              "pos": 84,
              "size": 2
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.0 - IP network/subnet number",
                "pos": 86,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 90,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 94,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 95,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 10",
                "pos": 96,
                "size": 2
               }
              ]
             }
            ]
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     },
     {
      "n": 9,
      "kind": "OSPF LS Acknowledge",
      "t": 43.581,
      "clock": "T+43.581s",
      "from": "R3",
      "to": "224.0.0.5",
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "frame": 31,
      "link": "",
      "len": 138,
      "summary": "LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.",
      "layers": [
       {
        "proto": "eth",
        "title": "Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05",
        "pos": 0,
        "size": 14,
        "note": "Layer 2 frame. Only matters on this one wire: the next hop rewrites both MAC addresses.",
        "fields": [
         {
          "name": "eth.dst",
          "text": "Destination: 01:00:5e:00:00:05",
          "pos": 0,
          "size": 6,
          "note": "Who on this wire should take the frame."
         },
         {
          "name": "eth.src",
          "text": "Source: 02:00:5e:00:00:02",
          "pos": 6,
          "size": 6,
          "note": "Which interface put it on the wire."
         },
         {
          "name": "eth.type",
          "text": "Type: IPv4 (0x0800)",
          "pos": 12,
          "size": 2,
          "note": "What comes next: 0x0800 IPv4, 0x86dd IPv6, 0x8100 VLAN tag, 0x0806 ARP."
         }
        ]
       },
       {
        "proto": "ip",
        "title": "Internet Protocol Version 4, Src: 198.18.0.3, Dst: 224.0.0.5",
        "pos": 14,
        "size": 20,
        "note": "Layer 3 header. Source and destination stay the same end to end (unless NAT rewrites them); TTL drops by one per router.",
        "fields": [
         {
          "name": "ip.version",
          "text": "0100 .... = Version: 4",
          "pos": 14,
          "size": 1,
          "note": "4 = IPv4."
         },
         {
          "name": "ip.hdr_len",
          "text": ".... 0101 = Header Length: 20 bytes (5)",
          "pos": 14,
          "size": 1,
          "note": "Header length. 20 bytes means no IP options."
         },
         {
          "name": "ip.dsfield",
          "text": "Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT)",
          "pos": 15,
          "size": 1,
          "note": "DSCP + ECN. Routers mark control traffic like BGP CS6 (DSCP 48, byte 0xc0) so QoS keeps it alive under load.",
          "children": [
           {
            "name": "ip.dsfield.dscp",
            "text": "1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48)",
            "pos": 15,
            "size": 1,
            "note": "DSCP class. 48 = CS6, the class for routing protocols."
           },
           {
            "name": "ip.dsfield.ecn",
            "text": ".... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)",
            "pos": 15,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.len",
          "text": "Total Length: 124",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0075 (117)",
          "pos": 18,
          "size": 2,
          "note": "Identification. Unique per packet from a sender; also how you match the same packet in two captures."
         },
         {
          "name": "ip.flags",
          "text": "000. .... = Flags: 0x0",
          "pos": 20,
          "size": 1,
          "note": "Fragmentation flags. DF set = routers must not fragment it.",
          "children": [
           {
            "name": "ip.flags.rb",
            "text": "0... .... = Reserved bit: Not set",
            "pos": 20,
            "size": 1
           },
           {
            "name": "ip.flags.df",
            "text": ".0.. .... = Don't fragment: Not set",
            "pos": 20,
            "size": 1,
            "note": "Don't Fragment. If the packet is too big for a link it is dropped and an ICMP 'fragmentation needed' comes back."
           },
           {
            "name": "ip.flags.mf",
            "text": "..0. .... = More fragments: Not set",
            "pos": 20,
            "size": 1
           }
          ]
         },
         {
          "name": "ip.frag_offset",
          "text": "...0 0000 0000 0000 = Fragment Offset: 0",
          "pos": 20,
          "size": 2,
          "note": "Where this fragment sits in the original packet. 0 = not fragmented (or first piece)."
         },
         {
          "name": "ip.ttl",
          "text": "Time to Live: 1",
          "pos": 22,
          "size": 1,
          "note": "Time to live. Each router subtracts one; at 0 the packet dies and ICMP time-exceeded goes back. eBGP peers default to TTL 1 (directly connected) unless ebgp-multihop or ttl-security is set."
         },
         {
          "name": "ip.proto",
          "text": "Protocol: OSPF IGP (89)",
          "pos": 23,
          "size": 1,
          "note": "What the payload is: 1 ICMP, 6 TCP, 17 UDP, 50 ESP, 89 OSPF, 88 EIGRP."
         },
         {
          "name": "ip.checksum",
          "text": "Header Checksum: 0xabec [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.3",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 224.0.0.5",
          "pos": 30,
          "size": 4,
          "note": "Final destination."
         }
        ]
       },
       {
        "proto": "ospf",
        "title": "Open Shortest Path First",
        "pos": 34,
        "size": 104,
        "note": "OSPF: link-state IGP. Hellos find neighbors, LSAs describe links, every router runs SPF on the same database.",
        "fields": [
         {
          "name": "ospf.header",
          "text": "OSPF Header",
          "pos": 34,
          "size": 24,
          "children": [
           {
            "name": "ospf.version",
            "text": "Version: 2",
            "pos": 34,
            "size": 1
           },
           {
            "name": "ospf.msg",
            "text": "Message Type: LS Acknowledge (5)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 104",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.3",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.1",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x5c41 [correct]",
            "pos": 46,
            "size": 2
           },
           {
            "name": "ospf.auth.type",
            "text": "Auth Type: Null (0)",
            "pos": 48,
            "size": 2
           },
           {
            "name": "ospf.auth.none",
            "text": "Auth Data (none): 0000000000000000",
            "pos": 50,
            "size": 8
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 96",
          "pos": 58,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 1110 = LS Age (seconds): 14",
            "pos": 58,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 58,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 60,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 60,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 60,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 61,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.2.4",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.4",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000c",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xfa78",
            "pos": 74,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 96",
            "pos": 76,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 2 (Network-LSA), len 32",
          "pos": 78,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0110 1011 = LS Age (seconds): 107",
            "pos": 78,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 78,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 80,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 80,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 80,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Network-LSA (2)",
            "pos": 81,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.0.3",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.3",
            "pos": 86,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000002",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x5a87",
            "pos": 94,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 32",
            "pos": 96,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 96",
          "pos": 98,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
            "pos": 98,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 98,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 100,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 100,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 100,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 101,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.2.4",
            "pos": 102,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.4",
            "pos": 106,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000d",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x2e12",
            "pos": 114,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 96",
            "pos": 116,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 96",
          "pos": 118,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
            "pos": 118,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 118,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 120,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 120,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 120,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 121,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.2.4",
            "pos": 122,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.4",
            "pos": 126,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000e",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x2c13",
            "pos": 134,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 96",
            "pos": 136,
            "size": 2
           }
          ]
         }
        ]
       }
      ],
      "focus": "ospf"
     }
    ],
    "protos": [
     "ospf"
    ]
   },
   "tables": [
    {
     "title": "Packets broken down below",
     "columns": [
      "#",
      "Clock",
      "Message",
      "From -> to",
      "Bytes",
      "Frame"
     ],
     "rows": [
      [
       1,
       "T+4.257s",
       "OSPF Hello (area 0.0.0.1)",
       "R3 -> 224.0.0.5",
       114,
       2
      ],
      [
       2,
       "T+41.071s",
       "OSPF Hello (area 0.0.0.1)",
       "R4 -> 224.0.0.5",
       110,
       14
      ],
      [
       3,
       "T+41.074s",
       "OSPF DB Description (I/M/MS: start)",
       "R4 -> R3",
       78,
       16
      ],
      [
       4,
       "T+41.075s",
       "OSPF DB Description (summary)",
       "R3 -> R4",
       218,
       19
      ],
      [
       5,
       "T+41.078s",
       "OSPF LS Request",
       "R3 -> R4",
       82,
       21
      ],
      [
       6,
       "T+41.078s",
       "OSPF DB Description (empty)",
       "R3 -> R4",
       78,
       22
      ],
      [
       7,
       "T+41.079s",
       "OSPF LS Update (Network LSA)",
       "R4 -> R3",
       190,
       23
      ],
      [
       8,
       "T+41.080s",
       "OSPF LS Update",
       "R3 -> R4",
       98,
       25
      ],
      [
       9,
       "T+43.581s",
       "OSPF LS Acknowledge",
       "R3 -> 224.0.0.5",
       138,
       31
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 31 OSPF packet(s): 16 Hello, 6 LS Update, 5 DB Description, 2 LS Request, 2 LS Acknowledge.",
   "data": {
    "names": {
     "198.18.1.3": "R3 (198.18.1.3)",
     "198.18.2.4": "R4 (198.18.2.4)"
    },
    "messages": [
     {
      "no": 2,
      "epoch": 1795996804.2568,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 4.2568
     },
     {
      "no": 5,
      "epoch": 1795996813.4081,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 13.4081
     },
     {
      "no": 8,
      "epoch": 1795996822.5234,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "44",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "0.0.0.0",
      "nbrs": [],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 22.5234
     },
     {
      "no": 11,
      "epoch": 1795996831.8187,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "44",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "0.0.0.0",
      "nbrs": [],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 31.8187
     },
     {
      "no": 14,
      "epoch": 1795996841.0714,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "44",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0714
     },
     {
      "no": 15,
      "epoch": 1795996841.0728,
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0728
     },
     {
      "no": 16,
      "epoch": 1795996841.0741,
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "32",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9615",
      "i": true,
      "m": true,
      "ms": true,
      "t": 41.0741
     },
     {
      "no": 17,
      "epoch": 1795996841.0743,
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0743
     },
     {
      "no": 18,
      "epoch": 1795996841.075,
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "32",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9866",
      "i": true,
      "m": true,
      "ms": true,
      "t": 41.075
     },
     {
      "no": 19,
      "epoch": 1795996841.0751,
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "172",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 18,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000006",
        "len": "36"
       },
       {
        "age": 104,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000a",
        "len": "96"
       },
       {
        "age": 282,
        "type": 3,
        "id": "198.18.3.2",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 322,
        "type": 3,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 282,
        "type": 3,
        "id": "198.18.4.0",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 322,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 282,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9615",
      "i": false,
      "m": true,
      "ms": false,
      "t": 41.0751
     },
     {
      "no": 20,
      "epoch": 1795996841.0765,
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "92",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 106,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000005",
        "len": "36"
       },
       {
        "age": 13,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000c",
        "len": "96"
       },
       {
        "age": 106,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "32"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9616",
      "i": false,
      "m": false,
      "ms": true,
      "t": 41.0765
     },
     {
      "no": 21,
      "epoch": 1795996841.0778,
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [],
      "reqs": [
       {
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4"
       },
       {
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0778
     },
     {
      "no": 22,
      "epoch": 1795996841.0783,
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "32",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9616",
      "i": false,
      "m": false,
      "ms": false,
      "t": 41.0783
     },
     {
      "no": 23,
      "epoch": 1795996841.0793,
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "156",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 14,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000c",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.4",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.7.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.8.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.10.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         }
        ]
       },
       {
        "age": 107,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "32",
        "mask": "255.255.255.0"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0793
     },
     {
      "no": 24,
      "epoch": 1795996841.0794,
      "src": "198.18.0.4",
      "dst": "198.18.0.3",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "36",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [],
      "reqs": [
       {
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0794
     },
     {
      "no": 25,
      "epoch": 1795996841.0802,
      "src": "198.18.0.3",
      "dst": "198.18.0.4",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "64",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 19,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000006",
        "len": "36",
        "links": [
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         }
        ]
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.0802
     },
     {
      "no": 26,
      "epoch": 1795996841.1239,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "124",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000d",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.4",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.7.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.8.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.10.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.3",
          "data": "198.18.0.4",
          "metric": "10"
         }
        ]
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.1239
     },
     {
      "no": 27,
      "epoch": 1795996841.1251,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "64",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 1,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000007",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.0.3",
          "data": "198.18.0.3",
          "metric": "10"
         }
        ]
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.1251
     },
     {
      "no": 28,
      "epoch": 1795996841.1584,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "60",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000003",
        "len": "32",
        "mask": "255.255.255.0"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.1584
     },
     {
      "no": 29,
      "epoch": 1795996841.5039,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.5039
     },
     {
      "no": 30,
      "epoch": 1795996841.5577,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "124",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000e",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.4",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.7.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.8.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.10.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.3",
          "data": "198.18.0.4",
          "metric": "10"
         }
        ]
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 41.5577
     },
     {
      "no": 31,
      "epoch": 1795996843.5813,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "104",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 14,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000c",
        "len": "96"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000d",
        "len": "96"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000e",
        "len": "96"
       },
       {
        "age": 107,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "32"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 43.5813
     },
     {
      "no": 32,
      "epoch": 1795996843.5816,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "84",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 19,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000006",
        "len": "36"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000007",
        "len": "36"
       },
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000003",
        "len": "32"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 43.5816
     },
     {
      "no": 37,
      "epoch": 1795996850.1356,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 50.1356
     },
     {
      "no": 38,
      "epoch": 1795996851.379,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 51.379
     },
     {
      "no": 40,
      "epoch": 1795996859.3818,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 59.3818
     },
     {
      "no": 42,
      "epoch": 1795996860.546,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 60.546
     },
     {
      "no": 44,
      "epoch": 1795996868.5913,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 68.5913
     },
     {
      "no": 45,
      "epoch": 1795996869.6936,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 69.6936
     },
     {
      "no": 48,
      "epoch": 1795996878.5294,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 78.5294
     },
     {
      "no": 49,
      "epoch": 1795996879.6358,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.3",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 79.6358
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.3",
      "name": "R3 (198.18.1.3)",
      "ip": "198.18.0.3",
      "n": 10,
      "cadence": 9.1671,
      "segments": [
       {
        "first": 4.2568,
        "last": 79.6358,
        "n": 10,
        "no": 2,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.3",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.2.4"
        ]
       }
      ],
      "times": [
       4.2568,
       13.4081,
       22.5234,
       31.8187,
       41.0728,
       41.5039,
       51.379,
       60.546,
       69.6936,
       79.6358
      ]
     },
     {
      "rid": "198.18.2.4",
      "name": "R4 (198.18.2.4)",
      "ip": "198.18.0.4",
      "n": 6,
      "cadence": 9.2095,
      "segments": [
       {
        "first": 41.0714,
        "last": 41.0714,
        "n": 1,
        "no": 14,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "0.0.0.0",
        "bdr": "0.0.0.0",
        "nbrs": []
       },
       {
        "first": 41.0743,
        "last": 78.5294,
        "n": 5,
        "no": 17,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.3",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.1.3"
        ]
       }
      ],
      "times": [
       41.0714,
       41.0743,
       50.1356,
       59.3818,
       68.5913,
       78.5294
      ]
     }
    ],
    "builds": [
     {
      "start": 41.0741,
      "end": 41.5577,
      "counts": {
       "LS Update": 6,
       "DB Description": 5,
       "LS Request": 2
      },
      "frames": [
       16,
       18,
       19,
       20,
       21,
       22,
       23,
       24,
       25,
       26,
       27,
       28
      ],
      "master": "198.18.2.4",
      "slave": "198.18.1.3",
      "ddseq": "9615",
      "mtu": [
       "1500"
      ],
      "first_dbd": 41.0741,
      "init_from": [
       "198.18.2.4",
       "198.18.1.3"
      ],
      "lsas": [
       {
        "t": 41.0793,
        "from": "198.18.2.4",
        "no": 23,
        "age": 14,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000c",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.4",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.7.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.8.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.10.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         }
        ]
       },
       {
        "t": 41.0793,
        "from": "198.18.2.4",
        "no": 23,
        "age": 107,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 41.0802,
        "from": "198.18.1.3",
        "no": 25,
        "age": 19,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000006",
        "len": "36",
        "links": [
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         }
        ]
       },
       {
        "t": 41.1239,
        "from": "198.18.2.4",
        "no": 26,
        "age": 1,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000d",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.4",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.7.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.8.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.10.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.3",
          "data": "198.18.0.4",
          "metric": "10"
         }
        ]
       },
       {
        "t": 41.1251,
        "from": "198.18.1.3",
        "no": 27,
        "age": 1,
        "type": 1,
        "id": "198.18.1.3",
        "adv": "198.18.1.3",
        "seq": "0x80000007",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.0.3",
          "data": "198.18.0.3",
          "metric": "10"
         }
        ]
       },
       {
        "t": 41.1584,
        "from": "198.18.1.3",
        "no": 28,
        "age": 1,
        "type": 2,
        "id": "198.18.0.3",
        "adv": "198.18.1.3",
        "seq": "0x80000003",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 41.5577,
        "from": "198.18.2.4",
        "no": 30,
        "age": 1,
        "type": 1,
        "id": "198.18.2.4",
        "adv": "198.18.2.4",
        "seq": "0x8000000e",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.4",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.7.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.8.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.10.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.3",
          "data": "198.18.0.4",
          "metric": "10"
         }
        ]
       }
      ]
     },
     {
      "start": 43.5813,
      "end": 43.5816,
      "counts": {
       "LS Acknowledge": 2
      },
      "frames": [
       31,
       32
      ],
      "lsas": []
     }
    ]
   },
   "tables": [
    {
     "title": "Hellos: what each router advertises",
     "columns": [
      "Router",
      "From",
      "To",
      "Hellos",
      "Area",
      "Mask",
      "Hello / dead",
      "Priority",
      "DR / BDR it names",
      "Neighbors it has heard"
     ],
     "rows": [
      [
       "R3 (198.18.1.3)",
       "T+4.26",
       "T+79.64",
       10,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.3 / 198.18.0.4",
       "198.18.2.4"
      ],
      [
       "R4 (198.18.2.4)",
       "T+41.07",
       "T+41.07",
       1,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "none"
      ],
      [
       "R4 (198.18.2.4)",
       "T+41.07",
       "T+78.53",
       5,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.3 / 198.18.0.4",
       "198.18.1.3"
      ]
     ]
    },
    {
     "title": "LSAs carried in LS Updates",
     "columns": [
      "At",
      "Sent by",
      "LSA",
      "Adv router",
      "Seq",
      "Age",
      "What it means",
      "Frame"
     ],
     "rows": [
      [
       "T+41.08",
       "R4 (198.18.2.4)",
       "Router 198.18.2.4",
       "198.18.2.4",
       "0x8000000c",
       14,
       "newer copy, replaces the old one; links: stub 198.18.2.4, stub 198.18.7.0, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.0.0",
       23
      ],
      [
       "T+41.08",
       "R4 (198.18.2.4)",
       "Network 198.18.0.3/255.255.255.0",
       "198.18.1.3",
       "0x80000002",
       107,
       "newer copy, replaces the old one",
       23
      ],
      [
       "T+41.08",
       "R3 (198.18.1.3)",
       "Router 198.18.1.3",
       "198.18.1.3",
       "0x80000006",
       19,
       "newer copy, replaces the old one; links: stub 198.18.0.0",
       25
      ],
      [
       "T+41.12",
       "R4 (198.18.2.4)",
       "Router 198.18.2.4",
       "198.18.2.4",
       "0x8000000d",
       1,
       "newer copy, replaces the old one; links: stub 198.18.2.4, stub 198.18.7.0, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, transit 198.18.0.3",
       26
      ],
      [
       "T+41.13",
       "R3 (198.18.1.3)",
       "Router 198.18.1.3",
       "198.18.1.3",
       "0x80000007",
       1,
       "newer copy, replaces the old one; links: transit 198.18.0.3",
       27
      ],
      [
       "T+41.16",
       "R3 (198.18.1.3)",
       "Network 198.18.0.3/255.255.255.0",
       "198.18.1.3",
       "0x80000003",
       1,
       "newer copy, replaces the old one",
       28
      ],
      [
       "T+41.56",
       "R4 (198.18.2.4)",
       "Router 198.18.2.4",
       "198.18.2.4",
       "0x8000000e",
       1,
       "newer copy, replaces the old one; links: stub 198.18.2.4, stub 198.18.7.0, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, transit 198.18.0.3",
       30
      ]
     ]
    },
    {
     "title": "Every OSPF packet on the wire",
     "columns": [
      "Clock",
      "At (s)",
      "From -> to",
      "Message",
      "OSPF bytes",
      "Frame"
     ],
     "rows": [
      [
       "T+4.257s",
       "4.26",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       2
      ],
      [
       "T+13.408s",
       "13.41",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       5
      ],
      [
       "T+22.523s",
       "22.52",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "44",
       8
      ],
      [
       "T+31.819s",
       "31.82",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "44",
       11
      ],
      [
       "T+41.071s",
       "41.07",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 0.0.0.0",
       "44",
       14
      ],
      [
       "T+41.073s",
       "41.07",
       "R3 (198.18.1.3) -> 198.18.0.4",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       15
      ],
      [
       "T+41.074s",
       "41.07",
       "R4 (198.18.2.4) -> 198.18.0.3",
       "DB Description: DD seq 9615 I M MS",
       "32",
       16
      ],
      [
       "T+41.074s",
       "41.07",
       "R4 (198.18.2.4) -> 198.18.0.3",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       17
      ],
      [
       "T+41.075s",
       "41.08",
       "R3 (198.18.1.3) -> 198.18.0.4",
       "DB Description: DD seq 9866 I M MS",
       "32",
       18
      ],
      [
       "T+41.075s",
       "41.08",
       "R3 (198.18.1.3) -> 198.18.0.4",
       "DB Description: DD seq 9615 M",
       "172",
       19
      ],
      [
       "T+41.077s",
       "41.08",
       "R4 (198.18.2.4) -> 198.18.0.3",
       "DB Description: DD seq 9616 MS",
       "92",
       20
      ],
      [
       "T+41.078s",
       "41.08",
       "R3 (198.18.1.3) -> 198.18.0.4",
       "LS Request: 2 request(s)",
       "48",
       21
      ],
      [
       "T+41.078s",
       "41.08",
       "R3 (198.18.1.3) -> 198.18.0.4",
       "DB Description: DD seq 9616",
       "32",
       22
      ],
      [
       "T+41.079s",
       "41.08",
       "R4 (198.18.2.4) -> 198.18.0.3",
       "LS Update: 2 LSA(s)",
       "156",
       23
      ],
      [
       "T+41.079s",
       "41.08",
       "R4 (198.18.2.4) -> 198.18.0.3",
       "LS Request: 1 request(s)",
       "36",
       24
      ],
      [
       "T+41.080s",
       "41.08",
       "R3 (198.18.1.3) -> 198.18.0.4",
       "LS Update: 1 LSA(s)",
       "64",
       25
      ],
      [
       "T+41.124s",
       "41.12",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "124",
       26
      ],
      [
       "T+41.125s",
       "41.13",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "64",
       27
      ],
      [
       "T+41.158s",
       "41.16",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "60",
       28
      ],
      [
       "T+41.504s",
       "41.50",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       29
      ],
      [
       "T+41.558s",
       "41.56",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "124",
       30
      ],
      [
       "T+43.581s",
       "43.58",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Acknowledge: 4 LSA(s)",
       "104",
       31
      ],
      [
       "T+43.582s",
       "43.58",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "LS Acknowledge: 3 LSA(s)",
       "84",
       32
      ],
      [
       "T+50.136s",
       "50.14",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       37
      ],
      [
       "T+51.379s",
       "51.38",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       38
      ],
      [
       "T+59.382s",
       "59.38",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       40
      ],
      [
       "T+60.546s",
       "60.55",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       42
      ],
      [
       "T+68.591s",
       "68.59",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       44
      ],
      [
       "T+69.694s",
       "69.69",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       45
      ],
      [
       "T+78.529s",
       "78.53",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       48
      ],
      [
       "T+79.636s",
       "79.64",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       49
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 0.05 s.",
   "data": {
    "neighbors": [
     {
      "protocol": "CDP",
      "frames": 2,
      "names": [
       "name-01",
       "name-02"
      ]
     }
    ],
    "ospf": {
     "packets": 31,
     "hello_s": 0.05,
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
       "CDP",
       2,
       "name-01, name-02"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 249 bps, 65% of bytes.",
   "data": {
    "conversations": 3,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 2348.0,
      "share_pct": 65.1,
      "rate_bps": 249.1941
     },
     {
      "server": "198.18.0.4",
      "service": "OSPF",
      "pattern": "Other IP",
      "flows": 1,
      "clients": 1,
      "bytes": 1258.0,
      "share_pct": 34.9,
      "rate_bps": 10064.0
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 65.1,
     "Other IP": 34.9
    },
    "rtp": [],
    "headline": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 249 bps, 65% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 65%, other IP 35%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 2.3 KB (65%), 249 bps",
     "198.18.0.4 OSPF: other IP, 1 conversation(s), 1.2 KB (35%), 10 kbps"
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
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       2,
       2,
       "2.3 KB",
       "65.1%",
       "249 bps",
       "2.3 KB / 0 B"
      ],
      [
       "198.18.0.4",
       "OSPF",
       "Other IP",
       1,
       1,
       "1.2 KB",
       "34.9%",
       "10 kbps",
       "668 B / 590 B"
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
       "198.18.0.3:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       12,
       "1.3 KB",
       "75.4 s",
       "143 bps",
       "ip.addr==198.18.0.3 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.3:",
       "198.18.0.4",
       "OSPF",
       "Other IP",
       11,
       "1.2 KB",
       "0.0 s",
       "0 bps",
       "ip.addr==198.18.0.3 && ip.addr==198.18.0.4"
      ],
      [
       "198.18.0.4:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       8,
       "1000 B",
       "37.5 s",
       "214 bps",
       "ip.addr==198.18.0.4 && ip.addr==224.0.0.5"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "",
   "data": {
    "names": {
     "02:00:5e:00:00:02": "R3",
     "02:00:5e:00:00:01": "R4"
    },
    "_ports": {
     "02:00:5e:00:00:02": "Et0/0",
     "02:00:5e:00:00:01": "Et0/0"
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
       "R3",
       "Ethernet0/0",
       "02:00:5e:00:00:02"
      ],
      [
       "-",
       "CDP",
       "R4",
       "Ethernet0/0",
       "02:00:5e:00:00:01"
      ]
     ]
    }
   ]
  }
 },
 "warnings": [],
 "compare": null,
 "verdict": {
  "status": "info",
  "headline": "Packet breakdown: 9 packets, 8 kinds of message (OSPF)",
  "points": [
   "Adjacency built at T+41.07: database exchange in 484 ms"
  ],
  "cause": "",
  "counts": {
   "critical": 0,
   "warning": 0,
   "ok": 2,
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
   "label": "OSPF routers"
  },
  {
   "label": "OSPF packets"
  },
  {
   "label": "LSAs flooded"
  },
  {
   "label": "LSAs flushed",
   "tone": "good"
  },
  {
   "label": "Critical findings",
   "tone": "good"
  }
 ]
}
```
