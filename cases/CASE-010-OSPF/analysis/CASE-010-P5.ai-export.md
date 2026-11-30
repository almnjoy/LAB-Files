# Packet capture analysis: Packet breakdown: 8 packets, 7 kinds of message (OSPF)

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

- Source: capture-f68ae0f0 (pcap)
- Packets: 81, duration 154.094 s, 8.9 KB

## Verdict (engine)

**info**: Packet breakdown: 8 packets, 7 kinds of message (OSPF)

- Network type mismatch (T+6.26 to T+6.26): R2 elects a DR, R1 never does
- Adjacency built at T+10.04: database exchange in 52 ms

Key numbers: Frames 81; Duration 154.1 s; OSPF routers 2; OSPF packets 44; LSAs flooded 3; LSAs flushed 1; Critical findings 0

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[warning] Network type mismatch (T+6.26 to T+6.26): R2 elects a DR, R1 never does** (ospf)
   From T+6.26 to T+6.26 R2 (198.18.2.2) names DR 198.18.0.2, BDR 198.18.0.1 in its hellos; R1 (198.18.1.1) always sends DR 0.0.0.0 / BDR 0.0.0.0, which is what a point-to-point interface does. Hello/dead still match, so the adjacency comes up FULL, but one side describes the link as a transit network (Network LSA) and the other as point-to-point. SPF's two-way check fails and the link carries no routes.
   Filter: `ospf.msg == 1 && ospf.hello.designated_router != 0.0.0.0` · frames 4
2. **[info] 8 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.0), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF DB Description (empty), OSPF LS Update (flush, MaxAge), OSPF LS Update, OSPF LS Acknowledge.
   Filter: `ospf`
3. **[info] Adjacency built at T+10.04: database exchange in 52 ms** (ospf)
   Exchange from T+10.041 to T+10.093 (52 ms): 5 DB Description, 2 LS Update. Master/slave: R2 (198.18.2.2) is master (higher router ID wins the MS bit), R1 (198.18.1.1) adopts its DD sequence 7004. MTU in the DBDs: 1500.
   Filter: `ospf.msg >= 2` · frames 8, 10, 11, 12, 13, 14, 15
4. **[info] 3 conversation(s) across 2 service(s)** (flows)
   3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 232 bps, 83% of bytes. Traffic by pattern: control plane / multicast hellos 82%, other IP 18%.
   Filter: `ip`
5. **[ok] R1 sends a hello every 9.3 s** (ospf)
   17 hellos, median gap 9.28 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.1`
6. **[ok] R2 sends a hello every 9.4 s** (ospf)
   18 hellos, median gap 9.39 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.2`

## Details by area

### Capture overview

81 frames over 154.1 s (8.9 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 44 | 54.3% |
| LOOP | 32 | 39.5% |
| CDP | 5 | 6.2% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.2 <-> 224.0.0.5 | 19 | 2.1 KB |
| 198.18.0.1 <-> 224.0.0.5 | 18 | 2.0 KB |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 16 | 960 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 16 | 960 B |
| 198.18.0.1 <-> 198.18.0.2 | 7 | 898 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 3 | 1.2 KB |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 2 | 816 B |

### Packet breakdown

8 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+6.034s | OSPF Hello (area 0.0.0.0) | R1 -> 224.0.0.5 | 114 | 3 |
| 2 | T+6.265s | OSPF Hello (area 0.0.0.0) | R2 -> 224.0.0.5 | 114 | 4 |
| 3 | T+10.041s | OSPF DB Description (I/M/MS: start) | R2 -> R1 | 78 | 8 |
| 4 | T+10.043s | OSPF DB Description (summary) | R1 -> R2 | 338 | 11 |
| 5 | T+10.046s | OSPF DB Description (empty) | R1 -> R2 | 78 | 13 |
| 6 | T+10.092s | OSPF LS Update (flush, MaxAge) | R2 -> 224.0.0.5 | 178 | 14 |
| 7 | T+10.093s | OSPF LS Update | R1 -> 224.0.0.5 | 122 | 15 |
| 8 | T+12.593s | OSPF LS Acknowledge | R1 -> 224.0.0.5 | 98 | 16 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.0): R1 -> 224.0.0.5

T+6.034s (+6.034 s), frame 3, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x1022 (4130) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb259 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0xe694 [correct] _(offset 46, 2 B)_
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
    - Designated Router: 0.0.0.0 _(offset 70, 4 B)_
    - Backup Designated Router: 0.0.0.0 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.2.2 _(offset 78, 4 B)_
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

#### #2 OSPF Hello (area 0.0.0.0): R2 -> 224.0.0.5

T+6.265s (+6.265 s), frame 4, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x11c2 (4546) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb0b8 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0xba91 [correct] _(offset 46, 2 B)_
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
    - Designated Router: 198.18.0.2 _(offset 70, 4 B)_
    - Backup Designated Router: 198.18.0.1 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.1.1 _(offset 78, 4 B)_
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

#### #3 OSPF DB Description (I/M/MS: start): R2 -> R1

T+10.041s (+10.041 s), frame 8, 78 bytes

Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.2, Dst: 198.18.0.1**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x11c7 (4551) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7adc [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.1 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x869a [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 7004 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #4 OSPF DB Description (summary): R1 -> R2

T+10.043s (+10.043 s), frame 11, 338 bytes

A page of the table of contents: LSA headers only (type, ID, advertising router, sequence, age), so the neighbor can see what it is missing.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.2**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 324 _(offset 16, 2 B)_
  - Identification: 0x1025 (4133) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7b7a [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.2 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 292 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x49bf [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 268 B)_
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
    - DD Sequence: 7004 _(offset 62, 4 B)_
  - LSA-type 1 (Router-LSA), len 60 _(offset 66, 20 B)_
    - .000 0000 0100 1111 = LS Age (seconds): 79 _(offset 66, 2 B)_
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
    - Link State ID: 198.18.1.1 _(offset 70, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 74, 4 B)_
    - Sequence Number: 0x8000000e _(offset 78, 4 B)_
    - Checksum: 0xf0bf _(offset 82, 2 B)_
    - Length: 60 _(offset 84, 2 B)_
  - LSA-type 1 (Router-LSA), len 72 _(offset 86, 20 B)_
    - .000 0000 0101 0000 = LS Age (seconds): 80 _(offset 86, 2 B)_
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
    - Link State ID: 198.18.2.2 _(offset 90, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 94, 4 B)_
    - Sequence Number: 0x80000010 _(offset 98, 4 B)_
    - Checksum: 0xa0df _(offset 102, 2 B)_
    - Length: 72 _(offset 104, 2 B)_
  - LSA-type 1 (Router-LSA), len 48 _(offset 106, 20 B)_
    - .000 0101 1111 0111 = LS Age (seconds): 1527 _(offset 106, 2 B)_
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
    - LS Type: Router-LSA (1) _(offset 109, 1 B)_
    - Link State ID: 198.18.3.3 _(offset 110, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 114, 4 B)_
    - Sequence Number: 0x8000000a _(offset 118, 4 B)_
    - Checksum: 0x356e _(offset 122, 2 B)_
    - Length: 48 _(offset 124, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 126, 20 B)_
    - .000 0000 0101 0000 = LS Age (seconds): 80 _(offset 126, 2 B)_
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
    - LS Type: Network-LSA (2) _(offset 129, 1 B)_
    - Link State ID: 198.18.0.2 _(offset 130, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 134, 4 B)_
    - Sequence Number: 0x80000001 _(offset 138, 4 B)_
    - Checksum: 0xbe4f _(offset 142, 2 B)_
    - Length: 32 _(offset 144, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 146, 20 B)_
    - .000 0101 1100 1100 = LS Age (seconds): 1484 _(offset 146, 2 B)_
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
    - LS Type: Network-LSA (2) _(offset 149, 1 B)_
    - Link State ID: 198.18.4.2 _(offset 150, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 154, 4 B)_
    - Sequence Number: 0x80000006 _(offset 158, 4 B)_
    - Checksum: 0x9f56 _(offset 162, 2 B)_
    - Length: 32 _(offset 164, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 166, 20 B)_
    - .000 0100 1100 0101 = LS Age (seconds): 1221 _(offset 166, 2 B)_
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
    - Link State ID: 198.18.5.4 _(offset 170, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 174, 4 B)_
    - Sequence Number: 0x80000006 _(offset 178, 4 B)_
    - Checksum: 0x1702 _(offset 182, 2 B)_
    - Length: 28 _(offset 184, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 186, 20 B)_
    - .000 0100 1111 0110 = LS Age (seconds): 1270 _(offset 186, 2 B)_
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
    - Link State ID: 198.18.5.4 _(offset 190, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 194, 4 B)_
    - Sequence Number: 0x80000006 _(offset 198, 4 B)_
    - Checksum: 0xda36 _(offset 202, 2 B)_
    - Length: 28 _(offset 204, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 206, 20 B)_
    - .000 0100 1100 0101 = LS Age (seconds): 1221 _(offset 206, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 206, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 208, 1 B)_
      - 0... .... = DN: Not set _(offset 208, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 208, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 208, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 208, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 208, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 208, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 208, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 208, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 209, 1 B)_
    - Link State ID: 198.18.6.0 _(offset 210, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 214, 4 B)_
    - Sequence Number: 0x80000006 _(offset 218, 4 B)_
    - Checksum: 0x30c3 _(offset 222, 2 B)_
    - Length: 28 _(offset 224, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 226, 20 B)_
    - .000 0101 1111 0111 = LS Age (seconds): 1527 _(offset 226, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 226, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 228, 1 B)_
      - 0... .... = DN: Not set _(offset 228, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 228, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 228, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 228, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 228, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 228, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 228, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 228, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 229, 1 B)_
    - Link State ID: 198.18.6.0 _(offset 230, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 234, 4 B)_
    - Sequence Number: 0x80000006 _(offset 238, 4 B)_
    - Checksum: 0x8f66 _(offset 242, 2 B)_
    - Length: 28 _(offset 244, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 246, 20 B)_
    - .000 0101 1100 0010 = LS Age (seconds): 1474 _(offset 246, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 246, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 248, 1 B)_
      - 0... .... = DN: Not set _(offset 248, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 248, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 248, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 248, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 248, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 248, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 248, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 248, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 249, 1 B)_
    - Link State ID: 198.18.7.0 _(offset 250, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 254, 4 B)_
    - Sequence Number: 0x80000006 _(offset 258, 4 B)_
    - Checksum: 0x7e78 _(offset 262, 2 B)_
    - Length: 28 _(offset 264, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 266, 20 B)_
    - .000 0100 1111 0110 = LS Age (seconds): 1270 _(offset 266, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 266, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 268, 1 B)_
      - 0... .... = DN: Not set _(offset 268, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 268, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 268, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 268, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 268, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 268, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 268, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 268, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 269, 1 B)_
    - Link State ID: 198.18.7.0 _(offset 270, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 274, 4 B)_
    - Sequence Number: 0x80000006 _(offset 278, 4 B)_
    - Checksum: 0xa63e _(offset 282, 2 B)_
    - Length: 28 _(offset 284, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 286, 20 B)_
    - .000 0011 1100 1011 = LS Age (seconds): 971 _(offset 286, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 286, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 288, 1 B)_
      - 0... .... = DN: Not set _(offset 288, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 288, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 288, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 288, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 288, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 288, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 288, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 288, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 289, 1 B)_
    - Link State ID: 198.18.8.0 _(offset 290, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 294, 4 B)_
    - Sequence Number: 0x80000007 _(offset 298, 4 B)_
    - Checksum: 0x3935 _(offset 302, 2 B)_
    - Length: 28 _(offset 304, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 306, 20 B)_
    - .000 0011 1111 0010 = LS Age (seconds): 1010 _(offset 306, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 306, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 308, 1 B)_
      - 0... .... = DN: Not set _(offset 308, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 308, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 308, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 308, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 308, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 308, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 308, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 308, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 309, 1 B)_
    - Link State ID: 198.18.8.0 _(offset 310, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 314, 4 B)_
    - Sequence Number: 0x80000007 _(offset 318, 4 B)_
    - Checksum: 0xfc69 _(offset 322, 2 B)_
    - Length: 28 _(offset 324, 2 B)_
  - OSPF LLS Data Block _(offset 326, 12 B)_
    - Checksum: 0xfff6 _(offset 326, 2 B)_
    - LLS Data Length: 12 bytes _(offset 328, 2 B)_
    - Extended options TLV _(offset 330, 8 B)_
      - TLV Type: 1 _(offset 330, 2 B)_
      - TLV Length: 4 _(offset 332, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 334, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 334, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 334, 4 B)_

#### #5 OSPF DB Description (empty): R1 -> R2

T+10.046s (+10.046 s), frame 13, 78 bytes

The slave's acknowledgement of a DBD, or the last page (M bit clear).

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.2**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x1026 (4134) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7c7d [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.2 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x88a2 [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 7005 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #6 OSPF LS Update (flush, MaxAge): R2 -> 224.0.0.5

T+10.092s (+10.092 s), frame 14, 178 bytes

An LSA sent with age 3600 (MaxAge): every router removes it from its database. This is how OSPF withdraws something.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 164 _(offset 16, 2 B)_
  - Identification: 0x11d4 (4564) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb066 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 144 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x9aa5 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 120 B)_
    - Number of LSAs: 2 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 84 _(offset 62, 84 B)_
      - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 62, 2 B)_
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
      - Link State ID: 198.18.2.2 _(offset 66, 4 B)_
      - Advertising Router: 198.18.2.2 _(offset 70, 4 B)_
      - Sequence Number: 0x80000011 _(offset 74, 4 B)_
      - Checksum: 0x3d27 _(offset 78, 2 B)_
      - Length: 84 _(offset 80, 2 B)_
      - Flags: 0x00 _(offset 82, 1 B)_
        - 0... .... = (H) Host: No _(offset 82, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 82, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 82, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 82, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 82, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 82, 1 B)_
        - .... ...0 = (B) Area border router: No _(offset 82, 1 B)_
      - Number of Links: 5 _(offset 84, 2 B)_
      - Type: Stub     ID: 198.18.2.2         Data: 255.255.255.255 Metric: 1 _(offset 86, 12 B)_
        - Link ID: 198.18.2.2 - IP network/subnet number _(offset 86, 4 B)_
        - Link Data: 255.255.255.255 _(offset 90, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 1 _(offset 96, 2 B)_
      - Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1 _(offset 98, 12 B)_
        - Link ID: 198.18.9.0 - IP network/subnet number _(offset 98, 4 B)_
        - Link Data: 255.255.255.0 _(offset 102, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 106, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 107, 1 B)_
        - 0 Metric: 1 _(offset 108, 2 B)_
      - Type: Transit  ID: 198.18.4.2       Data: 198.18.4.2       Metric: 10 _(offset 110, 12 B)_
        - Link ID: 198.18.4.2 - IP address of Designated Router _(offset 110, 4 B)_
        - Link Data: 198.18.4.2 _(offset 114, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 118, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 119, 1 B)_
        - 0 Metric: 10 _(offset 120, 2 B)_
      - Type: PTP      ID: 198.18.1.1         Data: 198.18.0.2       Metric: 10 _(offset 122, 12 B)_
        - Link ID: 198.18.1.1 - Neighboring router's Router ID _(offset 122, 4 B)_
        - Link Data: 198.18.0.2 _(offset 126, 4 B)_
        - Link Type: 1 - Point-to-point connection to another router _(offset 130, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 131, 1 B)_
        - 0 Metric: 10 _(offset 132, 2 B)_
      - Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10 _(offset 134, 12 B)_
        - Link ID: 198.18.0.0 - IP network/subnet number _(offset 134, 4 B)_
        - Link Data: 255.255.255.0 _(offset 138, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 142, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 143, 1 B)_
        - 0 Metric: 10 _(offset 144, 2 B)_
    - LSA-type 2 (Network-LSA), len 32 _(offset 146, 32 B)_
      - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 146, 2 B)_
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
      - LS Type: Network-LSA (2) _(offset 149, 1 B)_
      - Link State ID: 198.18.0.2 _(offset 150, 4 B)_
      - Advertising Router: 198.18.2.2 _(offset 154, 4 B)_
      - Sequence Number: 0x80000002 _(offset 158, 4 B)_
      - Checksum: 0xbc50 _(offset 162, 2 B)_
      - Length: 32 _(offset 164, 2 B)_
      - Netmask: 255.255.255.0 _(offset 166, 4 B)_
      - Attached Router: 198.18.2.2 _(offset 170, 4 B)_
      - Attached Router: 198.18.1.1 _(offset 174, 4 B)_

#### #7 OSPF LS Update: R1 -> 224.0.0.5

T+10.093s (+10.093 s), frame 15, 122 bytes

Carries full LSAs. The only message that actually changes a database.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 108 _(offset 16, 2 B)_
  - Identification: 0x1027 (4135) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb24c [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 88 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x2d6e [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 64 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 60 _(offset 62, 60 B)_
      - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 62, 2 B)_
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
      - Link State ID: 198.18.1.1 _(offset 66, 4 B)_
      - Advertising Router: 198.18.1.1 _(offset 70, 4 B)_
      - Sequence Number: 0x8000000f _(offset 74, 4 B)_
      - Checksum: 0xeec0 _(offset 78, 2 B)_
      - Length: 60 _(offset 80, 2 B)_
      - Flags: 0x01, (B) Area border router _(offset 82, 1 B)_
        - 0... .... = (H) Host: No _(offset 82, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 82, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 82, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 82, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 82, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 82, 1 B)_
        - .... ...1 = (B) Area border router: Yes _(offset 82, 1 B)_
      - Number of Links: 3 _(offset 84, 2 B)_
      - Type: Stub     ID: 198.18.1.1         Data: 255.255.255.255 Metric: 1 _(offset 86, 12 B)_
        - Link ID: 198.18.1.1 - IP network/subnet number _(offset 86, 4 B)_
        - Link Data: 255.255.255.255 _(offset 90, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 1 _(offset 96, 2 B)_
      - Type: PTP      ID: 198.18.2.2         Data: 198.18.0.1       Metric: 10 _(offset 98, 12 B)_
        - Link ID: 198.18.2.2 - Neighboring router's Router ID _(offset 98, 4 B)_
        - Link Data: 198.18.0.1 _(offset 102, 4 B)_
        - Link Type: 1 - Point-to-point connection to another router _(offset 106, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 107, 1 B)_
        - 0 Metric: 10 _(offset 108, 2 B)_
      - Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10 _(offset 110, 12 B)_
        - Link ID: 198.18.0.0 - IP network/subnet number _(offset 110, 4 B)_
        - Link Data: 255.255.255.0 _(offset 114, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 118, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 119, 1 B)_
        - 0 Metric: 10 _(offset 120, 2 B)_

#### #8 OSPF LS Acknowledge: R1 -> 224.0.0.5

T+12.593s (+12.593 s), frame 16, 98 bytes

LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 84 _(offset 16, 2 B)_
  - Identification: 0x102a (4138) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb261 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 64 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x8d96 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 1 (Router-LSA), len 84 _(offset 58, 20 B)_
    - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 58, 2 B)_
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
    - Link State ID: 198.18.2.2 _(offset 62, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 66, 4 B)_
    - Sequence Number: 0x80000011 _(offset 70, 4 B)_
    - Checksum: 0x3d27 _(offset 74, 2 B)_
    - Length: 84 _(offset 76, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 78, 20 B)_
    - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 78, 2 B)_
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
    - Link State ID: 198.18.0.2 _(offset 82, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 86, 4 B)_
    - Sequence Number: 0x80000002 _(offset 90, 4 B)_
    - Checksum: 0xbc50 _(offset 94, 2 B)_
    - Length: 32 _(offset 96, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 44 OSPF packet(s): 35 Hello, 5 DB Description, 2 LS Update, 2 LS Acknowledge.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R1 (198.18.1.1) | T+6.03 | T+147.85 | 17 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | 198.18.2.2 |
| R2 (198.18.2.2) | T+6.26 | T+6.26 | 1 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.2 / 198.18.0.1 | 198.18.1.1 |
| R2 (198.18.2.2) | T+10.04 | T+152.25 | 17 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | 198.18.1.1 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+10.09 | R2 (198.18.2.2) | Router 198.18.2.2 | 198.18.2.2 | 0x80000011 | 1 | newer copy, replaces the old one; links: stub 198.18.2.2, stub 198.18.9.0, transit 198.18.4.2, p2p 198.18.1.1, stub 198.18.0.0 | 14 |
| T+10.09 | R2 (198.18.2.2) | Network 198.18.0.2/255.255.255.0 | 198.18.2.2 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 14 |
| T+10.09 | R1 (198.18.1.1) | Router 198.18.1.1 | 198.18.1.1 | 0x8000000f | 1 | newer copy, replaces the old one; links: stub 198.18.1.1, p2p 198.18.2.2, stub 198.18.0.0 | 15 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+6.034s | 6.03 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 3 |
| T+6.265s | 6.26 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 4 |
| T+10.038s | 10.04 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 44 | 6 |
| T+10.040s | 10.04 | R1 (198.18.1.1) -> 198.18.0.2 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 7 |
| T+10.041s | 10.04 | R2 (198.18.2.2) -> 198.18.0.1 | DB Description: DD seq 7004 I M MS | 32 | 8 |
| T+10.042s | 10.04 | R2 (198.18.2.2) -> 198.18.0.1 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 9 |
| T+10.043s | 10.04 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1181 I M MS | 32 | 10 |
| T+10.043s | 10.04 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 7004 M | 292 | 11 |
| T+10.044s | 10.04 | R2 (198.18.2.2) -> 198.18.0.1 | DB Description: DD seq 7005 MS | 52 | 12 |
| T+10.046s | 10.05 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 7005 | 32 | 13 |
| T+10.092s | 10.09 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 2 LSA(s) | 144 | 14 |
| T+10.093s | 10.09 | R1 (198.18.1.1) -> 224.0.0.5 | LS Update: 1 LSA(s) | 88 | 15 |
| T+12.593s | 12.59 | R1 (198.18.1.1) -> 224.0.0.5 | LS Acknowledge: 2 LSA(s) | 64 | 16 |
| T+12.595s | 12.59 | R2 (198.18.2.2) -> 224.0.0.5 | LS Acknowledge: 1 LSA(s) | 44 | 17 |
| T+15.491s | 15.49 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 19 |
| T+19.757s | 19.76 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 20 |
| T+24.743s | 24.74 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 23 |
| T+29.397s | 29.40 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 24 |
| T+34.647s | 34.65 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 28 |
| T+38.694s | 38.69 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 29 |
| T+44.520s | 44.52 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 32 |
| T+48.308s | 48.31 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 33 |
| T+53.740s | 53.74 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 36 |
| T+57.703s | 57.70 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 38 |
| T+62.852s | 62.85 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 40 |
| T+66.777s | 66.78 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 42 |
| T+72.019s | 72.02 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 44 |
| T+76.186s | 76.19 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 46 |
| T+81.439s | 81.44 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 48 |
| T+85.495s | 85.49 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 51 |
| T+90.881s | 90.88 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 53 |
| T+94.715s | 94.71 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 55 |
| T+99.918s | 99.92 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 57 |
| T+103.939s | 103.94 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 59 |
| T+109.083s | 109.08 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 61 |
| T+113.067s | 113.07 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 63 |
| T+118.382s | 118.38 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 65 |
| T+122.559s | 122.56 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 67 |
| T+128.154s | 128.15 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 69 |
| T+132.388s | 132.39 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 71 |
| T+138.094s | 138.09 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 73 |
| T+142.333s | 142.33 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 76 |
| T+147.851s | 147.85 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 78 |
| T+152.252s | 152.25 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 80 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 4.06 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 5 | name-01, name-02 |

### Traffic patterns

3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 232 bps, 83% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 4.1 KB | 82.5% | 232 bps | 4.1 KB / 0 B |
| 198.18.0.2 | OSPF | Other IP | 1 | 1 | 898 B | 17.5% | 7 kbps | 608 B / 290 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.2: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 19 | 2.1 KB | 146.0 s | 120 bps | ip.addr==198.18.0.2 && ip.addr==224.0.0.5 |
| 198.18.0.1: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 18 | 2.0 KB | 141.8 s | 115 bps | ip.addr==198.18.0.1 && ip.addr==224.0.0.5 |
| 198.18.0.1: | 198.18.0.2 | OSPF | Other IP | 7 | 898 B | 0.0 s | 0 bps | ip.addr==198.18.0.1 && ip.addr==198.18.0.2 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R1 | Ethernet0/0 | 02:00:5e:00:00:02 |
| - | CDP | R2 | Ethernet0/0 | 02:00:5e:00:00:01 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-f68ae0f0",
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
  "packets": 81,
  "duration_s": 154.094,
  "bytes": 9092.0,
  "bytes_h": "8.9 KB",
  "start": "",
  "avg_pps": 0.5,
  "focus_packets": 81,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "warning",
   "category": "ospf",
   "title": "Network type mismatch (T+6.26 to T+6.26): R2 elects a DR, R1 never does",
   "detail": "From T+6.26 to T+6.26 R2 (198.18.2.2) names DR 198.18.0.2, BDR 198.18.0.1 in its hellos; R1 (198.18.1.1) always sends DR 0.0.0.0 / BDR 0.0.0.0, which is what a point-to-point interface does. Hello/dead still match, so the adjacency comes up FULL, but one side describes the link as a transit network (Network LSA) and the other as point-to-point. SPF's two-way check fails and the link carries no routes.",
   "evidence": "ospf.msg == 1 && ospf.hello.designated_router != 0.0.0.0",
   "frames": [
    4
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "breakdown",
   "title": "8 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.0), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF DB Description (empty), OSPF LS Update (flush, MaxAge), OSPF LS Update, OSPF LS Acknowledge.",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Adjacency built at T+10.04: database exchange in 52 ms",
   "detail": "Exchange from T+10.041 to T+10.093 (52 ms): 5 DB Description, 2 LS Update. Master/slave: R2 (198.18.2.2) is master (higher router ID wins the MS bit), R1 (198.18.1.1) adopts its DD sequence 7004. MTU in the DBDs: 1500.",
   "evidence": "ospf.msg >= 2",
   "frames": [
    8,
    10,
    11,
    12,
    13,
    14,
    15
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "3 conversation(s) across 2 service(s)",
   "detail": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 232 bps, 83% of bytes. Traffic by pattern: control plane / multicast hellos 82%, other IP 18%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R1 sends a hello every 9.3 s",
   "detail": "17 hellos, median gap 9.28 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.1",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R2 sends a hello every 9.4 s",
   "detail": "18 hellos, median gap 9.39 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.2",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "81 frames over 154.1 s (8.9 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      2.57,
      5.14,
      7.7,
      10.27,
      12.84,
      15.41,
      17.98,
      20.55,
      23.11,
      25.68,
      28.25,
      30.82,
      33.39,
      35.96,
      38.52,
      41.09,
      43.66,
      46.23,
      48.8,
      51.36,
      53.93,
      56.5,
      59.07,
      61.64,
      64.21,
      66.77,
      69.34,
      71.91,
      74.48,
      77.05,
      79.62,
      82.18,
      84.75,
      87.32,
      89.89,
      92.46,
      95.02,
      97.59,
      100.16,
      102.73,
      105.3,
      107.87,
      110.43,
      113.0,
      115.57,
      118.14,
      120.71,
      123.28,
      125.84,
      128.41,
      130.98,
      133.55,
      136.12,
      138.68,
      141.25,
      143.82,
      146.39,
      148.96,
      151.53
     ],
     "all": [
      1,
      1,
      2,
      11,
      2,
      1,
      1,
      2,
      0,
      2,
      0,
      2,
      1,
      2,
      0,
      2,
      0,
      2,
      2,
      1,
      1,
      1,
      1,
      1,
      2,
      0,
      1,
      1,
      2,
      1,
      0,
      2,
      2,
      1,
      0,
      2,
      2,
      0,
      3,
      0,
      2,
      0,
      2,
      0,
      2,
      0,
      2,
      1,
      1,
      1,
      1,
      1,
      1,
      1,
      2,
      1,
      1,
      1,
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
     "bin_s": 2.568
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
       44,
       "54.3%"
      ],
      [
       "LOOP",
       32,
       "39.5%"
      ],
      [
       "CDP",
       5,
       "6.2%"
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
       "198.18.0.2 <-> 224.0.0.5",
       19,
       "2.1 KB"
      ],
      [
       "198.18.0.1 <-> 224.0.0.5",
       18,
       "2.0 KB"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       16,
       "960 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       16,
       "960 B"
      ],
      [
       "198.18.0.1 <-> 198.18.0.2",
       7,
       "898 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01",
       3,
       "1.2 KB"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02",
       2,
       "816 B"
      ]
     ]
    }
   ]
  },
  "breakdown": {
   "summary": "8 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.",
   "data": {
    "cards": [
     {
      "n": 1,
      "kind": "OSPF Hello (area 0.0.0.0)",
      "t": 6.034,
      "clock": "T+6.034s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 3,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5",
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
          "text": "Identification: 0x1022 (4130)",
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
          "text": "Header Checksum: 0xb259 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.1",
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
            "text": "Source OSPF Router: 198.18.1.1",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xe694 [correct]",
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
            "text": "Designated Router: 0.0.0.0",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.hello.backup_designated_router",
            "text": "Backup Designated Router: 0.0.0.0",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.hello.active_neighbor",
            "text": "Active Neighbor: 198.18.2.2",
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
      "kind": "OSPF Hello (area 0.0.0.0)",
      "t": 6.265,
      "clock": "T+6.265s",
      "from": "R2",
      "to": "224.0.0.5",
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "frame": 4,
      "link": "",
      "len": 114,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5",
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
          "text": "Identification: 0x11c2 (4546)",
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
          "text": "Header Checksum: 0xb0b8 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.2",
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
            "text": "Source OSPF Router: 198.18.2.2",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xba91 [correct]",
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
            "text": "Designated Router: 198.18.0.2",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.hello.backup_designated_router",
            "text": "Backup Designated Router: 198.18.0.1",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.hello.active_neighbor",
            "text": "Active Neighbor: 198.18.1.1",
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
      "n": 3,
      "kind": "OSPF DB Description (I/M/MS: start)",
      "t": 10.041,
      "clock": "T+10.041s",
      "from": "R2",
      "to": "R1",
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "frame": 8,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.2, Dst: 198.18.0.1",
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
          "text": "Identification: 0x11c7 (4551)",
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
          "text": "Header Checksum: 0x7adc [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.2",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.1",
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
            "text": "Source OSPF Router: 198.18.2.2",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x869a [correct]",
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
            "text": "DD Sequence: 7004",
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
      "t": 10.043,
      "clock": "T+10.043s",
      "from": "R1",
      "to": "R2",
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "frame": 11,
      "link": "",
      "len": 338,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.2",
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
          "text": "Total Length: 324",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x1025 (4133)",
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
          "text": "Header Checksum: 0x7b7a [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.1",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.2",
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
        "size": 304,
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
            "text": "Packet Length: 292",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.1",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x49bf [correct]",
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
          "size": 268,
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
            "text": "DD Sequence: 7004",
            "pos": 62,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 60",
          "pos": 66,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0100 1111 = LS Age (seconds): 79",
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
            "text": "Link State ID: 198.18.1.1",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000e",
            "pos": 78,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xf0bf",
            "pos": 82,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 60",
            "pos": 84,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 72",
          "pos": 86,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0101 0000 = LS Age (seconds): 80",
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
            "text": "Link State ID: 198.18.2.2",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
            "pos": 94,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000010",
            "pos": 98,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xa0df",
            "pos": 102,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 72",
            "pos": 104,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 48",
          "pos": 106,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0101 1111 0111 = LS Age (seconds): 1527",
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
            "text": "LS Type: Router-LSA (1)",
            "pos": 109,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.3.3",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 114,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000a",
            "pos": 118,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x356e",
            "pos": 122,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 48",
            "pos": 124,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 2 (Network-LSA), len 32",
          "pos": 126,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0101 0000 = LS Age (seconds): 80",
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
            "text": "LS Type: Network-LSA (2)",
            "pos": 129,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.0.2",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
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
            "text": "Checksum: 0xbe4f",
            "pos": 142,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 32",
            "pos": 144,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 2 (Network-LSA), len 32",
          "pos": 146,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0101 1100 1100 = LS Age (seconds): 1484",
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
            "text": "LS Type: Network-LSA (2)",
            "pos": 149,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.4.2",
            "pos": 150,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
            "pos": 154,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 158,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x9f56",
            "pos": 162,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 32",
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
            "text": ".000 0100 1100 0101 = LS Age (seconds): 1221",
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
            "text": "Link State ID: 198.18.5.4",
            "pos": 170,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 174,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 178,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x1702",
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
            "text": ".000 0100 1111 0110 = LS Age (seconds): 1270",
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
            "text": "Link State ID: 198.18.5.4",
            "pos": 190,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 194,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 198,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xda36",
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
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 206,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0100 1100 0101 = LS Age (seconds): 1221",
            "pos": 206,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 206,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 208,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 208,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 208,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 209,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.6.0",
            "pos": 210,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 214,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 218,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x30c3",
            "pos": 222,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 224,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 226,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0101 1111 0111 = LS Age (seconds): 1527",
            "pos": 226,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 226,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 228,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 228,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 228,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 229,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.6.0",
            "pos": 230,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 234,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 238,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x8f66",
            "pos": 242,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 244,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 246,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0101 1100 0010 = LS Age (seconds): 1474",
            "pos": 246,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 246,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 248,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 248,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 248,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 249,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.7.0",
            "pos": 250,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 254,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 258,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x7e78",
            "pos": 262,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 264,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 266,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0100 1111 0110 = LS Age (seconds): 1270",
            "pos": 266,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 266,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 268,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 268,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 268,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 269,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.7.0",
            "pos": 270,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 274,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 278,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xa63e",
            "pos": 282,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 284,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 286,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0011 1100 1011 = LS Age (seconds): 971",
            "pos": 286,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 286,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 288,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 288,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 288,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 289,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.8.0",
            "pos": 290,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 294,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 298,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x3935",
            "pos": 302,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 304,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 306,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0011 1111 0010 = LS Age (seconds): 1010",
            "pos": 306,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 306,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 308,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 308,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 308,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 309,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.8.0",
            "pos": 310,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 314,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 318,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xfc69",
            "pos": 322,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 324,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 326,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 326,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 328,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 330,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 330,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 332,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 334,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 334,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 334,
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
      "kind": "OSPF DB Description (empty)",
      "t": 10.046,
      "clock": "T+10.046s",
      "from": "R1",
      "to": "R2",
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "frame": 13,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.2",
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
          "text": "Identification: 0x1026 (4134)",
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
          "text": "Header Checksum: 0x7c7d [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.1",
          "pos": 26,
          "size": 4,
          "note": "Original sender."
         },
         {
          "name": "ip.dst",
          "text": "Destination Address: 198.18.0.2",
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
            "text": "Source OSPF Router: 198.18.1.1",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x88a2 [correct]",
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
            "text": "DD Sequence: 7005",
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
      "n": 6,
      "kind": "OSPF LS Update (flush, MaxAge)",
      "t": 10.092,
      "clock": "T+10.092s",
      "from": "R2",
      "to": "224.0.0.5",
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "frame": 14,
      "link": "",
      "len": 178,
      "summary": "An LSA sent with age 3600 (MaxAge): every router removes it from its database. This is how OSPF withdraws something.",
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5",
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
          "text": "Total Length: 164",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x11d4 (4564)",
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
          "text": "Header Checksum: 0xb066 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.2",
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
        "size": 144,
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
            "text": "Packet Length: 144",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.2.2",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x9aa5 [correct]",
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
          "size": 120,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 2",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 84",
            "pos": 62,
            "size": 84,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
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
              "text": "Link State ID: 198.18.2.2",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.2",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000011",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x3d27",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 84",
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
              "text": "Number of Links: 5",
              "pos": 84,
              "size": 2
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.2.2         Data: 255.255.255.255 Metric: 1",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.2.2 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1",
              "pos": 98,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.9.0 - IP network/subnet number",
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
              "text": "Type: Transit  ID: 198.18.4.2       Data: 198.18.4.2       Metric: 10",
              "pos": 110,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.4.2 - IP address of Designated Router",
                "pos": 110,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.4.2",
                "pos": 114,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 2 - Connection to a transit network",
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
                "text": "0 Metric: 10",
                "pos": 120,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: PTP      ID: 198.18.1.1         Data: 198.18.0.2       Metric: 10",
              "pos": 122,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.1.1 - Neighboring router's Router ID",
                "pos": 122,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.0.2",
                "pos": 126,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 1 - Point-to-point connection to another router",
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
                "text": "0 Metric: 10",
                "pos": 132,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10",
              "pos": 134,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.0 - IP network/subnet number",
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
                "text": "0 Metric: 10",
                "pos": 144,
                "size": 2
               }
              ]
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 2 (Network-LSA), len 32",
            "pos": 146,
            "size": 32,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
              "text": "LS Type: Network-LSA (2)",
              "pos": 149,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.0.2",
              "pos": 150,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.2",
              "pos": 154,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000002",
              "pos": 158,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xbc50",
              "pos": 162,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 32",
              "pos": 164,
              "size": 2
             },
             {
              "name": "ospf.lsa.network.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 166,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.2.2",
              "pos": 170,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.1.1",
              "pos": 174,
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
      "n": 7,
      "kind": "OSPF LS Update",
      "t": 10.093,
      "clock": "T+10.093s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 15,
      "link": "",
      "len": 122,
      "summary": "Carries full LSAs. The only message that actually changes a database.",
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5",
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
          "text": "Total Length: 108",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x1027 (4135)",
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
          "text": "Header Checksum: 0xb24c [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.1",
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
        "size": 88,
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
            "text": "Packet Length: 88",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.1",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x2d6e [correct]",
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
          "size": 64,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 1",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 60",
            "pos": 62,
            "size": 60,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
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
              "text": "Link State ID: 198.18.1.1",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.1.1",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x8000000f",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xeec0",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 60",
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
              "text": "Number of Links: 3",
              "pos": 84,
              "size": 2
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.1.1         Data: 255.255.255.255 Metric: 1",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.1.1 - IP network/subnet number",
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
              "text": "Type: PTP      ID: 198.18.2.2         Data: 198.18.0.1       Metric: 10",
              "pos": 98,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.2.2 - Neighboring router's Router ID",
                "pos": 98,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.0.1",
                "pos": 102,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 1 - Point-to-point connection to another router",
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
                "text": "0 Metric: 10",
                "pos": 108,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10",
              "pos": 110,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.0 - IP network/subnet number",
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
                "text": "0 Metric: 10",
                "pos": 120,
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
      "n": 8,
      "kind": "OSPF LS Acknowledge",
      "t": 12.593,
      "clock": "T+12.593s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 16,
      "link": "",
      "len": 98,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5",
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
          "text": "Identification: 0x102a (4138)",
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
          "text": "Header Checksum: 0xb261 [validation disabled]",
          "pos": 24,
          "size": 2,
          "note": "Header checksum, recomputed by every router because TTL changes."
         },
         {
          "name": "ip.src",
          "text": "Source Address: 198.18.0.1",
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
            "text": "Message Type: LS Acknowledge (5)",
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
            "text": "Source OSPF Router: 198.18.1.1",
            "pos": 38,
            "size": 4
           },
           {
            "name": "ospf.area_id",
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0x8d96 [correct]",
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
          "text": "LSA-type 1 (Router-LSA), len 84",
          "pos": 58,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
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
            "text": "Link State ID: 198.18.2.2",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000011",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x3d27",
            "pos": 74,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 84",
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
            "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
            "text": "Link State ID: 198.18.0.2",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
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
            "text": "Checksum: 0xbc50",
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
       "T+6.034s",
       "OSPF Hello (area 0.0.0.0)",
       "R1 -> 224.0.0.5",
       114,
       3
      ],
      [
       2,
       "T+6.265s",
       "OSPF Hello (area 0.0.0.0)",
       "R2 -> 224.0.0.5",
       114,
       4
      ],
      [
       3,
       "T+10.041s",
       "OSPF DB Description (I/M/MS: start)",
       "R2 -> R1",
       78,
       8
      ],
      [
       4,
       "T+10.043s",
       "OSPF DB Description (summary)",
       "R1 -> R2",
       338,
       11
      ],
      [
       5,
       "T+10.046s",
       "OSPF DB Description (empty)",
       "R1 -> R2",
       78,
       13
      ],
      [
       6,
       "T+10.092s",
       "OSPF LS Update (flush, MaxAge)",
       "R2 -> 224.0.0.5",
       178,
       14
      ],
      [
       7,
       "T+10.093s",
       "OSPF LS Update",
       "R1 -> 224.0.0.5",
       122,
       15
      ],
      [
       8,
       "T+12.593s",
       "OSPF LS Acknowledge",
       "R1 -> 224.0.0.5",
       98,
       16
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 44 OSPF packet(s): 35 Hello, 5 DB Description, 2 LS Update, 2 LS Acknowledge.",
   "data": {
    "names": {
     "198.18.1.1": "R1 (198.18.1.1)",
     "198.18.2.2": "R2 (198.18.2.2)"
    },
    "messages": [
     {
      "no": 3,
      "epoch": 1795996806.0345,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 6.0345
     },
     {
      "no": 4,
      "epoch": 1795996806.265,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.1",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 6.265
     },
     {
      "no": 6,
      "epoch": 1795996810.0382,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
      "t": 10.0382
     },
     {
      "no": 7,
      "epoch": 1795996810.0401,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 10.0401
     },
     {
      "no": 8,
      "epoch": 1795996810.0414,
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
      "ddseq": "7004",
      "i": true,
      "m": true,
      "ms": true,
      "t": 10.0414
     },
     {
      "no": 9,
      "epoch": 1795996810.0416,
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 10.0416
     },
     {
      "no": 10,
      "epoch": 1795996810.043,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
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
      "ddseq": "1181",
      "i": true,
      "m": true,
      "ms": true,
      "t": 10.043
     },
     {
      "no": 11,
      "epoch": 1795996810.0433,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "292",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 79,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000e",
        "len": "60"
       },
       {
        "age": 80,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x80000010",
        "len": "72"
       },
       {
        "age": 1527,
        "type": 1,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x8000000a",
        "len": "48"
       },
       {
        "age": 80,
        "type": 2,
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
        "seq": "0x80000001",
        "len": "32"
       },
       {
        "age": 1484,
        "type": 2,
        "id": "198.18.4.2",
        "adv": "198.18.2.2",
        "seq": "0x80000006",
        "len": "32"
       },
       {
        "age": 1221,
        "type": 3,
        "id": "198.18.5.4",
        "adv": "198.18.1.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1270,
        "type": 3,
        "id": "198.18.5.4",
        "adv": "198.18.3.3",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1221,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.1.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1527,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.3.3",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1474,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.1.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1270,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.3.3",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 971,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.1.1",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 1010,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "7004",
      "i": false,
      "m": true,
      "ms": false,
      "t": 10.0433
     },
     {
      "no": 12,
      "epoch": 1795996810.0444,
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "52",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 80,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000e",
        "len": "60"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "7005",
      "i": false,
      "m": false,
      "ms": true,
      "t": 10.0444
     },
     {
      "no": 13,
      "epoch": 1795996810.046,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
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
      "ddseq": "7005",
      "i": false,
      "m": false,
      "ms": false,
      "t": 10.046
     },
     {
      "no": 14,
      "epoch": 1795996810.0921,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "144",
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
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x80000011",
        "len": "84",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.2",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.4.2",
          "data": "198.18.4.2",
          "metric": "10"
         },
         {
          "type": "p2p",
          "id": "198.18.1.1",
          "data": "198.18.0.2",
          "metric": "10"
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
        "age": 3600,
        "type": 2,
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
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
      "t": 10.0921
     },
     {
      "no": 15,
      "epoch": 1795996810.0933,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "88",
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
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000f",
        "len": "60",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.1",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "p2p",
          "id": "198.18.2.2",
          "data": "198.18.0.1",
          "metric": "10"
         },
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
      "t": 10.0933
     },
     {
      "no": 16,
      "epoch": 1795996812.5934,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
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
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x80000011",
        "len": "84"
       },
       {
        "age": 3600,
        "type": 2,
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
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
      "t": 12.5934
     },
     {
      "no": 17,
      "epoch": 1795996812.5945,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "44",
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
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000f",
        "len": "60"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 12.5945
     },
     {
      "no": 19,
      "epoch": 1795996815.4907,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 15.4907
     },
     {
      "no": 20,
      "epoch": 1795996819.7565,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 19.7565
     },
     {
      "no": 23,
      "epoch": 1795996824.7434,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 24.7434
     },
     {
      "no": 24,
      "epoch": 1795996829.3971,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 29.3971
     },
     {
      "no": 28,
      "epoch": 1795996834.647,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 34.647
     },
     {
      "no": 29,
      "epoch": 1795996838.6944,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 38.6944
     },
     {
      "no": 32,
      "epoch": 1795996844.5201,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 44.5201
     },
     {
      "no": 33,
      "epoch": 1795996848.3084,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 48.3084
     },
     {
      "no": 36,
      "epoch": 1795996853.7403,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 53.7403
     },
     {
      "no": 38,
      "epoch": 1795996857.7033,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 57.7033
     },
     {
      "no": 40,
      "epoch": 1795996862.8515,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 62.8515
     },
     {
      "no": 42,
      "epoch": 1795996866.7769,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 66.7769
     },
     {
      "no": 44,
      "epoch": 1795996872.0194,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 72.0194
     },
     {
      "no": 46,
      "epoch": 1795996876.1857,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 76.1857
     },
     {
      "no": 48,
      "epoch": 1795996881.4386,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 81.4386
     },
     {
      "no": 51,
      "epoch": 1795996885.4946,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 85.4946
     },
     {
      "no": 53,
      "epoch": 1795996890.8813,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 90.8813
     },
     {
      "no": 55,
      "epoch": 1795996894.7145,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 94.7145
     },
     {
      "no": 57,
      "epoch": 1795996899.9178,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 99.9178
     },
     {
      "no": 59,
      "epoch": 1795996903.939,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 103.939
     },
     {
      "no": 61,
      "epoch": 1795996909.0832,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 109.0832
     },
     {
      "no": 63,
      "epoch": 1795996913.0665,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 113.0665
     },
     {
      "no": 65,
      "epoch": 1795996918.3824,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 118.3824
     },
     {
      "no": 67,
      "epoch": 1795996922.5591,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 122.5591
     },
     {
      "no": 69,
      "epoch": 1795996928.1544,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 128.1544
     },
     {
      "no": 71,
      "epoch": 1795996932.3876,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 132.3876
     },
     {
      "no": 73,
      "epoch": 1795996938.0937,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 138.0937
     },
     {
      "no": 76,
      "epoch": 1795996942.3327,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 142.3327
     },
     {
      "no": 78,
      "epoch": 1795996947.8509,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 147.8509
     },
     {
      "no": 80,
      "epoch": 1795996952.2519,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "0.0.0.0",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 152.2519
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.1",
      "name": "R1 (198.18.1.1)",
      "ip": "198.18.0.1",
      "n": 17,
      "cadence": 9.2759,
      "segments": [
       {
        "first": 6.0345,
        "last": 147.8509,
        "n": 17,
        "no": 3,
        "area": "0.0.0.0",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "0.0.0.0",
        "bdr": "0.0.0.0",
        "nbrs": [
         "198.18.2.2"
        ]
       }
      ],
      "times": [
       6.0345,
       10.0401,
       15.4907,
       24.7434,
       34.647,
       44.5201,
       53.7403,
       62.8515,
       72.0194,
       81.4386,
       90.8813,
       99.9178,
       109.0832,
       118.3824,
       128.1544,
       138.0937,
       147.8509
      ]
     },
     {
      "rid": "198.18.2.2",
      "name": "R2 (198.18.2.2)",
      "ip": "198.18.0.2",
      "n": 18,
      "cadence": 9.3948,
      "segments": [
       {
        "first": 6.265,
        "last": 6.265,
        "n": 1,
        "no": 4,
        "area": "0.0.0.0",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.2",
        "bdr": "198.18.0.1",
        "nbrs": [
         "198.18.1.1"
        ]
       },
       {
        "first": 10.0382,
        "last": 152.2519,
        "n": 17,
        "no": 6,
        "area": "0.0.0.0",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "0.0.0.0",
        "bdr": "0.0.0.0",
        "nbrs": [
         "198.18.1.1"
        ]
       }
      ],
      "times": [
       6.265,
       10.0382,
       10.0416,
       19.7565,
       29.3971,
       38.6944,
       48.3084,
       57.7033,
       66.7769,
       76.1857,
       85.4946,
       94.7145,
       103.939,
       113.0665,
       122.5591,
       132.3876,
       142.3327,
       152.2519
      ]
     }
    ],
    "builds": [
     {
      "start": 10.0414,
      "end": 10.0933,
      "counts": {
       "DB Description": 5,
       "LS Update": 2
      },
      "frames": [
       8,
       10,
       11,
       12,
       13,
       14,
       15
      ],
      "master": "198.18.2.2",
      "slave": "198.18.1.1",
      "ddseq": "7004",
      "mtu": [
       "1500"
      ],
      "first_dbd": 10.0414,
      "init_from": [
       "198.18.2.2",
       "198.18.1.1"
      ],
      "lsas": [
       {
        "t": 10.0921,
        "from": "198.18.2.2",
        "no": 14,
        "age": 1,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x80000011",
        "len": "84",
        "links": [
         {
          "type": "stub",
          "id": "198.18.2.2",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.9.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.4.2",
          "data": "198.18.4.2",
          "metric": "10"
         },
         {
          "type": "p2p",
          "id": "198.18.1.1",
          "data": "198.18.0.2",
          "metric": "10"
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
        "t": 10.0921,
        "from": "198.18.2.2",
        "no": 14,
        "age": 3600,
        "type": 2,
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
        "seq": "0x80000002",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 10.0933,
        "from": "198.18.1.1",
        "no": 15,
        "age": 1,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000f",
        "len": "60",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.1",
          "data": "255.255.255.255",
          "metric": "1"
         },
         {
          "type": "p2p",
          "id": "198.18.2.2",
          "data": "198.18.0.1",
          "metric": "10"
         },
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         }
        ]
       }
      ]
     },
     {
      "start": 12.5934,
      "end": 12.5945,
      "counts": {
       "LS Acknowledge": 2
      },
      "frames": [
       16,
       17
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
       "R1 (198.18.1.1)",
       "T+6.03",
       "T+147.85",
       17,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "198.18.2.2"
      ],
      [
       "R2 (198.18.2.2)",
       "T+6.26",
       "T+6.26",
       1,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.2 / 198.18.0.1",
       "198.18.1.1"
      ],
      [
       "R2 (198.18.2.2)",
       "T+10.04",
       "T+152.25",
       17,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "198.18.1.1"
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
       "T+10.09",
       "R2 (198.18.2.2)",
       "Router 198.18.2.2",
       "198.18.2.2",
       "0x80000011",
       1,
       "newer copy, replaces the old one; links: stub 198.18.2.2, stub 198.18.9.0, transit 198.18.4.2, p2p 198.18.1.1, stub 198.18.0.0",
       14
      ],
      [
       "T+10.09",
       "R2 (198.18.2.2)",
       "Network 198.18.0.2/255.255.255.0",
       "198.18.2.2",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       14
      ],
      [
       "T+10.09",
       "R1 (198.18.1.1)",
       "Router 198.18.1.1",
       "198.18.1.1",
       "0x8000000f",
       1,
       "newer copy, replaces the old one; links: stub 198.18.1.1, p2p 198.18.2.2, stub 198.18.0.0",
       15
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
       "T+6.034s",
       "6.03",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       3
      ],
      [
       "T+6.265s",
       "6.26",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       4
      ],
      [
       "T+10.038s",
       "10.04",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "44",
       6
      ],
      [
       "T+10.040s",
       "10.04",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       7
      ],
      [
       "T+10.041s",
       "10.04",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "DB Description: DD seq 7004 I M MS",
       "32",
       8
      ],
      [
       "T+10.042s",
       "10.04",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       9
      ],
      [
       "T+10.043s",
       "10.04",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1181 I M MS",
       "32",
       10
      ],
      [
       "T+10.043s",
       "10.04",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 7004 M",
       "292",
       11
      ],
      [
       "T+10.044s",
       "10.04",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "DB Description: DD seq 7005 MS",
       "52",
       12
      ],
      [
       "T+10.046s",
       "10.05",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 7005",
       "32",
       13
      ],
      [
       "T+10.092s",
       "10.09",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 2 LSA(s)",
       "144",
       14
      ],
      [
       "T+10.093s",
       "10.09",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "88",
       15
      ],
      [
       "T+12.593s",
       "12.59",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "LS Acknowledge: 2 LSA(s)",
       "64",
       16
      ],
      [
       "T+12.595s",
       "12.59",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Acknowledge: 1 LSA(s)",
       "44",
       17
      ],
      [
       "T+15.491s",
       "15.49",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       19
      ],
      [
       "T+19.757s",
       "19.76",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       20
      ],
      [
       "T+24.743s",
       "24.74",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       23
      ],
      [
       "T+29.397s",
       "29.40",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       24
      ],
      [
       "T+34.647s",
       "34.65",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       28
      ],
      [
       "T+38.694s",
       "38.69",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       29
      ],
      [
       "T+44.520s",
       "44.52",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       32
      ],
      [
       "T+48.308s",
       "48.31",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       33
      ],
      [
       "T+53.740s",
       "53.74",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       36
      ],
      [
       "T+57.703s",
       "57.70",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       38
      ],
      [
       "T+62.852s",
       "62.85",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       40
      ],
      [
       "T+66.777s",
       "66.78",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       42
      ],
      [
       "T+72.019s",
       "72.02",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       44
      ],
      [
       "T+76.186s",
       "76.19",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       46
      ],
      [
       "T+81.439s",
       "81.44",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       48
      ],
      [
       "T+85.495s",
       "85.49",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       51
      ],
      [
       "T+90.881s",
       "90.88",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       53
      ],
      [
       "T+94.715s",
       "94.71",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       55
      ],
      [
       "T+99.918s",
       "99.92",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       57
      ],
      [
       "T+103.939s",
       "103.94",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       59
      ],
      [
       "T+109.083s",
       "109.08",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       61
      ],
      [
       "T+113.067s",
       "113.07",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       63
      ],
      [
       "T+118.382s",
       "118.38",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       65
      ],
      [
       "T+122.559s",
       "122.56",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       67
      ],
      [
       "T+128.154s",
       "128.15",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       69
      ],
      [
       "T+132.388s",
       "132.39",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       71
      ],
      [
       "T+138.094s",
       "138.09",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       73
      ],
      [
       "T+142.333s",
       "142.33",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       76
      ],
      [
       "T+147.851s",
       "147.85",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       78
      ],
      [
       "T+152.252s",
       "152.25",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       80
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 4.06 s.",
   "data": {
    "neighbors": [
     {
      "protocol": "CDP",
      "frames": 5,
      "names": [
       "name-01",
       "name-02"
      ]
     }
    ],
    "ospf": {
     "packets": 44,
     "hello_s": 4.06,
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
       5,
       "name-01, name-02"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 232 bps, 83% of bytes.",
   "data": {
    "conversations": 3,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 4234.0,
      "share_pct": 82.5,
      "rate_bps": 231.6551
     },
     {
      "server": "198.18.0.2",
      "service": "OSPF",
      "pattern": "Other IP",
      "flows": 1,
      "clients": 1,
      "bytes": 898.0,
      "share_pct": 17.5,
      "rate_bps": 7184.0
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 82.5,
     "Other IP": 17.5
    },
    "rtp": [],
    "headline": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 232 bps, 83% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 82%, other IP 18%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 4.1 KB (83%), 232 bps",
     "198.18.0.2 OSPF: other IP, 1 conversation(s), 898 B (17%), 7 kbps"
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
       "4.1 KB",
       "82.5%",
       "232 bps",
       "4.1 KB / 0 B"
      ],
      [
       "198.18.0.2",
       "OSPF",
       "Other IP",
       1,
       1,
       "898 B",
       "17.5%",
       "7 kbps",
       "608 B / 290 B"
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
       "198.18.0.2:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       19,
       "2.1 KB",
       "146.0 s",
       "120 bps",
       "ip.addr==198.18.0.2 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.1:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       18,
       "2.0 KB",
       "141.8 s",
       "115 bps",
       "ip.addr==198.18.0.1 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.1:",
       "198.18.0.2",
       "OSPF",
       "Other IP",
       7,
       "898 B",
       "0.0 s",
       "0 bps",
       "ip.addr==198.18.0.1 && ip.addr==198.18.0.2"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "",
   "data": {
    "names": {
     "02:00:5e:00:00:01": "R2",
     "02:00:5e:00:00:02": "R1"
    },
    "_ports": {
     "02:00:5e:00:00:01": "Et0/0",
     "02:00:5e:00:00:02": "Et0/0"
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
       "R1",
       "Ethernet0/0",
       "02:00:5e:00:00:02"
      ],
      [
       "-",
       "CDP",
       "R2",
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
  "headline": "Packet breakdown: 8 packets, 7 kinds of message (OSPF)",
  "points": [
   "Network type mismatch (T+6.26 to T+6.26): R2 elects a DR, R1 never does",
   "Adjacency built at T+10.04: database exchange in 52 ms"
  ],
  "cause": "",
  "counts": {
   "critical": 0,
   "warning": 1,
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
   "tone": "warn"
  },
  {
   "label": "Critical findings",
   "tone": "good"
  }
 ]
}
```
