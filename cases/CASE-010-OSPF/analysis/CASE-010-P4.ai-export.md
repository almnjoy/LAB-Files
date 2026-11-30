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

- Source: capture-f4da4d5b (pcap)
- Packets: 75, duration 105.934 s, 8.4 KB

## Verdict (engine)

**info**: Packet breakdown: 9 packets, 8 kinds of message (OSPF)

- Network type mismatch (T+55.40 to T+103.42): R2 elects a DR, R1 never does
- New Network LSA 198.18.0.2 from R2
- Adjacency built at T+47.26; R1 sent its first DBD 9 times before an answer

Key numbers: Frames 75; Duration 105.9 s; OSPF routers 2; OSPF packets 49; LSAs flooded 6; LSAs flushed 0; Critical findings 0

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[warning] Network type mismatch (T+55.40 to T+103.42): R2 elects a DR, R1 never does** (ospf)
   From T+55.40 to T+103.42 R2 (198.18.2.2) names DR 198.18.0.2, BDR 198.18.0.1 in its hellos; R1 (198.18.1.1) always sends DR 0.0.0.0 / BDR 0.0.0.0, which is what a point-to-point interface does. Hello/dead still match, so the adjacency comes up FULL, but one side describes the link as a transit network (Network LSA) and the other as point-to-point. SPF's two-way check fails and the link carries no routes.
   Filter: `ospf.msg == 1 && ospf.hello.designated_router != 0.0.0.0` · frames 52
2. **[warning] New Network LSA 198.18.0.2 from R2** (ospf)
   At T+47.18 a Network LSA appears for the segment whose DR is 198.18.0.2. Only a DR on a broadcast/NBMA segment originates one.
   Filter: `ospf.lsa == 2 && ospf.lsa.id == 198.18.0.2` · frames 43
3. **[info] 9 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.0), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update, OSPF LS Update (Network LSA), OSPF LS Acknowledge.
   Filter: `ospf`
4. **[info] Adjacency built at T+47.26; R1 sent its first DBD 9 times before an answer** (ospf)
   Exchange from T+47.176 to T+47.262 (86 ms): 6 LS Update, 5 DB Description, 2 LS Request. Master/slave: R2 (198.18.2.2) is master (higher router ID wins the MS bit), R1 (198.18.1.1) adopts its DD sequence 1179. MTU in the DBDs: 1500. Before that, R1 (198.18.1.1) sent the same DBD 9 times, every 4.8 s (T+7.18 to T+45.23): the 5 s retransmit interval. The neighbor was not ready to exchange yet (on a broadcast segment it waits out the 40 s wait timer before electing a DR).
   Filter: `ospf.msg >= 2` · frames 31, 35, 36, 37, 38, 39, 40, 41
5. **[info] 3 conversation(s) across 2 service(s)** (flows)
   3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 263 bps, 64% of bytes. Traffic by pattern: control plane / multicast hellos 64%, other IP 36%.
   Filter: `ip`
6. **[ok] R1 sends a hello every 9.4 s** (ospf)
   13 hellos, median gap 9.37 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.1`
7. **[ok] R2 sends a hello every 9.6 s** (ospf)
   13 hellos, median gap 9.59 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.2`

## Details by area

### Capture overview

75 frames over 105.9 s (8.4 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 49 | 65.3% |
| LOOP | 21 | 28.0% |
| CDP | 5 | 6.7% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.1 <-> 198.18.0.2 | 19 | 1.9 KB |
| 198.18.0.2 <-> 224.0.0.5 | 16 | 1.8 KB |
| 198.18.0.1 <-> 224.0.0.5 | 14 | 1.6 KB |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 11 | 660 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 10 | 600 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 3 | 1.2 KB |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 2 | 816 B |

### Packet breakdown

9 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+0.000s | OSPF Hello (area 0.0.0.0) | R1 -> 224.0.0.5 | 114 | 1 |
| 2 | T+6.381s | OSPF Hello (area 0.0.0.0) | R2 -> 224.0.0.5 | 114 | 4 |
| 3 | T+7.180s | OSPF DB Description (I/M/MS: start) | R1 -> R2 | 78 | 9 |
| 4 | T+47.178s | OSPF DB Description (summary) | R1 -> R2 | 318 | 36 |
| 5 | T+47.179s | OSPF LS Request | R1 -> R2 | 70 | 38 |
| 6 | T+47.180s | OSPF DB Description (empty) | R1 -> R2 | 78 | 39 |
| 7 | T+47.180s | OSPF LS Update | R2 -> R1 | 134 | 40 |
| 8 | T+47.185s | OSPF LS Update (Network LSA) | R2 -> 224.0.0.5 | 94 | 43 |
| 9 | T+49.682s | OSPF LS Acknowledge | R1 -> 224.0.0.5 | 118 | 48 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.0): R1 -> 224.0.0.5

T+0.000s (+0.000 s), frame 1, 114 bytes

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
  - Identification: 0x0ff6 (4086) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb285 [validation disabled] _(offset 24, 2 B)_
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

T+6.381s (+6.381 s), frame 4, 114 bytes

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
  - Identification: 0x118b (4491) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb0ef [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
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

#### #3 OSPF DB Description (I/M/MS: start): R1 -> R2

T+7.180s (+7.180 s), frame 9, 78 bytes

Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.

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
  - Identification: 0x0ff9 (4089) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7caa [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.2 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x9e8d [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 1387 _(offset 62, 4 B)_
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

T+47.178s (+47.178 s), frame 36, 318 bytes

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
  - Total Length: 304 _(offset 16, 2 B)_
  - Identification: 0x100c (4108) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7ba7 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.2 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 272 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x176a [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 248 B)_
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
    - DD Sequence: 1179 _(offset 62, 4 B)_
  - LSA-type 1 (Router-LSA), len 48 _(offset 66, 20 B)_
    - .000 0000 0010 0111 = LS Age (seconds): 39 _(offset 66, 2 B)_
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
    - Sequence Number: 0x8000000d _(offset 78, 4 B)_
    - Checksum: 0x14d4 _(offset 82, 2 B)_
    - Length: 48 _(offset 84, 2 B)_
  - LSA-type 1 (Router-LSA), len 84 _(offset 86, 20 B)_
    - .000 0001 0011 0101 = LS Age (seconds): 309 _(offset 86, 2 B)_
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
    - Sequence Number: 0x8000000e _(offset 98, 4 B)_
    - Checksum: 0x4324 _(offset 102, 2 B)_
    - Length: 84 _(offset 104, 2 B)_
  - LSA-type 1 (Router-LSA), len 48 _(offset 106, 20 B)_
    - .000 0101 1010 0111 = LS Age (seconds): 1447 _(offset 106, 2 B)_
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
    - .000 0101 0111 1100 = LS Age (seconds): 1404 _(offset 126, 2 B)_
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
    - Link State ID: 198.18.4.2 _(offset 130, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 134, 4 B)_
    - Sequence Number: 0x80000006 _(offset 138, 4 B)_
    - Checksum: 0x9f56 _(offset 142, 2 B)_
    - Length: 32 _(offset 144, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 146, 20 B)_
    - .000 0100 0111 0101 = LS Age (seconds): 1141 _(offset 146, 2 B)_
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
    - Link State ID: 198.18.5.4 _(offset 150, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 154, 4 B)_
    - Sequence Number: 0x80000006 _(offset 158, 4 B)_
    - Checksum: 0x1702 _(offset 162, 2 B)_
    - Length: 28 _(offset 164, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 166, 20 B)_
    - .000 0100 1010 0110 = LS Age (seconds): 1190 _(offset 166, 2 B)_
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
    - Advertising Router: 198.18.3.3 _(offset 174, 4 B)_
    - Sequence Number: 0x80000006 _(offset 178, 4 B)_
    - Checksum: 0xda36 _(offset 182, 2 B)_
    - Length: 28 _(offset 184, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 186, 20 B)_
    - .000 0100 0111 0101 = LS Age (seconds): 1141 _(offset 186, 2 B)_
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
    - Advertising Router: 198.18.1.1 _(offset 194, 4 B)_
    - Sequence Number: 0x80000006 _(offset 198, 4 B)_
    - Checksum: 0x30c3 _(offset 202, 2 B)_
    - Length: 28 _(offset 204, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 206, 20 B)_
    - .000 0101 1010 0111 = LS Age (seconds): 1447 _(offset 206, 2 B)_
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
    - Advertising Router: 198.18.3.3 _(offset 214, 4 B)_
    - Sequence Number: 0x80000006 _(offset 218, 4 B)_
    - Checksum: 0x8f66 _(offset 222, 2 B)_
    - Length: 28 _(offset 224, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 226, 20 B)_
    - .000 0101 0111 0011 = LS Age (seconds): 1395 _(offset 226, 2 B)_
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
    - Link State ID: 198.18.7.0 _(offset 230, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 234, 4 B)_
    - Sequence Number: 0x80000006 _(offset 238, 4 B)_
    - Checksum: 0x7e78 _(offset 242, 2 B)_
    - Length: 28 _(offset 244, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 246, 20 B)_
    - .000 0100 1010 0110 = LS Age (seconds): 1190 _(offset 246, 2 B)_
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
    - Advertising Router: 198.18.3.3 _(offset 254, 4 B)_
    - Sequence Number: 0x80000006 _(offset 258, 4 B)_
    - Checksum: 0xa63e _(offset 262, 2 B)_
    - Length: 28 _(offset 264, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 266, 20 B)_
    - .000 0011 0111 1011 = LS Age (seconds): 891 _(offset 266, 2 B)_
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
    - Link State ID: 198.18.8.0 _(offset 270, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 274, 4 B)_
    - Sequence Number: 0x80000007 _(offset 278, 4 B)_
    - Checksum: 0x3935 _(offset 282, 2 B)_
    - Length: 28 _(offset 284, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 286, 20 B)_
    - .000 0011 1010 0010 = LS Age (seconds): 930 _(offset 286, 2 B)_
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
    - Advertising Router: 198.18.3.3 _(offset 294, 4 B)_
    - Sequence Number: 0x80000007 _(offset 298, 4 B)_
    - Checksum: 0xfc69 _(offset 302, 2 B)_
    - Length: 28 _(offset 304, 2 B)_
  - OSPF LLS Data Block _(offset 306, 12 B)_
    - Checksum: 0xfff6 _(offset 306, 2 B)_
    - LLS Data Length: 12 bytes _(offset 308, 2 B)_
    - Extended options TLV _(offset 310, 8 B)_
      - TLV Type: 1 _(offset 310, 2 B)_
      - TLV Length: 4 _(offset 312, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 314, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 314, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 314, 4 B)_

#### #5 OSPF LS Request: R1 -> R2

T+47.179s (+47.179 s), frame 38, 70 bytes

I am missing these LSAs (or have older copies): send them. Type, Link State ID and advertising router for each.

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
  - Total Length: 56 _(offset 16, 2 B)_
  - Identification: 0x100d (4109) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7c9e [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.2 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Request (3) _(offset 35, 1 B)_
    - Packet Length: 36 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0xf3cd [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - Link State Request _(offset 58, 12 B)_
    - LS Type: Router-LSA (1) _(offset 58, 4 B)_
    - Link State ID: 198.18.2.2 _(offset 62, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 66, 4 B)_

#### #6 OSPF DB Description (empty): R1 -> R2

T+47.180s (+47.180 s), frame 39, 78 bytes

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
  - Identification: 0x100e (4110) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7c95 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.2 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x9f63 [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 1180 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #7 OSPF LS Update: R2 -> R1

T+47.180s (+47.180 s), frame 40, 134 bytes

Carries full LSAs. The only message that actually changes a database.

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
  - Total Length: 120 _(offset 16, 2 B)_
  - Identification: 0x11a9 (4521) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x7ac2 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.1 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 100 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x8dd6 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 76 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 72 _(offset 62, 72 B)_
      - .000 0000 0010 1000 = LS Age (seconds): 40 _(offset 62, 2 B)_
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
      - Sequence Number: 0x8000000f _(offset 74, 4 B)_
      - Checksum: 0xeeab _(offset 78, 2 B)_
      - Length: 72 _(offset 80, 2 B)_
      - Flags: 0x00 _(offset 82, 1 B)_
        - 0... .... = (H) Host: No _(offset 82, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 82, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 82, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 82, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 82, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 82, 1 B)_
        - .... ...0 = (B) Area border router: No _(offset 82, 1 B)_
      - Number of Links: 4 _(offset 84, 2 B)_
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
      - Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10 _(offset 122, 12 B)_
        - Link ID: 198.18.0.0 - IP network/subnet number _(offset 122, 4 B)_
        - Link Data: 255.255.255.0 _(offset 126, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 130, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 131, 1 B)_
        - 0 Metric: 10 _(offset 132, 2 B)_

#### #8 OSPF LS Update (Network LSA): R2 -> 224.0.0.5

T+47.185s (+47.185 s), frame 43, 94 bytes

Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.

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
  - Total Length: 80 _(offset 16, 2 B)_
  - Identification: 0x11ac (4524) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb0e2 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 60 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x7a39 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 36 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
    - LSA-type 2 (Network-LSA), len 32 _(offset 62, 32 B)_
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
      - LS Type: Network-LSA (2) _(offset 65, 1 B)_
      - Link State ID: 198.18.0.2 _(offset 66, 4 B)_
      - Advertising Router: 198.18.2.2 _(offset 70, 4 B)_
      - Sequence Number: 0x80000001 _(offset 74, 4 B)_
      - Checksum: 0xbe4f _(offset 78, 2 B)_
      - Length: 32 _(offset 80, 2 B)_
      - Netmask: 255.255.255.0 _(offset 82, 4 B)_
      - Attached Router: 198.18.2.2 _(offset 86, 4 B)_
      - Attached Router: 198.18.1.1 _(offset 90, 4 B)_

#### #9 OSPF LS Acknowledge: R1 -> 224.0.0.5

T+49.682s (+49.682 s), frame 48, 118 bytes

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
  - Total Length: 104 _(offset 16, 2 B)_
  - Identification: 0x1012 (4114) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb265 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 84 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x9cb3 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 1 (Router-LSA), len 72 _(offset 58, 20 B)_
    - .000 0000 0010 1000 = LS Age (seconds): 40 _(offset 58, 2 B)_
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
    - Sequence Number: 0x8000000f _(offset 70, 4 B)_
    - Checksum: 0xeeab _(offset 74, 2 B)_
    - Length: 72 _(offset 76, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 78, 20 B)_
    - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 78, 2 B)_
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
    - Sequence Number: 0x80000001 _(offset 90, 4 B)_
    - Checksum: 0xbe4f _(offset 94, 2 B)_
    - Length: 32 _(offset 96, 2 B)_
  - LSA-type 1 (Router-LSA), len 72 _(offset 98, 20 B)_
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
    - Link State ID: 198.18.2.2 _(offset 102, 4 B)_
    - Advertising Router: 198.18.2.2 _(offset 106, 4 B)_
    - Sequence Number: 0x80000010 _(offset 110, 4 B)_
    - Checksum: 0xa0df _(offset 114, 2 B)_
    - Length: 72 _(offset 116, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 49 OSPF packet(s): 26 Hello, 13 DB Description, 6 LS Update, 2 LS Request, 2 LS Acknowledge.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R1 (198.18.1.1) | T+0.00 | T+103.90 | 13 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | 198.18.2.2 |
| R2 (198.18.2.2) | T+6.38 | T+45.83 | 7 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | 198.18.1.1 |
| R2 (198.18.2.2) | T+55.40 | T+103.42 | 6 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.2 / 198.18.0.1 | 198.18.1.1 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+47.18 | R2 (198.18.2.2) | Router 198.18.2.2 | 198.18.2.2 | 0x8000000f | 40 | newer copy, replaces the old one; links: stub 198.18.2.2, stub 198.18.9.0, transit 198.18.4.2, stub 198.18.0.0 | 40 |
| T+47.18 | R1 (198.18.1.1) | Router 198.18.1.1 | 198.18.1.1 | 0x8000000d | 40 | newer copy, replaces the old one; links: stub 198.18.1.1, stub 198.18.0.0 | 42 |
| T+47.18 | R2 (198.18.2.2) | Network 198.18.0.2/255.255.255.0 | 198.18.2.2 | 0x80000001 | 1 | brand new (first sequence number) | 43 |
| T+47.23 | R2 (198.18.2.2) | Router 198.18.2.2 | 198.18.2.2 | 0x80000010 | 1 | newer copy, replaces the old one; links: stub 198.18.2.2, stub 198.18.9.0, transit 198.18.4.2, transit 198.18.0.2 | 44 |
| T+47.23 | R1 (198.18.1.1) | Router 198.18.1.1 | 198.18.1.1 | 0x8000000e | 1 | newer copy, replaces the old one; links: stub 198.18.1.1, p2p 198.18.2.2, stub 198.18.0.0 | 45 |
| T+47.26 | R2 (198.18.2.2) | Router 198.18.1.1 | 198.18.1.1 | 0x8000000e | 2 | newer copy, replaces the old one; links: stub 198.18.1.1, p2p 198.18.2.2, stub 198.18.0.0 | 46 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+0.000s | 0.00 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 1 |
| T+6.381s | 6.38 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 4 |
| T+7.176s | 7.18 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 44 | 6 |
| T+7.177s | 7.18 | R1 (198.18.1.1) -> 198.18.0.2 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 7 |
| T+7.179s | 7.18 | R2 (198.18.2.2) -> 198.18.0.1 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 8 |
| T+7.180s | 7.18 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 9 |
| T+9.531s | 9.53 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 10 |
| T+11.794s | 11.79 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 12 |
| T+16.608s | 16.61 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 13 |
| T+17.153s | 17.15 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 15 |
| T+18.920s | 18.92 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 16 |
| T+21.520s | 21.52 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 18 |
| T+26.465s | 26.46 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 19 |
| T+26.836s | 26.84 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 21 |
| T+28.643s | 28.64 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 22 |
| T+31.245s | 31.25 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 24 |
| T+35.871s | 35.87 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 25 |
| T+35.958s | 35.96 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 26 |
| T+37.786s | 37.79 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 28 |
| T+40.418s | 40.42 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 29 |
| T+45.230s | 45.23 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1387 I M MS | 32 | 31 |
| T+45.825s | 45.83 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 32 |
| T+47.176s | 47.18 | R2 (198.18.2.2) -> 198.18.0.1 | DB Description: DD seq 1179 I M MS | 32 | 35 |
| T+47.178s | 47.18 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1179 M | 272 | 36 |
| T+47.178s | 47.18 | R2 (198.18.2.2) -> 198.18.0.1 | DB Description: DD seq 1180 MS | 72 | 37 |
| T+47.179s | 47.18 | R1 (198.18.1.1) -> 198.18.0.2 | LS Request: 1 request(s) | 36 | 38 |
| T+47.180s | 47.18 | R1 (198.18.1.1) -> 198.18.0.2 | DB Description: DD seq 1180 | 32 | 39 |
| T+47.180s | 47.18 | R2 (198.18.2.2) -> 198.18.0.1 | LS Update: 1 LSA(s) | 100 | 40 |
| T+47.180s | 47.18 | R2 (198.18.2.2) -> 198.18.0.1 | LS Request: 1 request(s) | 36 | 41 |
| T+47.181s | 47.18 | R1 (198.18.1.1) -> 198.18.0.2 | LS Update: 1 LSA(s) | 76 | 42 |
| T+47.185s | 47.18 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 1 LSA(s) | 60 | 43 |
| T+47.229s | 47.23 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 1 LSA(s) | 100 | 44 |
| T+47.231s | 47.23 | R1 (198.18.1.1) -> 224.0.0.5 | LS Update: 1 LSA(s) | 88 | 45 |
| T+47.262s | 47.26 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 1 LSA(s) | 88 | 46 |
| T+47.641s | 47.64 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 47 |
| T+49.682s | 49.68 | R1 (198.18.1.1) -> 224.0.0.5 | LS Acknowledge: 3 LSA(s) | 84 | 48 |
| T+49.683s | 49.68 | R2 (198.18.2.2) -> 224.0.0.5 | LS Acknowledge: 2 LSA(s) | 64 | 49 |
| T+55.396s | 55.40 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 52 |
| T+56.939s | 56.94 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 54 |
| T+64.893s | 64.89 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 56 |
| T+66.470s | 66.47 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 57 |
| T+74.555s | 74.55 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 60 |
| T+75.481s | 75.48 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 61 |
| T+83.940s | 83.94 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 64 |
| T+84.832s | 84.83 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 65 |
| T+93.806s | 93.81 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 68 |
| T+94.321s | 94.32 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 69 |
| T+103.420s | 103.42 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 73 |
| T+103.901s | 103.90 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 0.0.0.0 | 48 | 74 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 0.91 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 5 | name-01, name-02 |

### Traffic patterns

3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 263 bps, 64% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 3.3 KB | 64.2% | 263 bps | 3.3 KB / 0 B |
| 198.18.0.2 | OSPF | Other IP | 1 | 1 | 1.9 KB | 35.8% | 381 bps | 1.4 KB / 514 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.1: | 198.18.0.2 | OSPF | Other IP | 19 | 1.9 KB | 40.0 s | 381 bps | ip.addr==198.18.0.1 && ip.addr==198.18.0.2 |
| 198.18.0.2: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 16 | 1.8 KB | 97.0 s | 149 bps | ip.addr==198.18.0.2 && ip.addr==224.0.0.5 |
| 198.18.0.1: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 14 | 1.6 KB | 103.9 s | 124 bps | ip.addr==198.18.0.1 && ip.addr==224.0.0.5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R1 | Ethernet0/0 | 02:00:5e:00:00:02 |
| - | CDP | R2 | Ethernet0/0 | 02:00:5e:00:00:01 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-f4da4d5b",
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
  "packets": 75,
  "duration_s": 105.934,
  "bytes": 8626.0,
  "bytes_h": "8.4 KB",
  "start": "",
  "avg_pps": 0.7,
  "focus_packets": 75,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "warning",
   "category": "ospf",
   "title": "Network type mismatch (T+55.40 to T+103.42): R2 elects a DR, R1 never does",
   "detail": "From T+55.40 to T+103.42 R2 (198.18.2.2) names DR 198.18.0.2, BDR 198.18.0.1 in its hellos; R1 (198.18.1.1) always sends DR 0.0.0.0 / BDR 0.0.0.0, which is what a point-to-point interface does. Hello/dead still match, so the adjacency comes up FULL, but one side describes the link as a transit network (Network LSA) and the other as point-to-point. SPF's two-way check fails and the link carries no routes.",
   "evidence": "ospf.msg == 1 && ospf.hello.designated_router != 0.0.0.0",
   "frames": [
    52
   ],
   "metrics": {}
  },
  {
   "severity": "warning",
   "category": "ospf",
   "title": "New Network LSA 198.18.0.2 from R2",
   "detail": "At T+47.18 a Network LSA appears for the segment whose DR is 198.18.0.2. Only a DR on a broadcast/NBMA segment originates one.",
   "evidence": "ospf.lsa == 2 && ospf.lsa.id == 198.18.0.2",
   "frames": [
    43
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "breakdown",
   "title": "9 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.0), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update, OSPF LS Update (Network LSA), OSPF LS Acknowledge.",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Adjacency built at T+47.26; R1 sent its first DBD 9 times before an answer",
   "detail": "Exchange from T+47.176 to T+47.262 (86 ms): 6 LS Update, 5 DB Description, 2 LS Request. Master/slave: R2 (198.18.2.2) is master (higher router ID wins the MS bit), R1 (198.18.1.1) adopts its DD sequence 1179. MTU in the DBDs: 1500. Before that, R1 (198.18.1.1) sent the same DBD 9 times, every 4.8 s (T+7.18 to T+45.23): the 5 s retransmit interval. The neighbor was not ready to exchange yet (on a broadcast segment it waits out the 40 s wait timer before electing a DR).",
   "evidence": "ospf.msg >= 2",
   "frames": [
    31,
    35,
    36,
    37,
    38,
    39,
    40,
    41,
    42,
    43,
    44,
    45
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "3 conversation(s) across 2 service(s)",
   "detail": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 263 bps, 64% of bytes. Traffic by pattern: control plane / multicast hellos 64%, other IP 36%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R1 sends a hello every 9.4 s",
   "detail": "13 hellos, median gap 9.37 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.1",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R2 sends a hello every 9.6 s",
   "detail": "13 hellos, median gap 9.59 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.2",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "75 frames over 105.9 s (8.4 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      1.77,
      3.53,
      5.3,
      7.06,
      8.83,
      10.59,
      12.36,
      14.12,
      15.89,
      17.66,
      19.42,
      21.19,
      22.95,
      24.72,
      26.48,
      28.25,
      30.01,
      31.78,
      33.55,
      35.31,
      37.08,
      38.84,
      40.61,
      42.37,
      44.14,
      45.9,
      47.67,
      49.44,
      51.2,
      52.97,
      54.73,
      56.5,
      58.26,
      60.03,
      61.8,
      63.56,
      65.33,
      67.09,
      68.86,
      70.62,
      72.39,
      74.15,
      75.92,
      77.69,
      79.45,
      81.22,
      82.98,
      84.75,
      86.51,
      88.28,
      90.04,
      91.81,
      93.58,
      95.34,
      97.11,
      98.87,
      100.64,
      102.4,
      104.17
     ],
     "all": [
      3,
      0,
      0,
      2,
      4,
      1,
      2,
      0,
      0,
      3,
      1,
      1,
      1,
      0,
      1,
      2,
      1,
      2,
      0,
      0,
      3,
      1,
      1,
      1,
      0,
      2,
      15,
      0,
      3,
      0,
      0,
      2,
      2,
      0,
      1,
      0,
      1,
      2,
      0,
      0,
      1,
      0,
      2,
      1,
      0,
      1,
      0,
      1,
      1,
      1,
      0,
      1,
      0,
      3,
      1,
      0,
      0,
      1,
      2,
      1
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
     "bin_s": 1.766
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
       49,
       "65.3%"
      ],
      [
       "LOOP",
       21,
       "28.0%"
      ],
      [
       "CDP",
       5,
       "6.7%"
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
       "198.18.0.1 <-> 198.18.0.2",
       19,
       "1.9 KB"
      ],
      [
       "198.18.0.2 <-> 224.0.0.5",
       16,
       "1.8 KB"
      ],
      [
       "198.18.0.1 <-> 224.0.0.5",
       14,
       "1.6 KB"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       11,
       "660 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       10,
       "600 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02",
       3,
       "1.2 KB"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01",
       2,
       "816 B"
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
      "kind": "OSPF Hello (area 0.0.0.0)",
      "t": 0.0,
      "clock": "T+0.000s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 1,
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
          "text": "Identification: 0x0ff6 (4086)",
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
          "text": "Header Checksum: 0xb285 [validation disabled]",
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
      "t": 6.381,
      "clock": "T+6.381s",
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
          "text": "Identification: 0x118b (4491)",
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
          "text": "Header Checksum: 0xb0ef [validation disabled]",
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
      "t": 7.18,
      "clock": "T+7.180s",
      "from": "R1",
      "to": "R2",
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "frame": 9,
      "link": "",
      "len": 78,
      "summary": "Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.",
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
          "text": "Identification: 0x0ff9 (4089)",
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
          "text": "Header Checksum: 0x7caa [validation disabled]",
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
            "text": "Checksum: 0x9e8d [correct]",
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
            "text": "DD Sequence: 1387",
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
      "t": 47.178,
      "clock": "T+47.178s",
      "from": "R1",
      "to": "R2",
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "frame": 36,
      "link": "",
      "len": 318,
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
          "text": "Total Length: 304",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x100c (4108)",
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
          "text": "Header Checksum: 0x7ba7 [validation disabled]",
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
        "size": 284,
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
            "text": "Packet Length: 272",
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
            "text": "Checksum: 0x176a [correct]",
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
          "size": 248,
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
            "text": "DD Sequence: 1179",
            "pos": 62,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 48",
          "pos": 66,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0010 0111 = LS Age (seconds): 39",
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
            "text": "Sequence Number: 0x8000000d",
            "pos": 78,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x14d4",
            "pos": 82,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 48",
            "pos": 84,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 84",
          "pos": 86,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0011 0101 = LS Age (seconds): 309",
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
            "text": "Sequence Number: 0x8000000e",
            "pos": 98,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x4324",
            "pos": 102,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 84",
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
            "text": ".000 0101 1010 0111 = LS Age (seconds): 1447",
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
            "text": ".000 0101 0111 1100 = LS Age (seconds): 1404",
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
            "text": "Link State ID: 198.18.4.2",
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
            "text": "Sequence Number: 0x80000006",
            "pos": 138,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x9f56",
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
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 146,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0100 0111 0101 = LS Age (seconds): 1141",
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
            "text": "Link State ID: 198.18.5.4",
            "pos": 150,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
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
            "text": "Checksum: 0x1702",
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
            "text": ".000 0100 1010 0110 = LS Age (seconds): 1190",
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
            "text": "Advertising Router: 198.18.3.3",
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
            "text": "Checksum: 0xda36",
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
            "text": ".000 0100 0111 0101 = LS Age (seconds): 1141",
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
            "text": "Advertising Router: 198.18.1.1",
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
            "text": "Checksum: 0x30c3",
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
            "text": ".000 0101 1010 0111 = LS Age (seconds): 1447",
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
            "text": "Advertising Router: 198.18.3.3",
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
            "text": "Checksum: 0x8f66",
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
            "text": ".000 0101 0111 0011 = LS Age (seconds): 1395",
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
            "text": "Link State ID: 198.18.7.0",
            "pos": 230,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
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
            "text": "Checksum: 0x7e78",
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
            "text": ".000 0100 1010 0110 = LS Age (seconds): 1190",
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
            "text": "Advertising Router: 198.18.3.3",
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
            "text": "Checksum: 0xa63e",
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
            "text": ".000 0011 0111 1011 = LS Age (seconds): 891",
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
            "text": "Link State ID: 198.18.8.0",
            "pos": 270,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 274,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 278,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x3935",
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
            "text": ".000 0011 1010 0010 = LS Age (seconds): 930",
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
            "text": "Advertising Router: 198.18.3.3",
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
            "text": "Checksum: 0xfc69",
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
          "text": "OSPF LLS Data Block",
          "pos": 306,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 306,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 308,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 310,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 310,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 312,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 314,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 314,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 314,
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
      "t": 47.179,
      "clock": "T+47.179s",
      "from": "R1",
      "to": "R2",
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "frame": 38,
      "link": "",
      "len": 70,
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
          "text": "Total Length: 56",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x100d (4109)",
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
          "text": "Header Checksum: 0x7c9e [validation disabled]",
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
        "size": 36,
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
            "text": "Packet Length: 36",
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
            "text": "Checksum: 0xf3cd [correct]",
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
            "text": "Link State ID: 198.18.2.2",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
            "pos": 66,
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
      "t": 47.18,
      "clock": "T+47.180s",
      "from": "R1",
      "to": "R2",
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "frame": 39,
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
          "text": "Identification: 0x100e (4110)",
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
          "text": "Header Checksum: 0x7c95 [validation disabled]",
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
            "text": "Checksum: 0x9f63 [correct]",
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
            "text": "DD Sequence: 1180",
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
      "kind": "OSPF LS Update",
      "t": 47.18,
      "clock": "T+47.180s",
      "from": "R2",
      "to": "R1",
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "frame": 40,
      "link": "",
      "len": 134,
      "summary": "Carries full LSAs. The only message that actually changes a database.",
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
          "text": "Total Length: 120",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x11a9 (4521)",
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
          "text": "Header Checksum: 0x7ac2 [validation disabled]",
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
        "size": 100,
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
            "text": "Packet Length: 100",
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
            "text": "Checksum: 0x8dd6 [correct]",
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
          "size": 76,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 1",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 72",
            "pos": 62,
            "size": 72,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0010 1000 = LS Age (seconds): 40",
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
              "text": "Sequence Number: 0x8000000f",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xeeab",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 72",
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
              "text": "Number of Links: 4",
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
              "text": "Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10",
              "pos": 122,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.0 - IP network/subnet number",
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
                "text": "0 Metric: 10",
                "pos": 132,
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
      "kind": "OSPF LS Update (Network LSA)",
      "t": 47.185,
      "clock": "T+47.185s",
      "from": "R2",
      "to": "224.0.0.5",
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "frame": 43,
      "link": "",
      "len": 94,
      "summary": "Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.",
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
          "text": "Total Length: 80",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x11ac (4524)",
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
          "text": "Header Checksum: 0xb0e2 [validation disabled]",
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
        "size": 60,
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
            "text": "Packet Length: 60",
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
            "text": "Checksum: 0x7a39 [correct]",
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
          "size": 36,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 1",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 2 (Network-LSA), len 32",
            "pos": 62,
            "size": 32,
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
              "text": "LS Type: Network-LSA (2)",
              "pos": 65,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.0.2",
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
              "text": "Sequence Number: 0x80000001",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xbe4f",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 32",
              "pos": 80,
              "size": 2
             },
             {
              "name": "ospf.lsa.network.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 82,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.2.2",
              "pos": 86,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.1.1",
              "pos": 90,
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
      "n": 9,
      "kind": "OSPF LS Acknowledge",
      "t": 49.682,
      "clock": "T+49.682s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 48,
      "link": "",
      "len": 118,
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
          "text": "Total Length: 104",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x1012 (4114)",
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
          "text": "Header Checksum: 0xb265 [validation disabled]",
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
        "size": 84,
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
            "text": "Packet Length: 84",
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
            "text": "Checksum: 0x9cb3 [correct]",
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
          "text": "LSA-type 1 (Router-LSA), len 72",
          "pos": 58,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0010 1000 = LS Age (seconds): 40",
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
            "text": "Sequence Number: 0x8000000f",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xeeab",
            "pos": 74,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 72",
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
            "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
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
            "text": "Sequence Number: 0x80000001",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xbe4f",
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
          "text": "LSA-type 1 (Router-LSA), len 72",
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
            "text": "Link State ID: 198.18.2.2",
            "pos": 102,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.2",
            "pos": 106,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000010",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xa0df",
            "pos": 114,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 72",
            "pos": 116,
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
       "T+0.000s",
       "OSPF Hello (area 0.0.0.0)",
       "R1 -> 224.0.0.5",
       114,
       1
      ],
      [
       2,
       "T+6.381s",
       "OSPF Hello (area 0.0.0.0)",
       "R2 -> 224.0.0.5",
       114,
       4
      ],
      [
       3,
       "T+7.180s",
       "OSPF DB Description (I/M/MS: start)",
       "R1 -> R2",
       78,
       9
      ],
      [
       4,
       "T+47.178s",
       "OSPF DB Description (summary)",
       "R1 -> R2",
       318,
       36
      ],
      [
       5,
       "T+47.179s",
       "OSPF LS Request",
       "R1 -> R2",
       70,
       38
      ],
      [
       6,
       "T+47.180s",
       "OSPF DB Description (empty)",
       "R1 -> R2",
       78,
       39
      ],
      [
       7,
       "T+47.180s",
       "OSPF LS Update",
       "R2 -> R1",
       134,
       40
      ],
      [
       8,
       "T+47.185s",
       "OSPF LS Update (Network LSA)",
       "R2 -> 224.0.0.5",
       94,
       43
      ],
      [
       9,
       "T+49.682s",
       "OSPF LS Acknowledge",
       "R1 -> 224.0.0.5",
       118,
       48
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 49 OSPF packet(s): 26 Hello, 13 DB Description, 6 LS Update, 2 LS Request, 2 LS Acknowledge.",
   "data": {
    "names": {
     "198.18.1.1": "R1 (198.18.1.1)",
     "198.18.2.2": "R2 (198.18.2.2)"
    },
    "messages": [
     {
      "no": 1,
      "epoch": 1795996800.0,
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
      "t": 0.0
     },
     {
      "no": 4,
      "epoch": 1795996806.3808,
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
      "t": 6.3808
     },
     {
      "no": 6,
      "epoch": 1795996807.1758,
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
      "t": 7.1758
     },
     {
      "no": 7,
      "epoch": 1795996807.1772,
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
      "t": 7.1772
     },
     {
      "no": 8,
      "epoch": 1795996807.1785,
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
      "t": 7.1785
     },
     {
      "no": 9,
      "epoch": 1795996807.1796,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 7.1796
     },
     {
      "no": 10,
      "epoch": 1795996809.5313,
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
      "t": 9.5313
     },
     {
      "no": 12,
      "epoch": 1795996811.7944,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 11.7944
     },
     {
      "no": 13,
      "epoch": 1795996816.6082,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 16.6082
     },
     {
      "no": 15,
      "epoch": 1795996817.1528,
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
      "t": 17.1528
     },
     {
      "no": 16,
      "epoch": 1795996818.9204,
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
      "t": 18.9204
     },
     {
      "no": 18,
      "epoch": 1795996821.5199,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 21.5199
     },
     {
      "no": 19,
      "epoch": 1795996826.4647,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 26.4647
     },
     {
      "no": 21,
      "epoch": 1795996826.8357,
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
      "t": 26.8357
     },
     {
      "no": 22,
      "epoch": 1795996828.643,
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
      "t": 28.643
     },
     {
      "no": 24,
      "epoch": 1795996831.2455,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 31.2455
     },
     {
      "no": 25,
      "epoch": 1795996835.8714,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 35.8714
     },
     {
      "no": 26,
      "epoch": 1795996835.9579,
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
      "t": 35.9579
     },
     {
      "no": 28,
      "epoch": 1795996837.7862,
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
      "t": 37.7862
     },
     {
      "no": 29,
      "epoch": 1795996840.4182,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 40.4182
     },
     {
      "no": 31,
      "epoch": 1795996845.2298,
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
      "ddseq": "1387",
      "i": true,
      "m": true,
      "ms": true,
      "t": 45.2298
     },
     {
      "no": 32,
      "epoch": 1795996845.825,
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
      "t": 45.825
     },
     {
      "no": 35,
      "epoch": 1795996847.1765,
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
      "ddseq": "1179",
      "i": true,
      "m": true,
      "ms": true,
      "t": 47.1765
     },
     {
      "no": 36,
      "epoch": 1795996847.1776,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "272",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 39,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "48"
       },
       {
        "age": 1447,
        "type": 1,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x8000000a",
        "len": "48"
       },
       {
        "age": 309,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x8000000e",
        "len": "84"
       },
       {
        "age": 1404,
        "type": 2,
        "id": "198.18.4.2",
        "adv": "198.18.2.2",
        "seq": "0x80000006",
        "len": "32"
       },
       {
        "age": 1141,
        "type": 3,
        "id": "198.18.5.4",
        "adv": "198.18.1.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1190,
        "type": 3,
        "id": "198.18.5.4",
        "adv": "198.18.3.3",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1141,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.1.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1447,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.3.3",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1395,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.1.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 1190,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.3.3",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 891,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.1.1",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 930,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "1179",
      "i": false,
      "m": true,
      "ms": false,
      "t": 47.1776
     },
     {
      "no": 37,
      "epoch": 1795996847.1785,
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "72",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 309,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000c",
        "len": "60"
       },
       {
        "age": 39,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x8000000f",
        "len": "72"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "1180",
      "i": false,
      "m": false,
      "ms": true,
      "t": 47.1785
     },
     {
      "no": 38,
      "epoch": 1795996847.1793,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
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
        "id": "198.18.2.2",
        "adv": "198.18.2.2"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 47.1793
     },
     {
      "no": 39,
      "epoch": 1795996847.1795,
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
      "ddseq": "1180",
      "i": false,
      "m": false,
      "ms": false,
      "t": 47.1795
     },
     {
      "no": 40,
      "epoch": 1795996847.1799,
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "100",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 40,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x8000000f",
        "len": "72",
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
      "t": 47.1799
     },
     {
      "no": 41,
      "epoch": 1795996847.1801,
      "src": "198.18.0.2",
      "dst": "198.18.0.1",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
        "id": "198.18.1.1",
        "adv": "198.18.1.1"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 47.1801
     },
     {
      "no": 42,
      "epoch": 1795996847.1814,
      "src": "198.18.0.1",
      "dst": "198.18.0.2",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
      "plen": "76",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 40,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "48",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.1",
          "data": "255.255.255.255",
          "metric": "1"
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
      "t": 47.1814
     },
     {
      "no": 43,
      "epoch": 1795996847.1847,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
        "seq": "0x80000001",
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
      "t": 47.1847
     },
     {
      "no": 44,
      "epoch": 1795996847.2292,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
      "plen": "100",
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
        "seq": "0x80000010",
        "len": "72",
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
          "type": "transit",
          "id": "198.18.0.2",
          "data": "198.18.0.2",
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
      "t": 47.2292
     },
     {
      "no": 45,
      "epoch": 1795996847.2313,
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
        "seq": "0x8000000e",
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
      "t": 47.2313
     },
     {
      "no": 46,
      "epoch": 1795996847.2623,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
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
        "age": 2,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000e",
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
      "t": 47.2623
     },
     {
      "no": 47,
      "epoch": 1795996847.6414,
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
      "t": 47.6414
     },
     {
      "no": 48,
      "epoch": 1795996849.6819,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.1",
      "area": "0.0.0.0",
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
        "age": 40,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x8000000f",
        "len": "72"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x80000010",
        "len": "72"
       },
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
        "seq": "0x80000001",
        "len": "32"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 49.6819
     },
     {
      "no": 49,
      "epoch": 1795996849.6826,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.2",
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
        "age": 40,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "48"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000e",
        "len": "60"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 49.6826
     },
     {
      "no": 52,
      "epoch": 1795996855.396,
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
      "t": 55.396
     },
     {
      "no": 54,
      "epoch": 1795996856.9391,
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
      "t": 56.9391
     },
     {
      "no": 56,
      "epoch": 1795996864.8929,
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
      "t": 64.8929
     },
     {
      "no": 57,
      "epoch": 1795996866.4703,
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
      "t": 66.4703
     },
     {
      "no": 60,
      "epoch": 1795996874.555,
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
      "t": 74.555
     },
     {
      "no": 61,
      "epoch": 1795996875.4809,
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
      "t": 75.4809
     },
     {
      "no": 64,
      "epoch": 1795996883.9404,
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
      "t": 83.9404
     },
     {
      "no": 65,
      "epoch": 1795996884.8324,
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
      "t": 84.8324
     },
     {
      "no": 68,
      "epoch": 1795996893.8056,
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
      "t": 93.8056
     },
     {
      "no": 69,
      "epoch": 1795996894.321,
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
      "t": 94.321
     },
     {
      "no": 73,
      "epoch": 1795996903.4203,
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
      "t": 103.4203
     },
     {
      "no": 74,
      "epoch": 1795996903.9009,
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
      "t": 103.9009
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.1",
      "name": "R1 (198.18.1.1)",
      "ip": "198.18.0.1",
      "n": 13,
      "cadence": 9.3704,
      "segments": [
       {
        "first": 0.0,
        "last": 103.9009,
        "n": 13,
        "no": 1,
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
       0.0,
       7.1772,
       9.5313,
       18.9204,
       28.643,
       37.7862,
       47.6414,
       56.9391,
       66.4703,
       75.4809,
       84.8324,
       94.321,
       103.9009
      ]
     },
     {
      "rid": "198.18.2.2",
      "name": "R2 (198.18.2.2)",
      "ip": "198.18.0.2",
      "n": 13,
      "cadence": 9.5928,
      "segments": [
       {
        "first": 6.3808,
        "last": 45.825,
        "n": 7,
        "no": 4,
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
       },
       {
        "first": 55.396,
        "last": 103.4203,
        "n": 6,
        "no": 52,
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
       }
      ],
      "times": [
       6.3808,
       7.1758,
       7.1785,
       17.1528,
       26.8357,
       35.9579,
       45.825,
       55.396,
       64.8929,
       74.555,
       83.9404,
       93.8056,
       103.4203
      ]
     }
    ],
    "builds": [
     {
      "start": 47.1765,
      "end": 47.2623,
      "counts": {
       "LS Update": 6,
       "DB Description": 5,
       "LS Request": 2
      },
      "frames": [
       31,
       35,
       36,
       37,
       38,
       39,
       40,
       41,
       42,
       43,
       44,
       45
      ],
      "retransmit": {
       "rid": "198.18.1.1",
       "n": 9,
       "first": 7.1796,
       "last": 45.2298,
       "gap": 4.7962,
       "seq": "1387"
      },
      "master": "198.18.2.2",
      "slave": "198.18.1.1",
      "ddseq": "1179",
      "mtu": [
       "1500"
      ],
      "first_dbd": 45.2298,
      "init_from": [
       "198.18.1.1",
       "198.18.2.2"
      ],
      "lsas": [
       {
        "t": 47.1799,
        "from": "198.18.2.2",
        "no": 40,
        "age": 40,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x8000000f",
        "len": "72",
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
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         }
        ]
       },
       {
        "t": 47.1814,
        "from": "198.18.1.1",
        "no": 42,
        "age": 40,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "48",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.1",
          "data": "255.255.255.255",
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
        "t": 47.1847,
        "from": "198.18.2.2",
        "no": 43,
        "age": 1,
        "type": 2,
        "id": "198.18.0.2",
        "adv": "198.18.2.2",
        "seq": "0x80000001",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 47.2292,
        "from": "198.18.2.2",
        "no": 44,
        "age": 1,
        "type": 1,
        "id": "198.18.2.2",
        "adv": "198.18.2.2",
        "seq": "0x80000010",
        "len": "72",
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
          "type": "transit",
          "id": "198.18.0.2",
          "data": "198.18.0.2",
          "metric": "10"
         }
        ]
       },
       {
        "t": 47.2313,
        "from": "198.18.1.1",
        "no": 45,
        "age": 1,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000e",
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
       },
       {
        "t": 47.2623,
        "from": "198.18.2.2",
        "no": 46,
        "age": 2,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000e",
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
      "start": 49.6819,
      "end": 49.6826,
      "counts": {
       "LS Acknowledge": 2
      },
      "frames": [
       48,
       49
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
       "T+0.00",
       "T+103.90",
       13,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "198.18.2.2"
      ],
      [
       "R2 (198.18.2.2)",
       "T+6.38",
       "T+45.83",
       7,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "198.18.1.1"
      ],
      [
       "R2 (198.18.2.2)",
       "T+55.40",
       "T+103.42",
       6,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.2 / 198.18.0.1",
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
       "T+47.18",
       "R2 (198.18.2.2)",
       "Router 198.18.2.2",
       "198.18.2.2",
       "0x8000000f",
       40,
       "newer copy, replaces the old one; links: stub 198.18.2.2, stub 198.18.9.0, transit 198.18.4.2, stub 198.18.0.0",
       40
      ],
      [
       "T+47.18",
       "R1 (198.18.1.1)",
       "Router 198.18.1.1",
       "198.18.1.1",
       "0x8000000d",
       40,
       "newer copy, replaces the old one; links: stub 198.18.1.1, stub 198.18.0.0",
       42
      ],
      [
       "T+47.18",
       "R2 (198.18.2.2)",
       "Network 198.18.0.2/255.255.255.0",
       "198.18.2.2",
       "0x80000001",
       1,
       "brand new (first sequence number)",
       43
      ],
      [
       "T+47.23",
       "R2 (198.18.2.2)",
       "Router 198.18.2.2",
       "198.18.2.2",
       "0x80000010",
       1,
       "newer copy, replaces the old one; links: stub 198.18.2.2, stub 198.18.9.0, transit 198.18.4.2, transit 198.18.0.2",
       44
      ],
      [
       "T+47.23",
       "R1 (198.18.1.1)",
       "Router 198.18.1.1",
       "198.18.1.1",
       "0x8000000e",
       1,
       "newer copy, replaces the old one; links: stub 198.18.1.1, p2p 198.18.2.2, stub 198.18.0.0",
       45
      ],
      [
       "T+47.26",
       "R2 (198.18.2.2)",
       "Router 198.18.1.1",
       "198.18.1.1",
       "0x8000000e",
       2,
       "newer copy, replaces the old one; links: stub 198.18.1.1, p2p 198.18.2.2, stub 198.18.0.0",
       46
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
       "T+0.000s",
       "0.00",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       1
      ],
      [
       "T+6.381s",
       "6.38",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       4
      ],
      [
       "T+7.176s",
       "7.18",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "44",
       6
      ],
      [
       "T+7.177s",
       "7.18",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       7
      ],
      [
       "T+7.179s",
       "7.18",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       8
      ],
      [
       "T+7.180s",
       "7.18",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       9
      ],
      [
       "T+9.531s",
       "9.53",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       10
      ],
      [
       "T+11.794s",
       "11.79",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       12
      ],
      [
       "T+16.608s",
       "16.61",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       13
      ],
      [
       "T+17.153s",
       "17.15",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       15
      ],
      [
       "T+18.920s",
       "18.92",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       16
      ],
      [
       "T+21.520s",
       "21.52",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       18
      ],
      [
       "T+26.465s",
       "26.46",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       19
      ],
      [
       "T+26.836s",
       "26.84",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       21
      ],
      [
       "T+28.643s",
       "28.64",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       22
      ],
      [
       "T+31.245s",
       "31.25",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       24
      ],
      [
       "T+35.871s",
       "35.87",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       25
      ],
      [
       "T+35.958s",
       "35.96",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       26
      ],
      [
       "T+37.786s",
       "37.79",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       28
      ],
      [
       "T+40.418s",
       "40.42",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       29
      ],
      [
       "T+45.230s",
       "45.23",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1387 I M MS",
       "32",
       31
      ],
      [
       "T+45.825s",
       "45.83",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       32
      ],
      [
       "T+47.176s",
       "47.18",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "DB Description: DD seq 1179 I M MS",
       "32",
       35
      ],
      [
       "T+47.178s",
       "47.18",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1179 M",
       "272",
       36
      ],
      [
       "T+47.178s",
       "47.18",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "DB Description: DD seq 1180 MS",
       "72",
       37
      ],
      [
       "T+47.179s",
       "47.18",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "LS Request: 1 request(s)",
       "36",
       38
      ],
      [
       "T+47.180s",
       "47.18",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "DB Description: DD seq 1180",
       "32",
       39
      ],
      [
       "T+47.180s",
       "47.18",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "LS Update: 1 LSA(s)",
       "100",
       40
      ],
      [
       "T+47.180s",
       "47.18",
       "R2 (198.18.2.2) -> 198.18.0.1",
       "LS Request: 1 request(s)",
       "36",
       41
      ],
      [
       "T+47.181s",
       "47.18",
       "R1 (198.18.1.1) -> 198.18.0.2",
       "LS Update: 1 LSA(s)",
       "76",
       42
      ],
      [
       "T+47.185s",
       "47.18",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "60",
       43
      ],
      [
       "T+47.229s",
       "47.23",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "100",
       44
      ],
      [
       "T+47.231s",
       "47.23",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "88",
       45
      ],
      [
       "T+47.262s",
       "47.26",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "88",
       46
      ],
      [
       "T+47.641s",
       "47.64",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       47
      ],
      [
       "T+49.682s",
       "49.68",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "LS Acknowledge: 3 LSA(s)",
       "84",
       48
      ],
      [
       "T+49.683s",
       "49.68",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Acknowledge: 2 LSA(s)",
       "64",
       49
      ],
      [
       "T+55.396s",
       "55.40",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       52
      ],
      [
       "T+56.939s",
       "56.94",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       54
      ],
      [
       "T+64.893s",
       "64.89",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       56
      ],
      [
       "T+66.470s",
       "66.47",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       57
      ],
      [
       "T+74.555s",
       "74.55",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       60
      ],
      [
       "T+75.481s",
       "75.48",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       61
      ],
      [
       "T+83.940s",
       "83.94",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       64
      ],
      [
       "T+84.832s",
       "84.83",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       65
      ],
      [
       "T+93.806s",
       "93.81",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       68
      ],
      [
       "T+94.321s",
       "94.32",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       69
      ],
      [
       "T+103.420s",
       "103.42",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       73
      ],
      [
       "T+103.901s",
       "103.90",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 0.0.0.0",
       "48",
       74
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 0.91 s.",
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
     "packets": 49,
     "hello_s": 0.91,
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
   "summary": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 263 bps, 64% of bytes.",
   "data": {
    "conversations": 3,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 3420.0,
      "share_pct": 64.2,
      "rate_bps": 263.328
     },
     {
      "server": "198.18.0.2",
      "service": "OSPF",
      "pattern": "Other IP",
      "flows": 1,
      "clients": 1,
      "bytes": 1906.0,
      "share_pct": 35.8,
      "rate_bps": 381.1598
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 64.2,
     "Other IP": 35.8
    },
    "rtp": [],
    "headline": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 263 bps, 64% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 64%, other IP 36%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 3.3 KB (64%), 263 bps",
     "198.18.0.2 OSPF: other IP, 1 conversation(s), 1.9 KB (36%), 381 bps"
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
       "3.3 KB",
       "64.2%",
       "263 bps",
       "3.3 KB / 0 B"
      ],
      [
       "198.18.0.2",
       "OSPF",
       "Other IP",
       1,
       1,
       "1.9 KB",
       "35.8%",
       "381 bps",
       "1.4 KB / 514 B"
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
       "198.18.0.1:",
       "198.18.0.2",
       "OSPF",
       "Other IP",
       19,
       "1.9 KB",
       "40.0 s",
       "381 bps",
       "ip.addr==198.18.0.1 && ip.addr==198.18.0.2"
      ],
      [
       "198.18.0.2:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       16,
       "1.8 KB",
       "97.0 s",
       "149 bps",
       "ip.addr==198.18.0.2 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.1:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       14,
       "1.6 KB",
       "103.9 s",
       "124 bps",
       "ip.addr==198.18.0.1 && ip.addr==224.0.0.5"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "",
   "data": {
    "names": {
     "02:00:5e:00:00:02": "R1",
     "02:00:5e:00:00:01": "R2"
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
  "headline": "Packet breakdown: 9 packets, 8 kinds of message (OSPF)",
  "points": [
   "Network type mismatch (T+55.40 to T+103.42): R2 elects a DR, R1 never does",
   "New Network LSA 198.18.0.2 from R2",
   "Adjacency built at T+47.26; R1 sent its first DBD 9 times before an answer"
  ],
  "cause": "",
  "counts": {
   "critical": 0,
   "warning": 2,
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
