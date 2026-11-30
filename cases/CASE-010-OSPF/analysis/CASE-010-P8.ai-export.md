# Packet capture analysis: Packet breakdown: 11 packets, 10 kinds of message (OSPF)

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

- Source: capture-12526191 (pcap)
- Packets: 78, duration 130.548 s, 9.4 KB

## Verdict (engine)

**info**: Packet breakdown: 11 packets, 10 kinds of message (OSPF)

- R4 silent for 53.70 s (dead 40 s)
- Flooding at T+35.79: 4 LSA(s) updated
- Adjacency built at T+91.14: database exchange in 126 ms
- Flooding at T+97.33: 1 LSA(s) updated
- Flooding at T+117.94: 2 LSA(s) updated

Key numbers: Frames 78; Duration 130.5 s; OSPF routers 2; OSPF packets 47; LSAs flooded 21; LSAs flushed 4; Critical findings 1

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[critical] R4 silent for 53.70 s (dead 40 s)** (ospf)
   Last hello from R4 (198.18.1.4) at T+37.43, next at T+91.14. Its neighbor's dead timer ran out at T+77.43 and the adjacency went down.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.4`
2. **[info] 11 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.1), OSPF LS Update (Type 3 summary), OSPF LS Acknowledge, OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update (Network LSA), OSPF LS Update, OSPF LS Update (flush, MaxAge).
   Filter: `ospf`
3. **[info] Flooding at T+35.79: 4 LSA(s) updated** (ospf)
   T+35.792 to T+35.792: 1 LS Update. New or refreshed: Summary (Type 3) 198.18.3.3 seq 0x80000007, Summary (Type 3) 198.18.4.0 (adv 198.18.3.3) seq 0x80000007, Summary (Type 3) 198.18.5.2 (adv 198.18.3.3) seq 0x80000007, Summary (Type 3) 198.18.6.0 (adv 198.18.3.3) seq 0x80000007. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 17
4. **[info] Adjacency built at T+91.14: database exchange in 126 ms** (ospf)
   Exchange from T+91.139 to T+91.265 (126 ms): 6 LS Update, 5 DB Description, 2 LS Request. Master/slave: R4 (198.18.1.4) is master (higher router ID wins the MS bit), R1 (198.18.2.1) adopts its DD sequence 8047. MTU in the DBDs: 1500.
   Filter: `ospf.msg >= 2` · frames 41, 43, 44, 45, 46, 47, 48, 49
5. **[info] Flooding at T+97.33: 1 LSA(s) updated** (ospf)
   T+97.334 to T+97.334: 1 LS Update. New or refreshed: Router 198.18.1.4 seq 0x8000001d. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 59
6. **[info] Flooding at T+117.94: 2 LSA(s) updated** (ospf)
   T+117.941 to T+117.941: 1 LS Update. New or refreshed: Summary (Type 3) 198.18.2.1 seq 0x80000007, Summary (Type 3) 198.18.6.0 (adv 198.18.2.1) seq 0x80000007. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 71
7. **[info] 3 conversation(s) across 2 service(s)** (flows)
   3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 275 bps, 73% of bytes. Traffic by pattern: control plane / multicast hellos 73%, other IP 27%.
   Filter: `ip`
8. **[ok] R4 sends a hello every 9.4 s** (ospf)
   11 hellos, median gap 9.38 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.4`
9. **[ok] R1 sends a hello every 9.4 s** (ospf)
   15 hellos, median gap 9.43 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.1`

## Details by area

### Capture overview

78 frames over 130.5 s (9.4 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 47 | 60.3% |
| LOOP | 26 | 33.3% |
| CDP | 5 | 6.4% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.1 <-> 224.0.0.5 | 20 | 2.3 KB |
| 198.18.0.4 <-> 224.0.0.5 | 16 | 2.0 KB |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 13 | 780 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 13 | 780 B |
| 198.18.0.1 <-> 198.18.0.4 | 11 | 1.6 KB |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 3 | 1.2 KB |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 2 | 816 B |

### Packet breakdown

11 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+0.000s | OSPF Hello (area 0.0.0.1) | R4 -> 224.0.0.5 | 114 | 1 |
| 2 | T+1.310s | OSPF Hello (area 0.0.0.1) | R1 -> 224.0.0.5 | 114 | 2 |
| 3 | T+35.792s | OSPF LS Update (Type 3 summary) | R4 -> 224.0.0.5 | 174 | 17 |
| 4 | T+38.293s | OSPF LS Acknowledge | R1 -> 224.0.0.5 | 138 | 20 |
| 5 | T+91.139s | OSPF DB Description (I/M/MS: start) | R4 -> R1 | 78 | 41 |
| 6 | T+91.141s | OSPF DB Description (summary) | R1 -> R4 | 418 | 44 |
| 7 | T+91.143s | OSPF LS Request | R1 -> R4 | 94 | 46 |
| 8 | T+91.143s | OSPF DB Description (empty) | R1 -> R4 | 78 | 47 |
| 9 | T+91.144s | OSPF LS Update (Network LSA) | R4 -> R1 | 218 | 48 |
| 10 | T+91.188s | OSPF LS Update | R4 -> 224.0.0.5 | 170 | 51 |
| 11 | T+91.258s | OSPF LS Update (flush, MaxAge) | R1 -> 224.0.0.5 | 146 | 53 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.1): R4 -> 224.0.0.5

T+0.000s (+0.000 s), frame 1, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x11e2 (4578) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x9396 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7c8a [correct] _(offset 46, 2 B)_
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
    - Designated Router: 198.18.0.1 _(offset 70, 4 B)_
    - Backup Designated Router: 198.18.0.4 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.2.1 _(offset 78, 4 B)_
  - OSPF LLS Data Block _(offset 82, 32 B)_
    - Checksum: 0x7fc4 _(offset 82, 2 B)_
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
      - Local Interface ID: 00000003 _(offset 98, 4 B)_
    - Unknown LLS TLV _(offset 102, 12 B)_
      - TLV Type: 32768 _(offset 102, 2 B)_
      - TLV Length: 8 _(offset 104, 2 B)_

#### #2 OSPF Hello (area 0.0.0.1): R1 -> 224.0.0.5

T+1.310s (+1.310 s), frame 2, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x10a8 (4264) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x94d3 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7c8a [correct] _(offset 46, 2 B)_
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
    - Designated Router: 198.18.0.1 _(offset 70, 4 B)_
    - Backup Designated Router: 198.18.0.4 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.1.4 _(offset 78, 4 B)_
  - OSPF LLS Data Block _(offset 82, 32 B)_
    - Checksum: 0x7fc4 _(offset 82, 2 B)_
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
      - Local Interface ID: 00000003 _(offset 98, 4 B)_
    - Unknown LLS TLV _(offset 102, 12 B)_
      - TLV Type: 32768 _(offset 102, 2 B)_
      - TLV Length: 8 _(offset 104, 2 B)_

#### #3 OSPF LS Update (Type 3 summary): R4 -> 224.0.0.5

T+35.792s (+35.792 s), frame 17, 174 bytes

Carries Type 3 summary LSAs: an ABR telling one area about the prefixes of another (prefix, mask, cost, no topology).

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 160 _(offset 16, 2 B)_
  - Identification: 0x11ef (4591) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x934d [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 140 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x50ff [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 116 B)_
    - Number of LSAs: 4 _(offset 58, 4 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 62, 28 B)_
      - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 62, 2 B)_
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
      - LS Type: Summary-LSA (IP network) (3) _(offset 65, 1 B)_
      - Link State ID: 198.18.3.3 _(offset 66, 4 B)_
      - Advertising Router: 198.18.3.3 _(offset 70, 4 B)_
      - Sequence Number: 0x80000007 _(offset 74, 4 B)_
      - Checksum: 0xa27b _(offset 78, 2 B)_
      - Length: 28 _(offset 80, 2 B)_
      - Netmask: 255.255.255.255 _(offset 82, 4 B)_
      - TOS: 0 _(offset 86, 1 B)_
      - Metric: 1 _(offset 87, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 90, 28 B)_
      - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 90, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 90, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 92, 1 B)_
        - 0... .... = DN: Not set _(offset 92, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 92, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 92, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 92, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 92, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 92, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 92, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 92, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 93, 1 B)_
      - Link State ID: 198.18.4.0 _(offset 94, 4 B)_
      - Advertising Router: 198.18.3.3 _(offset 98, 4 B)_
      - Sequence Number: 0x80000007 _(offset 102, 4 B)_
      - Checksum: 0x07f8 _(offset 106, 2 B)_
      - Length: 28 _(offset 108, 2 B)_
      - Netmask: 255.255.255.0 _(offset 110, 4 B)_
      - TOS: 0 _(offset 114, 1 B)_
      - Metric: 10 _(offset 115, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 118, 28 B)_
      - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 118, 2 B)_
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
      - LS Type: Summary-LSA (IP network) (3) _(offset 121, 1 B)_
      - Link State ID: 198.18.5.2 _(offset 122, 4 B)_
      - Advertising Router: 198.18.3.3 _(offset 126, 4 B)_
      - Sequence Number: 0x80000007 _(offset 130, 4 B)_
      - Checksum: 0x35e2 _(offset 134, 2 B)_
      - Length: 28 _(offset 136, 2 B)_
      - Netmask: 255.255.255.255 _(offset 138, 4 B)_
      - TOS: 0 _(offset 142, 1 B)_
      - Metric: 11 _(offset 143, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 146, 28 B)_
      - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 146, 2 B)_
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
      - Link State ID: 198.18.6.0 _(offset 150, 4 B)_
      - Advertising Router: 198.18.3.3 _(offset 154, 4 B)_
      - Sequence Number: 0x80000007 _(offset 158, 4 B)_
      - Checksum: 0xe41c _(offset 162, 2 B)_
      - Length: 28 _(offset 164, 2 B)_
      - Netmask: 255.255.255.0 _(offset 166, 4 B)_
      - TOS: 0 _(offset 170, 1 B)_
      - Metric: 20 _(offset 171, 3 B)_

#### #4 OSPF LS Acknowledge: R1 -> 224.0.0.5

T+38.293s (+38.293 s), frame 20, 138 bytes

LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 124 _(offset 16, 2 B)_
  - Identification: 0x10b1 (4273) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x94b2 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 104 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x5558 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 58, 20 B)_
    - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 58, 2 B)_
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
    - LS Type: Summary-LSA (IP network) (3) _(offset 61, 1 B)_
    - Link State ID: 198.18.3.3 _(offset 62, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 66, 4 B)_
    - Sequence Number: 0x80000007 _(offset 70, 4 B)_
    - Checksum: 0xa27b _(offset 74, 2 B)_
    - Length: 28 _(offset 76, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 78, 20 B)_
    - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 78, 2 B)_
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
    - LS Type: Summary-LSA (IP network) (3) _(offset 81, 1 B)_
    - Link State ID: 198.18.4.0 _(offset 82, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 86, 4 B)_
    - Sequence Number: 0x80000007 _(offset 90, 4 B)_
    - Checksum: 0x07f8 _(offset 94, 2 B)_
    - Length: 28 _(offset 96, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 98, 20 B)_
    - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 98, 2 B)_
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
    - LS Type: Summary-LSA (IP network) (3) _(offset 101, 1 B)_
    - Link State ID: 198.18.5.2 _(offset 102, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 106, 4 B)_
    - Sequence Number: 0x80000007 _(offset 110, 4 B)_
    - Checksum: 0x35e2 _(offset 114, 2 B)_
    - Length: 28 _(offset 116, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 118, 20 B)_
    - .000 0000 0000 0010 = LS Age (seconds): 2 _(offset 118, 2 B)_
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
    - LS Type: Summary-LSA (IP network) (3) _(offset 121, 1 B)_
    - Link State ID: 198.18.6.0 _(offset 122, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 126, 4 B)_
    - Sequence Number: 0x80000007 _(offset 130, 4 B)_
    - Checksum: 0xe41c _(offset 134, 2 B)_
    - Length: 28 _(offset 136, 2 B)_

#### #5 OSPF DB Description (I/M/MS: start): R4 -> R1

T+91.139s (+91.139 s), frame 41, 78 bytes

Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.1**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x1206 (4614) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x409b [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.1 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7e82 [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 8047 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #6 OSPF DB Description (summary): R1 -> R4

T+91.141s (+91.141 s), frame 44, 418 bytes

A page of the table of contents: LSA headers only (type, ID, advertising router, sequence, age), so the neighbor can see what it is missing.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 404 _(offset 16, 2 B)_
  - Identification: 0x10c3 (4291) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x408a [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 372 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x49b3 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 348 B)_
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
    - DD Sequence: 8047 _(offset 62, 4 B)_
  - LSA-type 1 (Router-LSA), len 36 _(offset 66, 20 B)_
    - .000 0000 0000 1101 = LS Age (seconds): 13 _(offset 66, 2 B)_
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
    - Link State ID: 198.18.2.1 _(offset 70, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 74, 4 B)_
    - Sequence Number: 0x8000000b _(offset 78, 4 B)_
    - Checksum: 0xf8e9 _(offset 82, 2 B)_
    - Length: 36 _(offset 84, 2 B)_
  - LSA-type 1 (Router-LSA), len 36 _(offset 86, 20 B)_
    - .000 0111 0001 1001 = LS Age (seconds): 1817 _(offset 86, 2 B)_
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
    - Link State ID: 198.18.3.3 _(offset 90, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 94, 4 B)_
    - Sequence Number: 0x8000000c _(offset 98, 4 B)_
    - Checksum: 0x8225 _(offset 102, 2 B)_
    - Length: 36 _(offset 104, 2 B)_
  - LSA-type 1 (Router-LSA), len 108 _(offset 106, 20 B)_
    - .000 0000 1001 1101 = LS Age (seconds): 157 _(offset 106, 2 B)_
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
    - Link State ID: 198.18.1.4 _(offset 110, 4 B)_
    - Advertising Router: 198.18.1.4 _(offset 114, 4 B)_
    - Sequence Number: 0x8000001a _(offset 118, 4 B)_
    - Checksum: 0x8e20 _(offset 122, 2 B)_
    - Length: 108 _(offset 124, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 126, 20 B)_
    - .000 0111 0001 1001 = LS Age (seconds): 1817 _(offset 126, 2 B)_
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
    - Link State ID: 198.18.7.3 _(offset 130, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 134, 4 B)_
    - Sequence Number: 0x80000008 _(offset 138, 4 B)_
    - Checksum: 0x4e8d _(offset 142, 2 B)_
    - Length: 32 _(offset 144, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 146, 20 B)_
    - .000 0111 1110 0110 = LS Age (seconds): 2022 _(offset 146, 2 B)_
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
    - Link State ID: 198.18.2.1 _(offset 150, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 154, 4 B)_
    - Sequence Number: 0x80000006 _(offset 158, 4 B)_
    - Checksum: 0x3df1 _(offset 162, 2 B)_
    - Length: 28 _(offset 164, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 166, 20 B)_
    - .000 0010 0010 0101 = LS Age (seconds): 549 _(offset 166, 2 B)_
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
    - Link State ID: 198.18.2.1 _(offset 170, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 174, 4 B)_
    - Sequence Number: 0x80000001 _(offset 178, 4 B)_
    - Checksum: 0xd344 _(offset 182, 2 B)_
    - Length: 28 _(offset 184, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 186, 20 B)_
    - .000 0010 0010 0011 = LS Age (seconds): 547 _(offset 186, 2 B)_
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
    - Link State ID: 198.18.5.2 _(offset 190, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 194, 4 B)_
    - Sequence Number: 0x80000001 _(offset 198, 4 B)_
    - Checksum: 0x7da8 _(offset 202, 2 B)_
    - Length: 28 _(offset 204, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 206, 20 B)_
    - .000 0000 0011 1001 = LS Age (seconds): 57 _(offset 206, 2 B)_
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
    - Link State ID: 198.18.5.2 _(offset 210, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 214, 4 B)_
    - Sequence Number: 0x80000007 _(offset 218, 4 B)_
    - Checksum: 0x35e2 _(offset 222, 2 B)_
    - Length: 28 _(offset 224, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 226, 20 B)_
    - .000 0010 0010 0011 = LS Age (seconds): 547 _(offset 226, 2 B)_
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
    - Link State ID: 198.18.3.3 _(offset 230, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 234, 4 B)_
    - Sequence Number: 0x80000001 _(offset 238, 4 B)_
    - Checksum: 0xb364 _(offset 242, 2 B)_
    - Length: 28 _(offset 244, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 246, 20 B)_
    - .000 0000 0011 1001 = LS Age (seconds): 57 _(offset 246, 2 B)_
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
    - Link State ID: 198.18.3.3 _(offset 250, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 254, 4 B)_
    - Sequence Number: 0x80000007 _(offset 258, 4 B)_
    - Checksum: 0xa27b _(offset 262, 2 B)_
    - Length: 28 _(offset 264, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 266, 20 B)_
    - .000 0000 0000 1101 = LS Age (seconds): 13 _(offset 266, 2 B)_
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
    - Link State ID: 198.18.1.4 _(offset 270, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 274, 4 B)_
    - Sequence Number: 0x80000001 _(offset 278, 4 B)_
    - Checksum: 0xe920 _(offset 282, 2 B)_
    - Length: 28 _(offset 284, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 286, 20 B)_
    - .000 0111 1110 0110 = LS Age (seconds): 2022 _(offset 286, 2 B)_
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
    - Link State ID: 198.18.6.0 _(offset 290, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 294, 4 B)_
    - Sequence Number: 0x80000006 _(offset 298, 4 B)_
    - Checksum: 0xbe55 _(offset 302, 2 B)_
    - Length: 28 _(offset 304, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 306, 20 B)_
    - .000 0000 0011 1001 = LS Age (seconds): 57 _(offset 306, 2 B)_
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
    - Link State ID: 198.18.6.0 _(offset 310, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 314, 4 B)_
    - Sequence Number: 0x80000007 _(offset 318, 4 B)_
    - Checksum: 0xe41c _(offset 322, 2 B)_
    - Length: 28 _(offset 324, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 326, 20 B)_
    - .000 0010 0010 0011 = LS Age (seconds): 547 _(offset 326, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 326, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 328, 1 B)_
      - 0... .... = DN: Not set _(offset 328, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 328, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 328, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 328, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 328, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 328, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 328, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 328, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 329, 1 B)_
    - Link State ID: 198.18.4.0 _(offset 330, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 334, 4 B)_
    - Sequence Number: 0x80000001 _(offset 338, 4 B)_
    - Checksum: 0xb350 _(offset 342, 2 B)_
    - Length: 28 _(offset 344, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 346, 20 B)_
    - .000 0000 0011 1001 = LS Age (seconds): 57 _(offset 346, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 346, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 348, 1 B)_
      - 0... .... = DN: Not set _(offset 348, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 348, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 348, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 348, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 348, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 348, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 348, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 348, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 349, 1 B)_
    - Link State ID: 198.18.4.0 _(offset 350, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 354, 4 B)_
    - Sequence Number: 0x80000007 _(offset 358, 4 B)_
    - Checksum: 0x07f8 _(offset 362, 2 B)_
    - Length: 28 _(offset 364, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 366, 20 B)_
    - .000 0000 0000 1101 = LS Age (seconds): 13 _(offset 366, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 366, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 368, 1 B)_
      - 0... .... = DN: Not set _(offset 368, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 368, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 368, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 368, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 368, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 368, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 368, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 368, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 369, 1 B)_
    - Link State ID: 198.18.7.0 _(offset 370, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 374, 4 B)_
    - Sequence Number: 0x80000001 _(offset 378, 4 B)_
    - Checksum: 0x9e50 _(offset 382, 2 B)_
    - Length: 28 _(offset 384, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 386, 20 B)_
    - .000 0000 0000 1101 = LS Age (seconds): 13 _(offset 386, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 386, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 388, 1 B)_
      - 0... .... = DN: Not set _(offset 388, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 388, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 388, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 388, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 388, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 388, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 388, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 388, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 389, 1 B)_
    - Link State ID: 198.18.8.0 _(offset 390, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 394, 4 B)_
    - Sequence Number: 0x80000001 _(offset 398, 4 B)_
    - Checksum: 0x0e52 _(offset 402, 2 B)_
    - Length: 28 _(offset 404, 2 B)_
  - OSPF LLS Data Block _(offset 406, 12 B)_
    - Checksum: 0xfff6 _(offset 406, 2 B)_
    - LLS Data Length: 12 bytes _(offset 408, 2 B)_
    - Extended options TLV _(offset 410, 8 B)_
      - TLV Type: 1 _(offset 410, 2 B)_
      - TLV Length: 4 _(offset 412, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 414, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 414, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 414, 4 B)_

#### #7 OSPF LS Request: R1 -> R4

T+91.143s (+91.143 s), frame 46, 94 bytes

I am missing these LSAs (or have older copies): send them. Type, Link State ID and advertising router for each.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 80 _(offset 16, 2 B)_
  - Identification: 0x10c4 (4292) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x41cd [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Request (3) _(offset 35, 1 B)_
    - Packet Length: 60 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7d9e [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - Link State Request _(offset 58, 12 B)_
    - LS Type: Router-LSA (1) _(offset 58, 4 B)_
    - Link State ID: 198.18.1.4 _(offset 62, 4 B)_
    - Advertising Router: 198.18.1.4 _(offset 66, 4 B)_
  - Link State Request _(offset 70, 12 B)_
    - LS Type: Network-LSA (2) _(offset 70, 4 B)_
    - Link State ID: 198.18.0.1 _(offset 74, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 78, 4 B)_
  - Link State Request _(offset 82, 12 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 82, 4 B)_
    - Link State ID: 198.18.0.0 _(offset 86, 4 B)_
    - Advertising Router: 198.18.3.3 _(offset 90, 4 B)_

#### #8 OSPF DB Description (empty): R1 -> R4

T+91.143s (+91.143 s), frame 47, 78 bytes

The slave's acknowledgement of a DBD, or the last page (M bit clear).

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x10c5 (4293) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x41dc [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x848e [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 8048 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #9 OSPF LS Update (Network LSA): R4 -> R1

T+91.144s (+91.144 s), frame 48, 218 bytes

Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.1**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 204 _(offset 16, 2 B)_
  - Identification: 0x120b (4619) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x400a [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.1 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 184 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x2bf9 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 160 B)_
    - Number of LSAs: 3 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 96 _(offset 62, 96 B)_
      - .000 0000 0011 0011 = LS Age (seconds): 51 _(offset 62, 2 B)_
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
      - Link State ID: 198.18.1.4 _(offset 66, 4 B)_
      - Advertising Router: 198.18.1.4 _(offset 70, 4 B)_
      - Sequence Number: 0x8000001b _(offset 74, 4 B)_
      - Checksum: 0x1220 _(offset 78, 2 B)_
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
      - Type: Stub     ID: 198.18.1.4         Data: 255.255.255.255 Metric: 1 _(offset 86, 12 B)_
        - Link ID: 198.18.1.4 - IP network/subnet number _(offset 86, 4 B)_
        - Link Data: 255.255.255.255 _(offset 90, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 1 _(offset 96, 2 B)_
      - Type: Stub     ID: 198.18.8.0      Data: 255.255.255.0   Metric: 1 _(offset 98, 12 B)_
        - Link ID: 198.18.8.0 - IP network/subnet number _(offset 98, 4 B)_
        - Link Data: 255.255.255.0 _(offset 102, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 106, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 107, 1 B)_
        - 0 Metric: 1 _(offset 108, 2 B)_
      - Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1 _(offset 110, 12 B)_
        - Link ID: 198.18.9.0 - IP network/subnet number _(offset 110, 4 B)_
        - Link Data: 255.255.255.0 _(offset 114, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 118, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 119, 1 B)_
        - 0 Metric: 1 _(offset 120, 2 B)_
      - Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1 _(offset 122, 12 B)_
        - Link ID: 198.18.10.0 - IP network/subnet number _(offset 122, 4 B)_
        - Link Data: 255.255.255.0 _(offset 126, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 130, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 131, 1 B)_
        - 0 Metric: 1 _(offset 132, 2 B)_
      - Type: Stub     ID: 198.18.11.0      Data: 255.255.255.0   Metric: 1 _(offset 134, 12 B)_
        - Link ID: 198.18.11.0 - IP network/subnet number _(offset 134, 4 B)_
        - Link Data: 255.255.255.0 _(offset 138, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 142, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 143, 1 B)_
        - 0 Metric: 1 _(offset 144, 2 B)_
      - Type: Transit  ID: 198.18.7.3       Data: 198.18.7.4       Metric: 10 _(offset 146, 12 B)_
        - Link ID: 198.18.7.3 - IP address of Designated Router _(offset 146, 4 B)_
        - Link Data: 198.18.7.4 _(offset 150, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 154, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 155, 1 B)_
        - 0 Metric: 10 _(offset 156, 2 B)_
    - LSA-type 2 (Network-LSA), len 32 _(offset 158, 32 B)_
      - .000 0000 1010 0000 = LS Age (seconds): 160 _(offset 158, 2 B)_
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
      - Link State ID: 198.18.0.1 _(offset 162, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 166, 4 B)_
      - Sequence Number: 0x80000007 _(offset 170, 4 B)_
      - Checksum: 0x0fd8 _(offset 174, 2 B)_
      - Length: 32 _(offset 176, 2 B)_
      - Netmask: 255.255.255.0 _(offset 178, 4 B)_
      - Attached Router: 198.18.2.1 _(offset 182, 4 B)_
      - Attached Router: 198.18.1.4 _(offset 186, 4 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 190, 28 B)_
      - .000 0000 0011 0100 = LS Age (seconds): 52 _(offset 190, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 190, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 192, 1 B)_
        - 0... .... = DN: Not set _(offset 192, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 192, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 192, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 192, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 192, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 192, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 192, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 192, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 193, 1 B)_
      - Link State ID: 198.18.0.0 _(offset 194, 4 B)_
      - Advertising Router: 198.18.3.3 _(offset 198, 4 B)_
      - Sequence Number: 0x80000001 _(offset 202, 4 B)_
      - Checksum: 0x15ca _(offset 206, 2 B)_
      - Length: 28 _(offset 208, 2 B)_
      - Netmask: 255.255.255.0 _(offset 210, 4 B)_
      - TOS: 0 _(offset 214, 1 B)_
      - Metric: 30 _(offset 215, 3 B)_

#### #10 OSPF LS Update: R4 -> 224.0.0.5

T+91.188s (+91.188 s), frame 51, 170 bytes

Carries full LSAs. The only message that actually changes a database.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 156 _(offset 16, 2 B)_
  - Identification: 0x1210 (4624) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x9330 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 136 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x2d31 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 112 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 108 _(offset 62, 108 B)_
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
      - Link State ID: 198.18.1.4 _(offset 66, 4 B)_
      - Advertising Router: 198.18.1.4 _(offset 70, 4 B)_
      - Sequence Number: 0x8000001c _(offset 74, 4 B)_
      - Checksum: 0x8a22 _(offset 78, 2 B)_
      - Length: 108 _(offset 80, 2 B)_
      - Flags: 0x00 _(offset 82, 1 B)_
        - 0... .... = (H) Host: No _(offset 82, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 82, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 82, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 82, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 82, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 82, 1 B)_
        - .... ...0 = (B) Area border router: No _(offset 82, 1 B)_
      - Number of Links: 7 _(offset 84, 2 B)_
      - Type: Stub     ID: 198.18.1.4         Data: 255.255.255.255 Metric: 1 _(offset 86, 12 B)_
        - Link ID: 198.18.1.4 - IP network/subnet number _(offset 86, 4 B)_
        - Link Data: 255.255.255.255 _(offset 90, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 1 _(offset 96, 2 B)_
      - Type: Stub     ID: 198.18.8.0      Data: 255.255.255.0   Metric: 1 _(offset 98, 12 B)_
        - Link ID: 198.18.8.0 - IP network/subnet number _(offset 98, 4 B)_
        - Link Data: 255.255.255.0 _(offset 102, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 106, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 107, 1 B)_
        - 0 Metric: 1 _(offset 108, 2 B)_
      - Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1 _(offset 110, 12 B)_
        - Link ID: 198.18.9.0 - IP network/subnet number _(offset 110, 4 B)_
        - Link Data: 255.255.255.0 _(offset 114, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 118, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 119, 1 B)_
        - 0 Metric: 1 _(offset 120, 2 B)_
      - Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1 _(offset 122, 12 B)_
        - Link ID: 198.18.10.0 - IP network/subnet number _(offset 122, 4 B)_
        - Link Data: 255.255.255.0 _(offset 126, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 130, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 131, 1 B)_
        - 0 Metric: 1 _(offset 132, 2 B)_
      - Type: Stub     ID: 198.18.11.0      Data: 255.255.255.0   Metric: 1 _(offset 134, 12 B)_
        - Link ID: 198.18.11.0 - IP network/subnet number _(offset 134, 4 B)_
        - Link Data: 255.255.255.0 _(offset 138, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 142, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 143, 1 B)_
        - 0 Metric: 1 _(offset 144, 2 B)_
      - Type: Transit  ID: 198.18.0.1       Data: 198.18.0.4       Metric: 10 _(offset 146, 12 B)_
        - Link ID: 198.18.0.1 - IP address of Designated Router _(offset 146, 4 B)_
        - Link Data: 198.18.0.4 _(offset 150, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 154, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 155, 1 B)_
        - 0 Metric: 10 _(offset 156, 2 B)_
      - Type: Transit  ID: 198.18.7.3       Data: 198.18.7.4       Metric: 10 _(offset 158, 12 B)_
        - Link ID: 198.18.7.3 - IP address of Designated Router _(offset 158, 4 B)_
        - Link Data: 198.18.7.4 _(offset 162, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 166, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 167, 1 B)_
        - 0 Metric: 10 _(offset 168, 2 B)_

#### #11 OSPF LS Update (flush, MaxAge): R1 -> 224.0.0.5

T+91.258s (+91.258 s), frame 53, 146 bytes

An LSA sent with age 3600 (MaxAge): every router removes it from its database. This is how OSPF withdraws something.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 132 _(offset 16, 2 B)_
  - Identification: 0x10c9 (4297) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x9492 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 112 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x1215 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 88 B)_
    - Number of LSAs: 3 _(offset 58, 4 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 62, 28 B)_
      - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 62, 2 B)_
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
      - LS Type: Summary-LSA (IP network) (3) _(offset 65, 1 B)_
      - Link State ID: 198.18.8.0 _(offset 66, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 70, 4 B)_
      - Sequence Number: 0x80000002 _(offset 74, 4 B)_
      - Checksum: 0xd4a9 _(offset 78, 2 B)_
      - Length: 28 _(offset 80, 2 B)_
      - Netmask: 255.255.252.0 _(offset 82, 4 B)_
      - TOS: 0 _(offset 86, 1 B)_
      - Metric: 16777215 _(offset 87, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 90, 28 B)_
      - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 90, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 90, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 92, 1 B)_
        - 0... .... = DN: Not set _(offset 92, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 92, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 92, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 92, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 92, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 92, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 92, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 92, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 93, 1 B)_
      - Link State ID: 198.18.1.4 _(offset 94, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 98, 4 B)_
      - Sequence Number: 0x80000002 _(offset 102, 4 B)_
      - Checksum: 0xb077 _(offset 106, 2 B)_
      - Length: 28 _(offset 108, 2 B)_
      - Netmask: 255.255.255.255 _(offset 110, 4 B)_
      - TOS: 0 _(offset 114, 1 B)_
      - Metric: 16777215 _(offset 115, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 118, 28 B)_
      - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 118, 2 B)_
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
      - LS Type: Summary-LSA (IP network) (3) _(offset 121, 1 B)_
      - Link State ID: 198.18.7.0 _(offset 122, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 126, 4 B)_
      - Sequence Number: 0x80000002 _(offset 130, 4 B)_
      - Checksum: 0x6f9c _(offset 134, 2 B)_
      - Length: 28 _(offset 136, 2 B)_
      - Netmask: 255.255.255.0 _(offset 138, 4 B)_
      - TOS: 0 _(offset 142, 1 B)_
      - Metric: 16777215 _(offset 143, 3 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 47 OSPF packet(s): 26 Hello, 9 LS Update, 5 LS Acknowledge, 5 DB Description, 2 LS Request.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R4 (198.18.1.4) | T+0.00 | T+37.43 | 5 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.2.1 |
| R4 (198.18.1.4) | T+91.14 | T+91.14 | 1 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | none |
| R4 (198.18.1.4) | T+91.14 | T+129.15 | 5 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.2.1 |
| R1 (198.18.2.1) | T+1.31 | T+125.70 | 15 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.1.4 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+35.79 | R4 (198.18.1.4) | Summary (Type 3) 198.18.3.3/255.255.255.255 | 198.18.3.3 | 0x80000007 | 2 | newer copy, replaces the old one | 17 |
| T+35.79 | R4 (198.18.1.4) | Summary (Type 3) 198.18.4.0/255.255.255.0 | 198.18.3.3 | 0x80000007 | 2 | newer copy, replaces the old one | 17 |
| T+35.79 | R4 (198.18.1.4) | Summary (Type 3) 198.18.5.2/255.255.255.255 | 198.18.3.3 | 0x80000007 | 2 | newer copy, replaces the old one | 17 |
| T+35.79 | R4 (198.18.1.4) | Summary (Type 3) 198.18.6.0/255.255.255.0 | 198.18.3.3 | 0x80000007 | 2 | newer copy, replaces the old one | 17 |
| T+91.14 | R4 (198.18.1.4) | Router 198.18.1.4 | 198.18.1.4 | 0x8000001b | 51 | newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, transit 198.18.7.3 | 48 |
| T+91.14 | R4 (198.18.1.4) | Network 198.18.0.1/255.255.255.0 | 198.18.2.1 | 0x80000007 | 160 | newer copy, replaces the old one | 48 |
| T+91.14 | R4 (198.18.1.4) | Summary (Type 3) 198.18.0.0/255.255.255.0 | 198.18.3.3 | 0x80000001 | 52 | brand new (first sequence number) | 48 |
| T+91.15 | R1 (198.18.2.1) | Router 198.18.2.1 | 198.18.2.1 | 0x8000000b | 14 | newer copy, replaces the old one; links: stub 198.18.0.0 | 50 |
| T+91.15 | R1 (198.18.2.1) | Summary (Type 3) 198.18.1.4/255.255.255.255 | 198.18.2.1 | 0x80000001 | 14 | brand new (first sequence number) | 50 |
| T+91.15 | R1 (198.18.2.1) | Summary (Type 3) 198.18.7.0/255.255.255.0 | 198.18.2.1 | 0x80000001 | 14 | brand new (first sequence number) | 50 |
| T+91.15 | R1 (198.18.2.1) | Summary (Type 3) 198.18.8.0/255.255.252.0 | 198.18.2.1 | 0x80000001 | 14 | brand new (first sequence number) | 50 |
| T+91.19 | R4 (198.18.1.4) | Router 198.18.1.4 | 198.18.1.4 | 0x8000001c | 1 | newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, transit 198.18.0.1, transit 198.18.7.3 | 51 |
| T+91.22 | R1 (198.18.2.1) | Router 198.18.2.1 | 198.18.2.1 | 0x8000000c | 1 | newer copy, replaces the old one; links: transit 198.18.0.1 | 52 |
| T+91.22 | R1 (198.18.2.1) | Network 198.18.0.1/255.255.255.0 | 198.18.2.1 | 0x80000008 | 1 | newer copy, replaces the old one | 52 |
| T+91.26 | R1 (198.18.2.1) | Summary (Type 3) 198.18.8.0/255.255.252.0 | 198.18.2.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 53 |
| T+91.26 | R1 (198.18.2.1) | Summary (Type 3) 198.18.1.4/255.255.255.255 | 198.18.2.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 53 |
| T+91.26 | R1 (198.18.2.1) | Summary (Type 3) 198.18.7.0/255.255.255.0 | 198.18.2.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 53 |
| T+91.26 | R4 (198.18.1.4) | Summary (Type 3) 198.18.0.0/255.255.255.0 | 198.18.3.3 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 54 |
| T+97.33 | R4 (198.18.1.4) | Router 198.18.1.4 | 198.18.1.4 | 0x8000001d | 1 | newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, transit 198.18.0.1, transit 198.18.7.3 | 59 |
| T+117.94 | R1 (198.18.2.1) | Summary (Type 3) 198.18.2.1/255.255.255.255 | 198.18.2.1 | 0x80000007 | 1 | newer copy, replaces the old one | 71 |
| T+117.94 | R1 (198.18.2.1) | Summary (Type 3) 198.18.6.0/255.255.255.0 | 198.18.2.1 | 0x80000007 | 1 | newer copy, replaces the old one | 71 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+0.000s | 0.00 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 1 |
| T+1.310s | 1.31 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 2 |
| T+9.822s | 9.82 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 5 |
| T+11.301s | 11.30 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 6 |
| T+19.023s | 19.02 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 9 |
| T+21.222s | 21.22 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 10 |
| T+28.411s | 28.41 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 14 |
| T+30.376s | 30.38 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 15 |
| T+35.792s | 35.79 | R4 (198.18.1.4) -> 224.0.0.5 | LS Update: 4 LSA(s) | 140 | 17 |
| T+37.434s | 37.43 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 18 |
| T+38.293s | 38.29 | R1 (198.18.2.1) -> 224.0.0.5 | LS Acknowledge: 4 LSA(s) | 104 | 20 |
| T+39.917s | 39.92 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 21 |
| T+49.231s | 49.23 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 25 |
| T+58.696s | 58.70 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 28 |
| T+68.625s | 68.63 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 31 |
| T+78.562s | 78.56 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 44 | 35 |
| T+87.961s | 87.96 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 44 | 38 |
| T+91.136s | 91.14 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 0.0.0.0 | 44 | 39 |
| T+91.138s | 91.14 | R1 (198.18.2.1) -> 198.18.0.4 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 40 |
| T+91.139s | 91.14 | R4 (198.18.1.4) -> 198.18.0.1 | DB Description: DD seq 8047 I M MS | 32 | 41 |
| T+91.139s | 91.14 | R4 (198.18.1.4) -> 198.18.0.1 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 42 |
| T+91.140s | 91.14 | R1 (198.18.2.1) -> 198.18.0.4 | DB Description: DD seq 5643 I M MS | 32 | 43 |
| T+91.141s | 91.14 | R1 (198.18.2.1) -> 198.18.0.4 | DB Description: DD seq 8047 M | 372 | 44 |
| T+91.142s | 91.14 | R4 (198.18.1.4) -> 198.18.0.1 | DB Description: DD seq 8048 MS | 112 | 45 |
| T+91.143s | 91.14 | R1 (198.18.2.1) -> 198.18.0.4 | LS Request: 3 request(s) | 60 | 46 |
| T+91.143s | 91.14 | R1 (198.18.2.1) -> 198.18.0.4 | DB Description: DD seq 8048 | 32 | 47 |
| T+91.144s | 91.14 | R4 (198.18.1.4) -> 198.18.0.1 | LS Update: 3 LSA(s) | 184 | 48 |
| T+91.144s | 91.14 | R4 (198.18.1.4) -> 198.18.0.1 | LS Request: 4 request(s) | 72 | 49 |
| T+91.146s | 91.15 | R1 (198.18.2.1) -> 198.18.0.4 | LS Update: 4 LSA(s) | 148 | 50 |
| T+91.188s | 91.19 | R4 (198.18.1.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 136 | 51 |
| T+91.225s | 91.22 | R1 (198.18.2.1) -> 224.0.0.5 | LS Update: 2 LSA(s) | 96 | 52 |
| T+91.258s | 91.26 | R1 (198.18.2.1) -> 224.0.0.5 | LS Update: 3 LSA(s) | 112 | 53 |
| T+91.265s | 91.26 | R4 (198.18.1.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 54 |
| T+93.646s | 93.65 | R1 (198.18.2.1) -> 224.0.0.5 | LS Acknowledge: 5 LSA(s) | 124 | 55 |
| T+93.647s | 93.65 | R4 (198.18.1.4) -> 224.0.0.5 | LS Acknowledge: 9 LSA(s) | 204 | 56 |
| T+97.279s | 97.28 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 58 |
| T+97.334s | 97.33 | R4 (198.18.1.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 136 | 59 |
| T+99.836s | 99.84 | R1 (198.18.2.1) -> 224.0.0.5 | LS Acknowledge: 1 LSA(s) | 44 | 61 |
| T+101.020s | 101.02 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 62 |
| T+106.484s | 106.48 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 65 |
| T+110.389s | 110.39 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 67 |
| T+116.470s | 116.47 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 69 |
| T+117.941s | 117.94 | R1 (198.18.2.1) -> 224.0.0.5 | LS Update: 2 LSA(s) | 84 | 71 |
| T+120.093s | 120.09 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 72 |
| T+120.444s | 120.44 | R4 (198.18.1.4) -> 224.0.0.5 | LS Acknowledge: 2 LSA(s) | 64 | 73 |
| T+125.698s | 125.70 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 75 |
| T+129.149s | 129.15 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 77 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 1.55 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 5 | name-02, name-01 |

### Traffic patterns

3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 275 bps, 73% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 4.3 KB | 73.0% | 275 bps | 4.3 KB / 0 B |
| 198.18.0.4 | OSPF | Other IP | 1 | 1 | 1.6 KB | 27.0% | 13 kbps | 964 B / 674 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.1: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 20 | 2.3 KB | 124.4 s | 152 bps | ip.addr==198.18.0.1 && ip.addr==224.0.0.5 |
| 198.18.0.4: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 16 | 2.0 KB | 129.1 s | 129 bps | ip.addr==198.18.0.4 && ip.addr==224.0.0.5 |
| 198.18.0.1: | 198.18.0.4 | OSPF | Other IP | 11 | 1.6 KB | 0.0 s | 0 bps | ip.addr==198.18.0.1 && ip.addr==198.18.0.4 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R1 | Ethernet0/1 | 02:00:5e:00:00:01 |
| - | CDP | R4 | Ethernet0/1 | 02:00:5e:00:00:02 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-12526191",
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
  "packets": 78,
  "duration_s": 130.548,
  "bytes": 9670.0,
  "bytes_h": "9.4 KB",
  "start": "",
  "avg_pps": 0.6,
  "focus_packets": 78,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "critical",
   "category": "ospf",
   "title": "R4 silent for 53.70 s (dead 40 s)",
   "detail": "Last hello from R4 (198.18.1.4) at T+37.43, next at T+91.14. Its neighbor's dead timer ran out at T+77.43 and the adjacency went down.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.4",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "breakdown",
   "title": "11 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.1), OSPF LS Update (Type 3 summary), OSPF LS Acknowledge, OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update (Network LSA), OSPF LS Update, OSPF LS Update (flush, MaxAge).",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+35.79: 4 LSA(s) updated",
   "detail": "T+35.792 to T+35.792: 1 LS Update. New or refreshed: Summary (Type 3) 198.18.3.3 seq 0x80000007, Summary (Type 3) 198.18.4.0 (adv 198.18.3.3) seq 0x80000007, Summary (Type 3) 198.18.5.2 (adv 198.18.3.3) seq 0x80000007, Summary (Type 3) 198.18.6.0 (adv 198.18.3.3) seq 0x80000007. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    17
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Adjacency built at T+91.14: database exchange in 126 ms",
   "detail": "Exchange from T+91.139 to T+91.265 (126 ms): 6 LS Update, 5 DB Description, 2 LS Request. Master/slave: R4 (198.18.1.4) is master (higher router ID wins the MS bit), R1 (198.18.2.1) adopts its DD sequence 8047. MTU in the DBDs: 1500.",
   "evidence": "ospf.msg >= 2",
   "frames": [
    41,
    43,
    44,
    45,
    46,
    47,
    48,
    49,
    50,
    51,
    52,
    53
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+97.33: 1 LSA(s) updated",
   "detail": "T+97.334 to T+97.334: 1 LS Update. New or refreshed: Router 198.18.1.4 seq 0x8000001d. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    59
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+117.94: 2 LSA(s) updated",
   "detail": "T+117.941 to T+117.941: 1 LS Update. New or refreshed: Summary (Type 3) 198.18.2.1 seq 0x80000007, Summary (Type 3) 198.18.6.0 (adv 198.18.2.1) seq 0x80000007. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    71
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "3 conversation(s) across 2 service(s)",
   "detail": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 275 bps, 73% of bytes. Traffic by pattern: control plane / multicast hellos 73%, other IP 27%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R4 sends a hello every 9.4 s",
   "detail": "11 hellos, median gap 9.38 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.4",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R1 sends a hello every 9.4 s",
   "detail": "15 hellos, median gap 9.43 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.1",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "78 frames over 130.5 s (9.4 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      2.18,
      4.35,
      6.53,
      8.7,
      10.88,
      13.05,
      15.23,
      17.41,
      19.58,
      21.76,
      23.93,
      26.11,
      28.29,
      30.46,
      32.64,
      34.81,
      36.99,
      39.16,
      41.34,
      43.52,
      45.69,
      47.87,
      50.04,
      52.22,
      54.39,
      56.57,
      58.75,
      60.92,
      63.1,
      65.27,
      67.45,
      69.63,
      71.8,
      73.98,
      76.15,
      78.33,
      80.5,
      82.68,
      84.86,
      87.03,
      89.21,
      91.38,
      93.56,
      95.73,
      97.91,
      100.09,
      102.26,
      104.44,
      106.61,
      108.79,
      110.97,
      113.14,
      115.32,
      117.49,
      119.67,
      121.84,
      124.02,
      126.2,
      128.37
     ],
     "all": [
      2,
      1,
      0,
      1,
      1,
      1,
      1,
      0,
      2,
      1,
      1,
      1,
      1,
      2,
      0,
      1,
      1,
      3,
      1,
      1,
      1,
      1,
      1,
      0,
      1,
      0,
      2,
      0,
      0,
      1,
      0,
      2,
      0,
      1,
      0,
      2,
      1,
      0,
      1,
      0,
      2,
      16,
      0,
      3,
      3,
      1,
      1,
      2,
      1,
      1,
      1,
      0,
      1,
      1,
      2,
      2,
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
     "bin_s": 2.176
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
       47,
       "60.3%"
      ],
      [
       "LOOP",
       26,
       "33.3%"
      ],
      [
       "CDP",
       5,
       "6.4%"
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
       "198.18.0.1 <-> 224.0.0.5",
       20,
       "2.3 KB"
      ],
      [
       "198.18.0.4 <-> 224.0.0.5",
       16,
       "2.0 KB"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       13,
       "780 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       13,
       "780 B"
      ],
      [
       "198.18.0.1 <-> 198.18.0.4",
       11,
       "1.6 KB"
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
   "summary": "11 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.",
   "data": {
    "cards": [
     {
      "n": 1,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 0.0,
      "clock": "T+0.000s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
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
          "text": "Total Length: 100",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x11e2 (4578)",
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
          "text": "Header Checksum: 0x9396 [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.1.4",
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
            "text": "Checksum: 0x7c8a [correct]",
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
            "text": "Designated Router: 198.18.0.1",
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
            "text": "Active Neighbor: 198.18.2.1",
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
            "text": "Checksum: 0x7fc4",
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
              "text": "Local Interface ID: 00000003",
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
      "t": 1.31,
      "clock": "T+1.310s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 2,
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
          "text": "Identification: 0x10a8 (4264)",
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
          "text": "Header Checksum: 0x94d3 [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.2.1",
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
            "text": "Checksum: 0x7c8a [correct]",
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
            "text": "Designated Router: 198.18.0.1",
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
            "text": "Active Neighbor: 198.18.1.4",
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
            "text": "Checksum: 0x7fc4",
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
              "text": "Local Interface ID: 00000003",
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
      "kind": "OSPF LS Update (Type 3 summary)",
      "t": 35.792,
      "clock": "T+35.792s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 17,
      "link": "",
      "len": 174,
      "summary": "Carries Type 3 summary LSAs: an ABR telling one area about the prefixes of another (prefix, mask, cost, no topology).",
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
          "text": "Total Length: 160",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x11ef (4591)",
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
          "text": "Header Checksum: 0x934d [validation disabled]",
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
        "size": 140,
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
            "text": "Packet Length: 140",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.4",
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
            "text": "Checksum: 0x50ff [correct]",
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
          "size": 116,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 4",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 62,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 65,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.3.3",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.3.3",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000007",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xa27b",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 80,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.255",
              "pos": 82,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 86,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 1",
              "pos": 87,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 90,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
              "pos": 90,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 90,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 92,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 92,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 93,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.4.0",
              "pos": 94,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.3.3",
              "pos": 98,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000007",
              "pos": 102,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x07f8",
              "pos": 106,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 108,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 110,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 114,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 10",
              "pos": 115,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 118,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 121,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.5.2",
              "pos": 122,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.3.3",
              "pos": 126,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000007",
              "pos": 130,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x35e2",
              "pos": 134,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 136,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.255",
              "pos": 138,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 142,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 11",
              "pos": 143,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 146,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
              "text": "Link State ID: 198.18.6.0",
              "pos": 150,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.3.3",
              "pos": 154,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000007",
              "pos": 158,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xe41c",
              "pos": 162,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 164,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 166,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 170,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 20",
              "pos": 171,
              "size": 3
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
      "kind": "OSPF LS Acknowledge",
      "t": 38.293,
      "clock": "T+38.293s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 20,
      "link": "",
      "len": 138,
      "summary": "LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.",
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
          "text": "Total Length: 124",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x10b1 (4273)",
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
          "text": "Header Checksum: 0x94b2 [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.2.1",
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
            "text": "Checksum: 0x5558 [correct]",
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
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 58,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 61,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.3.3",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xa27b",
            "pos": 74,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 76,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 78,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 81,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.4.0",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 86,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x07f8",
            "pos": 94,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 96,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 98,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 101,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.5.2",
            "pos": 102,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 106,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x35e2",
            "pos": 114,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 116,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 118,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0010 = LS Age (seconds): 2",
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
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 121,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.6.0",
            "pos": 122,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 126,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xe41c",
            "pos": 134,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 136,
            "size": 2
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
      "kind": "OSPF DB Description (I/M/MS: start)",
      "t": 91.139,
      "clock": "T+91.139s",
      "from": "R4",
      "to": "R1",
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "frame": 41,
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.1",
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
          "text": "Identification: 0x1206 (4614)",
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
          "text": "Header Checksum: 0x409b [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.1.4",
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
            "text": "Checksum: 0x7e82 [correct]",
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
            "text": "DD Sequence: 8047",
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
      "kind": "OSPF DB Description (summary)",
      "t": 91.141,
      "clock": "T+91.141s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 44,
      "link": "",
      "len": 418,
      "summary": "A page of the table of contents: LSA headers only (type, ID, advertising router, sequence, age), so the neighbor can see what it is missing.",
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4",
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
          "text": "Total Length: 404",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x10c3 (4291)",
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
          "text": "Header Checksum: 0x408a [validation disabled]",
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
        "size": 384,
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
            "text": "Packet Length: 372",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.2.1",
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
            "text": "Checksum: 0x49b3 [correct]",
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
          "size": 348,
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
            "text": "DD Sequence: 8047",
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
            "text": ".000 0000 0000 1101 = LS Age (seconds): 13",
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
            "text": "Link State ID: 198.18.2.1",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000b",
            "pos": 78,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xf8e9",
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
          "text": "LSA-type 1 (Router-LSA), len 36",
          "pos": 86,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0111 0001 1001 = LS Age (seconds): 1817",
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
            "text": "Link State ID: 198.18.3.3",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 94,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000c",
            "pos": 98,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x8225",
            "pos": 102,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 36",
            "pos": 104,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 108",
          "pos": 106,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 1001 1101 = LS Age (seconds): 157",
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
            "text": "Link State ID: 198.18.1.4",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.4",
            "pos": 114,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000001a",
            "pos": 118,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x8e20",
            "pos": 122,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 108",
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
            "text": ".000 0111 0001 1001 = LS Age (seconds): 1817",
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
            "text": "Link State ID: 198.18.7.3",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 134,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000008",
            "pos": 138,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x4e8d",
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
            "text": ".000 0111 1110 0110 = LS Age (seconds): 2022",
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
            "text": "Link State ID: 198.18.2.1",
            "pos": 150,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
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
            "text": "Checksum: 0x3df1",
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
            "text": ".000 0010 0010 0101 = LS Age (seconds): 549",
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
            "text": "Link State ID: 198.18.2.1",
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
            "text": "Sequence Number: 0x80000001",
            "pos": 178,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xd344",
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
            "text": ".000 0010 0010 0011 = LS Age (seconds): 547",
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
            "text": "Link State ID: 198.18.5.2",
            "pos": 190,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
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
            "text": "Checksum: 0x7da8",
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
            "text": ".000 0000 0011 1001 = LS Age (seconds): 57",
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
            "text": "Link State ID: 198.18.5.2",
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
            "text": "Sequence Number: 0x80000007",
            "pos": 218,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x35e2",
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
            "text": ".000 0010 0010 0011 = LS Age (seconds): 547",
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
            "text": "Link State ID: 198.18.3.3",
            "pos": 230,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 234,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 238,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xb364",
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
            "text": ".000 0000 0011 1001 = LS Age (seconds): 57",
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
            "text": "Link State ID: 198.18.3.3",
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
            "text": "Sequence Number: 0x80000007",
            "pos": 258,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xa27b",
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
            "text": ".000 0000 0000 1101 = LS Age (seconds): 13",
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
            "text": "Link State ID: 198.18.1.4",
            "pos": 270,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 274,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 278,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xe920",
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
            "text": ".000 0111 1110 0110 = LS Age (seconds): 2022",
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
            "text": "Link State ID: 198.18.6.0",
            "pos": 290,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 294,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000006",
            "pos": 298,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xbe55",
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
            "text": ".000 0000 0011 1001 = LS Age (seconds): 57",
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
            "text": "Link State ID: 198.18.6.0",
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
            "text": "Checksum: 0xe41c",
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
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 326,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0010 0010 0011 = LS Age (seconds): 547",
            "pos": 326,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 326,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 328,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 328,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 328,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 329,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.4.0",
            "pos": 330,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 334,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 338,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xb350",
            "pos": 342,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 344,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 346,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0011 1001 = LS Age (seconds): 57",
            "pos": 346,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 346,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 348,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 348,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 348,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 349,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.4.0",
            "pos": 350,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 354,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000007",
            "pos": 358,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x07f8",
            "pos": 362,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 364,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 366,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 1101 = LS Age (seconds): 13",
            "pos": 366,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 366,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 368,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 368,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 368,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 369,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.7.0",
            "pos": 370,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 374,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 378,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x9e50",
            "pos": 382,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 384,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 386,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 1101 = LS Age (seconds): 13",
            "pos": 386,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 386,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 388,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 388,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 388,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 389,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.8.0",
            "pos": 390,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 394,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 398,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x0e52",
            "pos": 402,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 404,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "OSPF LLS Data Block",
          "pos": 406,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 406,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 408,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 410,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 410,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 412,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 414,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 414,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 414,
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
      "kind": "OSPF LS Request",
      "t": 91.143,
      "clock": "T+91.143s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 46,
      "link": "",
      "len": 94,
      "summary": "I am missing these LSAs (or have older copies): send them. Type, Link State ID and advertising router for each.",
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4",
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
          "text": "Identification: 0x10c4 (4292)",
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
          "text": "Header Checksum: 0x41cd [validation disabled]",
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
            "text": "Message Type: LS Request (3)",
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
            "text": "Source OSPF Router: 198.18.2.1",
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
            "text": "Checksum: 0x7d9e [correct]",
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
            "text": "Link State ID: 198.18.1.4",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.4",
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
            "text": "Link State ID: 198.18.0.1",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 78,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 82,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.0.0",
            "pos": 86,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.3.3",
            "pos": 90,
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
      "n": 8,
      "kind": "OSPF DB Description (empty)",
      "t": 91.143,
      "clock": "T+91.143s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 47,
      "link": "",
      "len": 78,
      "summary": "The slave's acknowledgement of a DBD, or the last page (M bit clear).",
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4",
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
          "text": "Identification: 0x10c5 (4293)",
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
          "text": "Header Checksum: 0x41dc [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.2.1",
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
            "text": "Checksum: 0x848e [correct]",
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
            "text": "DD Sequence: 8048",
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
      "n": 9,
      "kind": "OSPF LS Update (Network LSA)",
      "t": 91.144,
      "clock": "T+91.144s",
      "from": "R4",
      "to": "R1",
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "frame": 48,
      "link": "",
      "len": 218,
      "summary": "Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.",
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
        "title": "Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.1",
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
          "text": "Identification: 0x120b (4619)",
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
          "text": "Header Checksum: 0x400a [validation disabled]",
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
            "text": "Message Type: LS Update (4)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 184",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.4",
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
            "text": "Checksum: 0x2bf9 [correct]",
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
          "size": 160,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 3",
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
              "text": ".000 0000 0011 0011 = LS Age (seconds): 51",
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
              "text": "Link State ID: 198.18.1.4",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.1.4",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x8000001b",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x1220",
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
              "text": "Type: Stub     ID: 198.18.1.4         Data: 255.255.255.255 Metric: 1",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.1.4 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.8.0      Data: 255.255.255.0   Metric: 1",
              "pos": 98,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.8.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1",
              "pos": 110,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.9.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1",
              "pos": 122,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.10.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.11.0      Data: 255.255.255.0   Metric: 1",
              "pos": 134,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.11.0 - IP network/subnet number",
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
              "text": "Type: Transit  ID: 198.18.7.3       Data: 198.18.7.4       Metric: 10",
              "pos": 146,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.7.3 - IP address of Designated Router",
                "pos": 146,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.7.4",
                "pos": 150,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 2 - Connection to a transit network",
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
              "text": ".000 0000 1010 0000 = LS Age (seconds): 160",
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
              "text": "Link State ID: 198.18.0.1",
              "pos": 162,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.1",
              "pos": 166,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000007",
              "pos": 170,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x0fd8",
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
              "text": "Attached Router: 198.18.2.1",
              "pos": 182,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.1.4",
              "pos": 186,
              "size": 4
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 190,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0011 0100 = LS Age (seconds): 52",
              "pos": 190,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 190,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 192,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 192,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 192,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 193,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.0.0",
              "pos": 194,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.3.3",
              "pos": 198,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000001",
              "pos": 202,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x15ca",
              "pos": 206,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 208,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 210,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 214,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 30",
              "pos": 215,
              "size": 3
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
      "n": 10,
      "kind": "OSPF LS Update",
      "t": 91.188,
      "clock": "T+91.188s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 51,
      "link": "",
      "len": 170,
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
          "text": "Total Length: 156",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x1210 (4624)",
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
          "text": "Header Checksum: 0x9330 [validation disabled]",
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
        "size": 136,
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
            "text": "Packet Length: 136",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.1.4",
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
            "text": "Checksum: 0x2d31 [correct]",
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
          "size": 112,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 1",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 108",
            "pos": 62,
            "size": 108,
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
              "text": "Link State ID: 198.18.1.4",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.1.4",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x8000001c",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x8a22",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 108",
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
              "text": "Number of Links: 7",
              "pos": 84,
              "size": 2
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.1.4         Data: 255.255.255.255 Metric: 1",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.1.4 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.8.0      Data: 255.255.255.0   Metric: 1",
              "pos": 98,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.8.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1",
              "pos": 110,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.9.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1",
              "pos": 122,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.10.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.11.0      Data: 255.255.255.0   Metric: 1",
              "pos": 134,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.11.0 - IP network/subnet number",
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
              "text": "Type: Transit  ID: 198.18.0.1       Data: 198.18.0.4       Metric: 10",
              "pos": 146,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.1 - IP address of Designated Router",
                "pos": 146,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.0.4",
                "pos": 150,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 2 - Connection to a transit network",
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
             },
             {
              "name": "",
              "text": "Type: Transit  ID: 198.18.7.3       Data: 198.18.7.4       Metric: 10",
              "pos": 158,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.7.3 - IP address of Designated Router",
                "pos": 158,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.7.4",
                "pos": 162,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 2 - Connection to a transit network",
                "pos": 166,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 167,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 10",
                "pos": 168,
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
      "n": 11,
      "kind": "OSPF LS Update (flush, MaxAge)",
      "t": 91.258,
      "clock": "T+91.258s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 53,
      "link": "",
      "len": 146,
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
          "text": "Total Length: 132",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x10c9 (4297)",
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
          "text": "Header Checksum: 0x9492 [validation disabled]",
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
        "size": 112,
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
            "text": "Packet Length: 112",
            "pos": 36,
            "size": 2
           },
           {
            "name": "ospf.srcrouter",
            "text": "Source OSPF Router: 198.18.2.1",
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
            "text": "Checksum: 0x1215 [correct]",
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
          "size": 88,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 3",
            "pos": 58,
            "size": 4
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 62,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 65,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.8.0",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.1",
              "pos": 70,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000002",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xd4a9",
              "pos": 78,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 80,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.252.0",
              "pos": 82,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 86,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 16777215",
              "pos": 87,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 90,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
              "pos": 90,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 90,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 92,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 92,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 92,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 93,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.1.4",
              "pos": 94,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.1",
              "pos": 98,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000002",
              "pos": 102,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xb077",
              "pos": 106,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 108,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.255",
              "pos": 110,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 114,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 16777215",
              "pos": 115,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 118,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 121,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.7.0",
              "pos": 122,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.1",
              "pos": 126,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000002",
              "pos": 130,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x6f9c",
              "pos": 134,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 136,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 138,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 142,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 16777215",
              "pos": 143,
              "size": 3
             }
            ]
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
       "OSPF Hello (area 0.0.0.1)",
       "R4 -> 224.0.0.5",
       114,
       1
      ],
      [
       2,
       "T+1.310s",
       "OSPF Hello (area 0.0.0.1)",
       "R1 -> 224.0.0.5",
       114,
       2
      ],
      [
       3,
       "T+35.792s",
       "OSPF LS Update (Type 3 summary)",
       "R4 -> 224.0.0.5",
       174,
       17
      ],
      [
       4,
       "T+38.293s",
       "OSPF LS Acknowledge",
       "R1 -> 224.0.0.5",
       138,
       20
      ],
      [
       5,
       "T+91.139s",
       "OSPF DB Description (I/M/MS: start)",
       "R4 -> R1",
       78,
       41
      ],
      [
       6,
       "T+91.141s",
       "OSPF DB Description (summary)",
       "R1 -> R4",
       418,
       44
      ],
      [
       7,
       "T+91.143s",
       "OSPF LS Request",
       "R1 -> R4",
       94,
       46
      ],
      [
       8,
       "T+91.143s",
       "OSPF DB Description (empty)",
       "R1 -> R4",
       78,
       47
      ],
      [
       9,
       "T+91.144s",
       "OSPF LS Update (Network LSA)",
       "R4 -> R1",
       218,
       48
      ],
      [
       10,
       "T+91.188s",
       "OSPF LS Update",
       "R4 -> 224.0.0.5",
       170,
       51
      ],
      [
       11,
       "T+91.258s",
       "OSPF LS Update (flush, MaxAge)",
       "R1 -> 224.0.0.5",
       146,
       53
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 47 OSPF packet(s): 26 Hello, 9 LS Update, 5 LS Acknowledge, 5 DB Description, 2 LS Request.",
   "data": {
    "names": {
     "198.18.1.4": "R4 (198.18.1.4)",
     "198.18.2.1": "R1 (198.18.2.1)"
    },
    "messages": [
     {
      "no": 1,
      "epoch": 1795996800.0,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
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
      "no": 2,
      "epoch": 1795996801.3099,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 1.3099
     },
     {
      "no": 5,
      "epoch": 1795996809.8224,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 9.8224
     },
     {
      "no": 6,
      "epoch": 1795996811.301,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 11.301
     },
     {
      "no": 9,
      "epoch": 1795996819.023,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 19.023
     },
     {
      "no": 10,
      "epoch": 1795996821.2223,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 21.2223
     },
     {
      "no": 14,
      "epoch": 1795996828.4105,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 28.4105
     },
     {
      "no": 15,
      "epoch": 1795996830.3762,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 30.3762
     },
     {
      "no": 17,
      "epoch": 1795996835.7915,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "140",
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
        "type": 3,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.4.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.5.2",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "11"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "20"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 35.7915
     },
     {
      "no": 18,
      "epoch": 1795996837.4342,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 37.4342
     },
     {
      "no": 20,
      "epoch": 1795996838.2927,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.1",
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
        "age": 2,
        "type": 3,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.4.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.5.2",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 38.2927
     },
     {
      "no": 21,
      "epoch": 1795996839.9165,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 39.9165
     },
     {
      "no": 25,
      "epoch": 1795996849.2305,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 49.2305
     },
     {
      "no": 28,
      "epoch": 1795996858.6956,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 58.6956
     },
     {
      "no": 31,
      "epoch": 1795996868.6253,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 68.6253
     },
     {
      "no": 35,
      "epoch": 1795996878.5618,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "44",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "0.0.0.0",
      "nbrs": [],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 78.5618
     },
     {
      "no": 38,
      "epoch": 1795996887.961,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "44",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "0.0.0.0",
      "nbrs": [],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 87.961
     },
     {
      "no": 39,
      "epoch": 1795996891.1362,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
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
      "t": 91.1362
     },
     {
      "no": 40,
      "epoch": 1795996891.138,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "0.0.0.0",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.138
     },
     {
      "no": 41,
      "epoch": 1795996891.139,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.4",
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
      "ddseq": "8047",
      "i": true,
      "m": true,
      "ms": true,
      "t": 91.139
     },
     {
      "no": 42,
      "epoch": 1795996891.1391,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.1391
     },
     {
      "no": 43,
      "epoch": 1795996891.1403,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.1",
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
      "ddseq": "5643",
      "i": true,
      "m": true,
      "ms": true,
      "t": 91.1403
     },
     {
      "no": 44,
      "epoch": 1795996891.1406,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "372",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 13,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000b",
        "len": "36"
       },
       {
        "age": 1817,
        "type": 1,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x8000000c",
        "len": "36"
       },
       {
        "age": 157,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001a",
        "len": "108"
       },
       {
        "age": 1817,
        "type": 2,
        "id": "198.18.7.3",
        "adv": "198.18.3.3",
        "seq": "0x80000008",
        "len": "32"
       },
       {
        "age": 2022,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 549,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.3.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 547,
        "type": 3,
        "id": "198.18.5.2",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 57,
        "type": 3,
        "id": "198.18.5.2",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 547,
        "type": 3,
        "id": "198.18.3.3",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 57,
        "type": 3,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 13,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 2022,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.2.1",
        "seq": "0x80000006",
        "len": "28"
       },
       {
        "age": 57,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 547,
        "type": 3,
        "id": "198.18.4.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 57,
        "type": 3,
        "id": "198.18.4.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 13,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 13,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "8047",
      "i": false,
      "m": true,
      "ms": false,
      "t": 91.1406
     },
     {
      "no": 45,
      "epoch": 1795996891.1418,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "112",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 159,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000a",
        "len": "36"
       },
       {
        "age": 50,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001b",
        "len": "96"
       },
       {
        "age": 159,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "32"
       },
       {
        "age": 51,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000001",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "8048",
      "i": false,
      "m": false,
      "ms": true,
      "t": 91.1418
     },
     {
      "no": 46,
      "epoch": 1795996891.1431,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "60",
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
        "id": "198.18.1.4",
        "adv": "198.18.1.4"
       },
       {
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1"
       },
       {
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.1431
     },
     {
      "no": 47,
      "epoch": 1795996891.1434,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.1",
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
      "ddseq": "8048",
      "i": false,
      "m": false,
      "ms": false,
      "t": 91.1434
     },
     {
      "no": 48,
      "epoch": 1795996891.144,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "184",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 51,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001b",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.4",
          "data": "255.255.255.255",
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
          "id": "198.18.11.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.7.3",
          "data": "198.18.7.4",
          "metric": "10"
         }
        ]
       },
       {
        "age": 160,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "age": 52,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "30"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.144
     },
     {
      "no": 49,
      "epoch": 1795996891.1441,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "72",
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
        "id": "198.18.2.1",
        "adv": "198.18.2.1"
       },
       {
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1"
       },
       {
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1"
       },
       {
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.1441
     },
     {
      "no": 50,
      "epoch": 1795996891.1459,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "148",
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
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000b",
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
        "age": 14,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "31"
       },
       {
        "age": 14,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "30"
       },
       {
        "age": 14,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "31"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.1459
     },
     {
      "no": 51,
      "epoch": 1795996891.1881,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "136",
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
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001c",
        "len": "108",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.4",
          "data": "255.255.255.255",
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
          "id": "198.18.11.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.4",
          "metric": "10"
         },
         {
          "type": "transit",
          "id": "198.18.7.3",
          "data": "198.18.7.4",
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
      "t": 91.1881
     },
     {
      "no": 52,
      "epoch": 1795996891.2247,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "96",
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
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000c",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.1",
          "metric": "10"
         }
        ]
       },
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000008",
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
      "t": 91.2247
     },
     {
      "no": 53,
      "epoch": 1795996891.2583,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "112",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "16777215"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "16777215"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.2583
     },
     {
      "no": 54,
      "epoch": 1795996891.2647,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "56",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 91.2647
     },
     {
      "no": 55,
      "epoch": 1795996893.6459,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.1",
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
        "age": 51,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001b",
        "len": "96"
       },
       {
        "age": 160,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "32"
       },
       {
        "age": 52,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001c",
        "len": "108"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 93.6459
     },
     {
      "no": 56,
      "epoch": 1795996893.6473,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "204",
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
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000b",
        "len": "36"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000c",
        "len": "36"
       },
       {
        "age": 14,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 14,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 14,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000008",
        "len": "32"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 93.6473
     },
     {
      "no": 58,
      "epoch": 1795996897.279,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 97.279
     },
     {
      "no": 59,
      "epoch": 1795996897.3345,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "136",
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
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001d",
        "len": "108",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.4",
          "data": "255.255.255.255",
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
          "id": "198.18.11.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.4",
          "metric": "10"
         },
         {
          "type": "transit",
          "id": "198.18.7.3",
          "data": "198.18.7.4",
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
      "t": 97.3345
     },
     {
      "no": 61,
      "epoch": 1795996899.8356,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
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
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001d",
        "len": "108"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 99.8356
     },
     {
      "no": 62,
      "epoch": 1795996901.0198,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 101.0198
     },
     {
      "no": 65,
      "epoch": 1795996906.4844,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 106.4844
     },
     {
      "no": 67,
      "epoch": 1795996910.3886,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 110.3886
     },
     {
      "no": 69,
      "epoch": 1795996916.4701,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 116.4701
     },
     {
      "no": 71,
      "epoch": 1795996917.9407,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.1",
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
        "age": 1,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "age": 1,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 117.9407
     },
     {
      "no": 72,
      "epoch": 1795996920.0932,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 120.0932
     },
     {
      "no": 73,
      "epoch": 1795996920.4444,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.4",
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
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "28"
       },
       {
        "age": 1,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 120.4444
     },
     {
      "no": 75,
      "epoch": 1795996925.6979,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.4"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 125.6979
     },
     {
      "no": 77,
      "epoch": 1795996929.1493,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.1"
      ],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 129.1493
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.4",
      "name": "R4 (198.18.1.4)",
      "ip": "198.18.0.4",
      "n": 11,
      "cadence": 9.3782,
      "segments": [
       {
        "first": 0.0,
        "last": 37.4342,
        "n": 5,
        "no": 1,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.1",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.2.1"
        ]
       },
       {
        "first": 91.1362,
        "last": 91.1362,
        "n": 1,
        "no": 39,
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
        "first": 91.1391,
        "last": 129.1493,
        "n": 5,
        "no": 42,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.1",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.2.1"
        ]
       }
      ],
      "times": [
       0.0,
       9.8224,
       19.023,
       28.4105,
       37.4342,
       91.1362,
       91.1391,
       101.0198,
       110.3886,
       120.0932,
       129.1493
      ]
     },
     {
      "rid": "198.18.2.1",
      "name": "R1 (198.18.2.1)",
      "ip": "198.18.0.1",
      "n": 15,
      "cadence": 9.4321,
      "segments": [
       {
        "first": 1.3099,
        "last": 125.6979,
        "n": 15,
        "no": 2,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.1",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.1.4"
        ]
       }
      ],
      "times": [
       1.3099,
       11.301,
       21.2223,
       30.3762,
       39.9165,
       49.2305,
       58.6956,
       68.6253,
       78.5618,
       87.961,
       91.138,
       97.279,
       106.4844,
       116.4701,
       125.6979
      ]
     }
    ],
    "builds": [
     {
      "start": 35.7915,
      "end": 35.7915,
      "counts": {
       "LS Update": 1
      },
      "frames": [
       17
      ],
      "lsas": [
       {
        "t": 35.7915,
        "from": "198.18.1.4",
        "no": 17,
        "age": 2,
        "type": 3,
        "id": "198.18.3.3",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "t": 35.7915,
        "from": "198.18.1.4",
        "no": 17,
        "age": 2,
        "type": 3,
        "id": "198.18.4.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       },
       {
        "t": 35.7915,
        "from": "198.18.1.4",
        "no": 17,
        "age": 2,
        "type": 3,
        "id": "198.18.5.2",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "11"
       },
       {
        "t": 35.7915,
        "from": "198.18.1.4",
        "no": 17,
        "age": 2,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.3.3",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "20"
       }
      ]
     },
     {
      "start": 38.2927,
      "end": 38.2927,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       20
      ],
      "lsas": []
     },
     {
      "start": 91.139,
      "end": 91.2647,
      "counts": {
       "LS Update": 6,
       "DB Description": 5,
       "LS Request": 2
      },
      "frames": [
       41,
       43,
       44,
       45,
       46,
       47,
       48,
       49,
       50,
       51,
       52,
       53
      ],
      "master": "198.18.1.4",
      "slave": "198.18.2.1",
      "ddseq": "8047",
      "mtu": [
       "1500"
      ],
      "first_dbd": 91.139,
      "init_from": [
       "198.18.1.4",
       "198.18.2.1"
      ],
      "lsas": [
       {
        "t": 91.144,
        "from": "198.18.1.4",
        "no": 48,
        "age": 51,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001b",
        "len": "96",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.4",
          "data": "255.255.255.255",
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
          "id": "198.18.11.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.7.3",
          "data": "198.18.7.4",
          "metric": "10"
         }
        ]
       },
       {
        "t": 91.144,
        "from": "198.18.1.4",
        "no": 48,
        "age": 160,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 91.144,
        "from": "198.18.1.4",
        "no": 48,
        "age": 52,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "30"
       },
       {
        "t": 91.1459,
        "from": "198.18.2.1",
        "no": 50,
        "age": 14,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000b",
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
        "t": 91.1459,
        "from": "198.18.2.1",
        "no": 50,
        "age": 14,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "31"
       },
       {
        "t": 91.1459,
        "from": "198.18.2.1",
        "no": 50,
        "age": 14,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "30"
       },
       {
        "t": 91.1459,
        "from": "198.18.2.1",
        "no": 50,
        "age": 14,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "31"
       },
       {
        "t": 91.1881,
        "from": "198.18.1.4",
        "no": 51,
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001c",
        "len": "108",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.4",
          "data": "255.255.255.255",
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
          "id": "198.18.11.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.4",
          "metric": "10"
         },
         {
          "type": "transit",
          "id": "198.18.7.3",
          "data": "198.18.7.4",
          "metric": "10"
         }
        ]
       },
       {
        "t": 91.2247,
        "from": "198.18.2.1",
        "no": 52,
        "age": 1,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x8000000c",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.1",
          "metric": "10"
         }
        ]
       },
       {
        "t": 91.2247,
        "from": "198.18.2.1",
        "no": 52,
        "age": 1,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000008",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 91.2583,
        "from": "198.18.2.1",
        "no": 53,
        "age": 3600,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "16777215"
       },
       {
        "t": 91.2583,
        "from": "198.18.2.1",
        "no": 53,
        "age": 3600,
        "type": 3,
        "id": "198.18.1.4",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "16777215"
       },
       {
        "t": 91.2583,
        "from": "198.18.2.1",
        "no": 53,
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 91.2647,
        "from": "198.18.1.4",
        "no": 54,
        "age": 3600,
        "type": 3,
        "id": "198.18.0.0",
        "adv": "198.18.3.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ]
     },
     {
      "start": 93.6459,
      "end": 93.6473,
      "counts": {
       "LS Acknowledge": 2
      },
      "frames": [
       55,
       56
      ],
      "lsas": []
     },
     {
      "start": 97.3345,
      "end": 97.3345,
      "counts": {
       "LS Update": 1
      },
      "frames": [
       59
      ],
      "lsas": [
       {
        "t": 97.3345,
        "from": "198.18.1.4",
        "no": 59,
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000001d",
        "len": "108",
        "links": [
         {
          "type": "stub",
          "id": "198.18.1.4",
          "data": "255.255.255.255",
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
          "id": "198.18.11.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.4",
          "metric": "10"
         },
         {
          "type": "transit",
          "id": "198.18.7.3",
          "data": "198.18.7.4",
          "metric": "10"
         }
        ]
       }
      ]
     },
     {
      "start": 99.8356,
      "end": 99.8356,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       61
      ],
      "lsas": []
     },
     {
      "start": 117.9407,
      "end": 117.9407,
      "counts": {
       "LS Update": 1
      },
      "frames": [
       71
      ],
      "lsas": [
       {
        "t": 117.9407,
        "from": "198.18.2.1",
        "no": 71,
        "age": 1,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "t": 117.9407,
        "from": "198.18.2.1",
        "no": 71,
        "age": 1,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.2.1",
        "seq": "0x80000007",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       }
      ]
     },
     {
      "start": 120.4444,
      "end": 120.4444,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       73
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
       "R4 (198.18.1.4)",
       "T+0.00",
       "T+37.43",
       5,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.1 / 198.18.0.4",
       "198.18.2.1"
      ],
      [
       "R4 (198.18.1.4)",
       "T+91.14",
       "T+91.14",
       1,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "none"
      ],
      [
       "R4 (198.18.1.4)",
       "T+91.14",
       "T+129.15",
       5,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.1 / 198.18.0.4",
       "198.18.2.1"
      ],
      [
       "R1 (198.18.2.1)",
       "T+1.31",
       "T+125.70",
       15,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.1 / 198.18.0.4",
       "198.18.1.4"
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
       "T+35.79",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.3.3/255.255.255.255",
       "198.18.3.3",
       "0x80000007",
       2,
       "newer copy, replaces the old one",
       17
      ],
      [
       "T+35.79",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.4.0/255.255.255.0",
       "198.18.3.3",
       "0x80000007",
       2,
       "newer copy, replaces the old one",
       17
      ],
      [
       "T+35.79",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.5.2/255.255.255.255",
       "198.18.3.3",
       "0x80000007",
       2,
       "newer copy, replaces the old one",
       17
      ],
      [
       "T+35.79",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.6.0/255.255.255.0",
       "198.18.3.3",
       "0x80000007",
       2,
       "newer copy, replaces the old one",
       17
      ],
      [
       "T+91.14",
       "R4 (198.18.1.4)",
       "Router 198.18.1.4",
       "198.18.1.4",
       "0x8000001b",
       51,
       "newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, transit 198.18.7.3",
       48
      ],
      [
       "T+91.14",
       "R4 (198.18.1.4)",
       "Network 198.18.0.1/255.255.255.0",
       "198.18.2.1",
       "0x80000007",
       160,
       "newer copy, replaces the old one",
       48
      ],
      [
       "T+91.14",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.0.0/255.255.255.0",
       "198.18.3.3",
       "0x80000001",
       52,
       "brand new (first sequence number)",
       48
      ],
      [
       "T+91.15",
       "R1 (198.18.2.1)",
       "Router 198.18.2.1",
       "198.18.2.1",
       "0x8000000b",
       14,
       "newer copy, replaces the old one; links: stub 198.18.0.0",
       50
      ],
      [
       "T+91.15",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.1.4/255.255.255.255",
       "198.18.2.1",
       "0x80000001",
       14,
       "brand new (first sequence number)",
       50
      ],
      [
       "T+91.15",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.7.0/255.255.255.0",
       "198.18.2.1",
       "0x80000001",
       14,
       "brand new (first sequence number)",
       50
      ],
      [
       "T+91.15",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.8.0/255.255.252.0",
       "198.18.2.1",
       "0x80000001",
       14,
       "brand new (first sequence number)",
       50
      ],
      [
       "T+91.19",
       "R4 (198.18.1.4)",
       "Router 198.18.1.4",
       "198.18.1.4",
       "0x8000001c",
       1,
       "newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, transit 198.18.0.1, transit 198.18.7.3",
       51
      ],
      [
       "T+91.22",
       "R1 (198.18.2.1)",
       "Router 198.18.2.1",
       "198.18.2.1",
       "0x8000000c",
       1,
       "newer copy, replaces the old one; links: transit 198.18.0.1",
       52
      ],
      [
       "T+91.22",
       "R1 (198.18.2.1)",
       "Network 198.18.0.1/255.255.255.0",
       "198.18.2.1",
       "0x80000008",
       1,
       "newer copy, replaces the old one",
       52
      ],
      [
       "T+91.26",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.8.0/255.255.252.0",
       "198.18.2.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       53
      ],
      [
       "T+91.26",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.1.4/255.255.255.255",
       "198.18.2.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       53
      ],
      [
       "T+91.26",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.7.0/255.255.255.0",
       "198.18.2.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       53
      ],
      [
       "T+91.26",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.0.0/255.255.255.0",
       "198.18.3.3",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       54
      ],
      [
       "T+97.33",
       "R4 (198.18.1.4)",
       "Router 198.18.1.4",
       "198.18.1.4",
       "0x8000001d",
       1,
       "newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.8.0, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, transit 198.18.0.1, transit 198.18.7.3",
       59
      ],
      [
       "T+117.94",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.2.1/255.255.255.255",
       "198.18.2.1",
       "0x80000007",
       1,
       "newer copy, replaces the old one",
       71
      ],
      [
       "T+117.94",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.6.0/255.255.255.0",
       "198.18.2.1",
       "0x80000007",
       1,
       "newer copy, replaces the old one",
       71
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
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       1
      ],
      [
       "T+1.310s",
       "1.31",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       2
      ],
      [
       "T+9.822s",
       "9.82",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       5
      ],
      [
       "T+11.301s",
       "11.30",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       6
      ],
      [
       "T+19.023s",
       "19.02",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       9
      ],
      [
       "T+21.222s",
       "21.22",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       10
      ],
      [
       "T+28.411s",
       "28.41",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       14
      ],
      [
       "T+30.376s",
       "30.38",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       15
      ],
      [
       "T+35.792s",
       "35.79",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Update: 4 LSA(s)",
       "140",
       17
      ],
      [
       "T+37.434s",
       "37.43",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       18
      ],
      [
       "T+38.293s",
       "38.29",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Acknowledge: 4 LSA(s)",
       "104",
       20
      ],
      [
       "T+39.917s",
       "39.92",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       21
      ],
      [
       "T+49.231s",
       "49.23",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       25
      ],
      [
       "T+58.696s",
       "58.70",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       28
      ],
      [
       "T+68.625s",
       "68.63",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       31
      ],
      [
       "T+78.562s",
       "78.56",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "44",
       35
      ],
      [
       "T+87.961s",
       "87.96",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "44",
       38
      ],
      [
       "T+91.136s",
       "91.14",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 0.0.0.0",
       "44",
       39
      ],
      [
       "T+91.138s",
       "91.14",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       40
      ],
      [
       "T+91.139s",
       "91.14",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "DB Description: DD seq 8047 I M MS",
       "32",
       41
      ],
      [
       "T+91.139s",
       "91.14",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       42
      ],
      [
       "T+91.140s",
       "91.14",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "DB Description: DD seq 5643 I M MS",
       "32",
       43
      ],
      [
       "T+91.141s",
       "91.14",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "DB Description: DD seq 8047 M",
       "372",
       44
      ],
      [
       "T+91.142s",
       "91.14",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "DB Description: DD seq 8048 MS",
       "112",
       45
      ],
      [
       "T+91.143s",
       "91.14",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "LS Request: 3 request(s)",
       "60",
       46
      ],
      [
       "T+91.143s",
       "91.14",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "DB Description: DD seq 8048",
       "32",
       47
      ],
      [
       "T+91.144s",
       "91.14",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "LS Update: 3 LSA(s)",
       "184",
       48
      ],
      [
       "T+91.144s",
       "91.14",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "LS Request: 4 request(s)",
       "72",
       49
      ],
      [
       "T+91.146s",
       "91.15",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "LS Update: 4 LSA(s)",
       "148",
       50
      ],
      [
       "T+91.188s",
       "91.19",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "136",
       51
      ],
      [
       "T+91.225s",
       "91.22",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Update: 2 LSA(s)",
       "96",
       52
      ],
      [
       "T+91.258s",
       "91.26",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Update: 3 LSA(s)",
       "112",
       53
      ],
      [
       "T+91.265s",
       "91.26",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       54
      ],
      [
       "T+93.646s",
       "93.65",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Acknowledge: 5 LSA(s)",
       "124",
       55
      ],
      [
       "T+93.647s",
       "93.65",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Acknowledge: 9 LSA(s)",
       "204",
       56
      ],
      [
       "T+97.279s",
       "97.28",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       58
      ],
      [
       "T+97.334s",
       "97.33",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "136",
       59
      ],
      [
       "T+99.836s",
       "99.84",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Acknowledge: 1 LSA(s)",
       "44",
       61
      ],
      [
       "T+101.020s",
       "101.02",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       62
      ],
      [
       "T+106.484s",
       "106.48",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       65
      ],
      [
       "T+110.389s",
       "110.39",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       67
      ],
      [
       "T+116.470s",
       "116.47",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       69
      ],
      [
       "T+117.941s",
       "117.94",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Update: 2 LSA(s)",
       "84",
       71
      ],
      [
       "T+120.093s",
       "120.09",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       72
      ],
      [
       "T+120.444s",
       "120.44",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Acknowledge: 2 LSA(s)",
       "64",
       73
      ],
      [
       "T+125.698s",
       "125.70",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       75
      ],
      [
       "T+129.149s",
       "129.15",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       77
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 1.55 s.",
   "data": {
    "neighbors": [
     {
      "protocol": "CDP",
      "frames": 5,
      "names": [
       "name-02",
       "name-01"
      ]
     }
    ],
    "ospf": {
     "packets": 47,
     "hello_s": 1.55,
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
       "name-02, name-01"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 275 bps, 73% of bytes.",
   "data": {
    "conversations": 3,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 4432.0,
      "share_pct": 73.0,
      "rate_bps": 274.535
     },
     {
      "server": "198.18.0.4",
      "service": "OSPF",
      "pattern": "Other IP",
      "flows": 1,
      "clients": 1,
      "bytes": 1638.0,
      "share_pct": 27.0,
      "rate_bps": 13104.0
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 73.0,
     "Other IP": 27.0
    },
    "rtp": [],
    "headline": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 275 bps, 73% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 73%, other IP 27%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 4.3 KB (73%), 275 bps",
     "198.18.0.4 OSPF: other IP, 1 conversation(s), 1.6 KB (27%), 13 kbps"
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
       "4.3 KB",
       "73.0%",
       "275 bps",
       "4.3 KB / 0 B"
      ],
      [
       "198.18.0.4",
       "OSPF",
       "Other IP",
       1,
       1,
       "1.6 KB",
       "27.0%",
       "13 kbps",
       "964 B / 674 B"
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
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       20,
       "2.3 KB",
       "124.4 s",
       "152 bps",
       "ip.addr==198.18.0.1 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.4:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       16,
       "2.0 KB",
       "129.1 s",
       "129 bps",
       "ip.addr==198.18.0.4 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.1:",
       "198.18.0.4",
       "OSPF",
       "Other IP",
       11,
       "1.6 KB",
       "0.0 s",
       "0 bps",
       "ip.addr==198.18.0.1 && ip.addr==198.18.0.4"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "",
   "data": {
    "names": {
     "02:00:5e:00:00:02": "R4",
     "02:00:5e:00:00:01": "R1"
    },
    "_ports": {
     "02:00:5e:00:00:02": "Et0/1",
     "02:00:5e:00:00:01": "Et0/1"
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
       "Ethernet0/1",
       "02:00:5e:00:00:01"
      ],
      [
       "-",
       "CDP",
       "R4",
       "Ethernet0/1",
       "02:00:5e:00:00:02"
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
  "headline": "Packet breakdown: 11 packets, 10 kinds of message (OSPF)",
  "points": [
   "R4 silent for 53.70 s (dead 40 s)",
   "Flooding at T+35.79: 4 LSA(s) updated",
   "Adjacency built at T+91.14: database exchange in 126 ms",
   "Flooding at T+97.33: 1 LSA(s) updated",
   "Flooding at T+117.94: 2 LSA(s) updated"
  ],
  "cause": "",
  "counts": {
   "critical": 1,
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
   "tone": "warn"
  },
  {
   "label": "Critical findings",
   "tone": "bad"
  }
 ]
}
```
