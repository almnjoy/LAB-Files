# Packet capture analysis: Packet breakdown: 5 packets, 4 kinds of message (OSPF)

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

- Source: capture-0daa44e3 (pcap)
- Packets: 36, duration 73.672 s, 3.7 KB

## Verdict (engine)

**info**: Packet breakdown: 5 packets, 4 kinds of message (OSPF)

- Area mismatch (T+42.71 to the end of the capture): R1 sends 0.0.0.1, R4 sends 0.0.0.2
- Flooding at T+22.02: 1 LSA(s) updated

Key numbers: Frames 36; Duration 73.7 s; OSPF routers 2; OSPF packets 18; LSAs flooded 1; LSAs flushed 0; Critical findings 1

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[critical] Area mismatch (T+42.71 to the end of the capture): R1 sends 0.0.0.1, R4 sends 0.0.0.2** (ospf)
   From T+42.71 to the end of the capture the two routers on this wire advertise different areas: R1 (198.18.1.1) 0.0.0.1, R4 (198.18.2.4) 0.0.0.2. A router drops any hello whose area ID is not the area of the interface it arrived on, so neither side lists the other as a neighbor. An adjacency that was up before only goes down when the dead timer runs out. Nothing in the hello is answered and nothing is logged by default: the evidence is the area field itself.
   Filter: `ospf.msg == 1 && ospf.area_id == 0.0.0.2` · frames 23
2. **[info] 5 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.1), OSPF LS Update, OSPF LS Acknowledge, OSPF Hello (area 0.0.0.2).
   Filter: `ospf`
3. **[info] Flooding at T+22.02: 1 LSA(s) updated** (ospf)
   T+22.021 to T+22.021: 1 LS Update. New or refreshed: Router 198.18.1.1 seq 0x8000000d. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 12
4. **[info] 2 conversation(s) across 1 service(s)** (flows)
   2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 228 bps, 100% of bytes. Traffic by pattern: keepalive / heartbeat 51%, control plane / multicast hellos 49%.
   Filter: `ip`
5. **[ok] R1 sends a hello every 9.6 s** (ospf)
   8 hellos, median gap 9.61 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.1`
6. **[ok] R4 sends a hello every 9.5 s** (ospf)
   8 hellos, median gap 9.50 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.4`

## Details by area

### Capture overview

36 frames over 73.7 s (3.7 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 18 | 50.0% |
| LOOP | 16 | 44.4% |
| CDP | 2 | 5.6% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.4 <-> 224.0.0.5 | 9 | 974 B |
| 198.18.0.1 <-> 224.0.0.5 | 9 | 1010 B |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 8 | 480 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 8 | 480 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 1 | 408 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 1 | 408 B |

### Packet breakdown

5 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+0.587s | OSPF Hello (area 0.0.0.1) | R1 -> 224.0.0.5 | 114 | 2 |
| 2 | T+3.697s | OSPF Hello (area 0.0.0.1) | R4 -> 224.0.0.5 | 114 | 4 |
| 3 | T+22.021s | OSPF LS Update | R1 -> 224.0.0.5 | 98 | 12 |
| 4 | T+24.523s | OSPF LS Acknowledge | R4 -> 224.0.0.5 | 78 | 15 |
| 5 | T+42.713s | OSPF Hello (area 0.0.0.2) | R4 -> 224.0.0.5 | 110 | 23 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.1): R1 -> 224.0.0.5

T+0.587s (+0.587 s), frame 2, 114 bytes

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
  - Identification: 0x110d (4365) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x946e [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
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
    - Active Neighbor: 198.18.2.4 _(offset 78, 4 B)_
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

#### #2 OSPF Hello (area 0.0.0.1): R4 -> 224.0.0.5

T+3.697s (+3.697 s), frame 4, 114 bytes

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
  - Identification: 0x1257 (4695) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x9321 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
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
    - Active Neighbor: 198.18.1.1 _(offset 78, 4 B)_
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

#### #3 OSPF LS Update: R1 -> 224.0.0.5

T+22.021s (+22.021 s), frame 12, 98 bytes

Carries full LSAs. The only message that actually changes a database.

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
  - Total Length: 84 _(offset 16, 2 B)_
  - Identification: 0x1113 (4371) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x9478 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 64 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x6949 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 40 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 36 _(offset 62, 36 B)_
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
      - Sequence Number: 0x8000000d _(offset 74, 4 B)_
      - Checksum: 0x8329 _(offset 78, 2 B)_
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
      - Type: Transit  ID: 198.18.0.1       Data: 198.18.0.1       Metric: 10 _(offset 86, 12 B)_
        - Link ID: 198.18.0.1 - IP address of Designated Router _(offset 86, 4 B)_
        - Link Data: 198.18.0.1 _(offset 90, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 10 _(offset 96, 2 B)_

#### #4 OSPF LS Acknowledge: R4 -> 224.0.0.5

T+24.523s (+24.523 s), frame 15, 78 bytes

LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.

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
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x125d (4701) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x933f [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xcc64 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 1 (Router-LSA), len 36 _(offset 58, 20 B)_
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
    - Link State ID: 198.18.1.1 _(offset 62, 4 B)_
    - Advertising Router: 198.18.1.1 _(offset 66, 4 B)_
    - Sequence Number: 0x8000000d _(offset 70, 4 B)_
    - Checksum: 0x8329 _(offset 74, 2 B)_
    - Length: 36 _(offset 76, 2 B)_

#### #5 OSPF Hello (area 0.0.0.2): R4 -> 224.0.0.5

T+42.713s (+42.713 s), frame 23, 110 bytes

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
  - Total Length: 96 _(offset 16, 2 B)_
  - Identification: 0x1272 (4722) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x930a [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.2 _(offset 42, 4 B)_
    - Checksum: 0xe494 [correct] _(offset 46, 2 B)_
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
    - Checksum: 0x7fc4 _(offset 78, 2 B)_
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
      - Local Interface ID: 00000003 _(offset 94, 4 B)_
    - Unknown LLS TLV _(offset 98, 12 B)_
      - TLV Type: 32768 _(offset 98, 2 B)_
      - TLV Length: 8 _(offset 100, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 18 OSPF packet(s): 16 Hello, 1 LS Update, 1 LS Acknowledge.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R1 (198.18.1.1) | T+0.59 | T+67.19 | 8 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.2.4 |
| R4 (198.18.2.4) | T+3.70 | T+32.50 | 4 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.1.1 |
| R4 (198.18.2.4) | T+42.71 | T+70.18 | 4 | 0.0.0.2 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | none |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+22.02 | R1 (198.18.1.1) | Router 198.18.1.1 | 198.18.1.1 | 0x8000000d | 1 | newer copy, replaces the old one; links: transit 198.18.0.1 | 12 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+0.587s | 0.59 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 2 |
| T+3.697s | 3.70 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 4 |
| T+9.728s | 9.73 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 5 |
| T+13.401s | 13.40 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 7 |
| T+19.343s | 19.34 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 9 |
| T+22.021s | 22.02 | R1 (198.18.1.1) -> 224.0.0.5 | LS Update: 1 LSA(s) | 64 | 12 |
| T+22.903s | 22.90 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 13 |
| T+24.523s | 24.52 | R4 (198.18.2.4) -> 224.0.0.5 | LS Acknowledge: 1 LSA(s) | 44 | 15 |
| T+29.014s | 29.01 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 16 |
| T+32.502s | 32.50 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 19 |
| T+38.695s | 38.70 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 21 |
| T+42.713s | 42.71 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.2, DR 0.0.0.0 | 44 | 23 |
| T+48.293s | 48.29 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 25 |
| T+51.749s | 51.75 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.2, DR 0.0.0.0 | 44 | 27 |
| T+57.368s | 57.37 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 29 |
| T+60.787s | 60.79 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.2, DR 0.0.0.0 | 44 | 31 |
| T+67.194s | 67.19 | R1 (198.18.1.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 33 |
| T+70.176s | 70.18 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.2, DR 0.0.0.0 | 44 | 35 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 3.67 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 2 | name-02, name-01 |

### Traffic patterns

2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 228 bps, 100% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 1.9 KB | 100.0% | 228 bps | 1.9 KB / 0 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.1: | 224.0.0.5 | OSPF | Keepalive / heartbeat | 9 | 1010 B | 66.6 s | 121 bps | ip.addr==198.18.0.1 && ip.addr==224.0.0.5 |
| 198.18.0.4: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 9 | 974 B | 66.5 s | 117 bps | ip.addr==198.18.0.4 && ip.addr==224.0.0.5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R1 | Ethernet0/1 | 02:00:5e:00:00:01 |
| - | CDP | R4 | Ethernet0/1 | 02:00:5e:00:00:02 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-0daa44e3",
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
  "packets": 36,
  "duration_s": 73.672,
  "bytes": 3760.0,
  "bytes_h": "3.7 KB",
  "start": "",
  "avg_pps": 0.5,
  "focus_packets": 36,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "critical",
   "category": "ospf",
   "title": "Area mismatch (T+42.71 to the end of the capture): R1 sends 0.0.0.1, R4 sends 0.0.0.2",
   "detail": "From T+42.71 to the end of the capture the two routers on this wire advertise different areas: R1 (198.18.1.1) 0.0.0.1, R4 (198.18.2.4) 0.0.0.2. A router drops any hello whose area ID is not the area of the interface it arrived on, so neither side lists the other as a neighbor. An adjacency that was up before only goes down when the dead timer runs out. Nothing in the hello is answered and nothing is logged by default: the evidence is the area field itself.",
   "evidence": "ospf.msg == 1 && ospf.area_id == 0.0.0.2",
   "frames": [
    23
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "breakdown",
   "title": "5 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.1), OSPF LS Update, OSPF LS Acknowledge, OSPF Hello (area 0.0.0.2).",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+22.02: 1 LSA(s) updated",
   "detail": "T+22.021 to T+22.021: 1 LS Update. New or refreshed: Router 198.18.1.1 seq 0x8000000d. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    12
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "2 conversation(s) across 1 service(s)",
   "detail": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 228 bps, 100% of bytes. Traffic by pattern: keepalive / heartbeat 51%, control plane / multicast hellos 49%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R1 sends a hello every 9.6 s",
   "detail": "8 hellos, median gap 9.61 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.1",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R4 sends a hello every 9.5 s",
   "detail": "8 hellos, median gap 9.50 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.4",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "36 frames over 73.7 s (3.7 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      1.23,
      2.46,
      3.68,
      4.91,
      6.14,
      7.37,
      8.6,
      9.82,
      11.05,
      12.28,
      13.51,
      14.73,
      15.96,
      17.19,
      18.42,
      19.65,
      20.87,
      22.1,
      23.33,
      24.56,
      25.79,
      27.01,
      28.24,
      29.47,
      30.7,
      31.92,
      33.15,
      34.38,
      35.61,
      36.84,
      38.06,
      39.29,
      40.52,
      41.75,
      42.98,
      44.2,
      45.43,
      46.66,
      47.89,
      49.11,
      50.34,
      51.57,
      52.8,
      54.03,
      55.25,
      56.48,
      57.71,
      58.94,
      60.17,
      61.39,
      62.62,
      63.85,
      65.08,
      66.31,
      67.53,
      68.76,
      69.99,
      71.22,
      72.44
     ],
     "all": [
      2,
      0,
      1,
      1,
      0,
      0,
      0,
      1,
      1,
      0,
      1,
      1,
      0,
      0,
      0,
      1,
      1,
      2,
      1,
      2,
      0,
      0,
      0,
      1,
      1,
      0,
      2,
      1,
      0,
      0,
      0,
      1,
      1,
      0,
      1,
      1,
      0,
      0,
      0,
      1,
      1,
      0,
      1,
      1,
      0,
      0,
      1,
      0,
      1,
      1,
      0,
      1,
      0,
      0,
      1,
      0,
      0,
      2,
      0,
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
     "bin_s": 1.228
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
       18,
       "50.0%"
      ],
      [
       "LOOP",
       16,
       "44.4%"
      ],
      [
       "CDP",
       2,
       "5.6%"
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
       "198.18.0.4 <-> 224.0.0.5",
       9,
       "974 B"
      ],
      [
       "198.18.0.1 <-> 224.0.0.5",
       9,
       "1010 B"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       8,
       "480 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       8,
       "480 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02",
       1,
       "408 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01",
       1,
       "408 B"
      ]
     ]
    }
   ]
  },
  "breakdown": {
   "summary": "5 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.",
   "data": {
    "cards": [
     {
      "n": 1,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 0.587,
      "clock": "T+0.587s",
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
          "text": "Identification: 0x110d (4365)",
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
          "text": "Header Checksum: 0x946e [validation disabled]",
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
      "t": 3.697,
      "clock": "T+3.697s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 4,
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
          "text": "Identification: 0x1257 (4695)",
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
          "text": "Header Checksum: 0x9321 [validation disabled]",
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
      "kind": "OSPF LS Update",
      "t": 22.021,
      "clock": "T+22.021s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 12,
      "link": "",
      "len": 98,
      "summary": "Carries full LSAs. The only message that actually changes a database.",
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
          "text": "Total Length: 84",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x1113 (4371)",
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
          "text": "Header Checksum: 0x9478 [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.1.1",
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
            "text": "Checksum: 0x6949 [correct]",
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
              "text": "Sequence Number: 0x8000000d",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x8329",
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
              "text": "Type: Transit  ID: 198.18.0.1       Data: 198.18.0.1       Metric: 10",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.1 - IP address of Designated Router",
                "pos": 86,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.0.1",
                "pos": 90,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 2 - Connection to a transit network",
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
      "n": 4,
      "kind": "OSPF LS Acknowledge",
      "t": 24.523,
      "clock": "T+24.523s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 15,
      "link": "",
      "len": 78,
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
          "text": "Total Length: 64",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x125d (4701)",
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
          "text": "Header Checksum: 0x933f [validation disabled]",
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
            "text": "Message Type: LS Acknowledge (5)",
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
            "text": "Checksum: 0xcc64 [correct]",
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
          "text": "LSA-type 1 (Router-LSA), len 36",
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
            "text": "Link State ID: 198.18.1.1",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.1",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000d",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x8329",
            "pos": 74,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 36",
            "pos": 76,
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
      "kind": "OSPF Hello (area 0.0.0.2)",
      "t": 42.713,
      "clock": "T+42.713s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 23,
      "link": "",
      "len": 110,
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
          "text": "Total Length: 96",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x1272 (4722)",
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
          "text": "Header Checksum: 0x930a [validation disabled]",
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
            "text": "Area ID: 0.0.0.2",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xe494 [correct]",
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
            "text": "Checksum: 0x7fc4",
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
              "text": "Local Interface ID: 00000003",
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
       "T+0.587s",
       "OSPF Hello (area 0.0.0.1)",
       "R1 -> 224.0.0.5",
       114,
       2
      ],
      [
       2,
       "T+3.697s",
       "OSPF Hello (area 0.0.0.1)",
       "R4 -> 224.0.0.5",
       114,
       4
      ],
      [
       3,
       "T+22.021s",
       "OSPF LS Update",
       "R1 -> 224.0.0.5",
       98,
       12
      ],
      [
       4,
       "T+24.523s",
       "OSPF LS Acknowledge",
       "R4 -> 224.0.0.5",
       78,
       15
      ],
      [
       5,
       "T+42.713s",
       "OSPF Hello (area 0.0.0.2)",
       "R4 -> 224.0.0.5",
       110,
       23
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 18 OSPF packet(s): 16 Hello, 1 LS Update, 1 LS Acknowledge.",
   "data": {
    "names": {
     "198.18.1.1": "R1 (198.18.1.1)",
     "198.18.2.4": "R4 (198.18.2.4)"
    },
    "messages": [
     {
      "no": 2,
      "epoch": 1795996800.5868,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 0.5868
     },
     {
      "no": 4,
      "epoch": 1795996803.6966,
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
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "t": 3.6966
     },
     {
      "no": 5,
      "epoch": 1795996809.7281,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 9.7281
     },
     {
      "no": 7,
      "epoch": 1795996813.401,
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
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "t": 13.401
     },
     {
      "no": 9,
      "epoch": 1795996819.3428,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 19.3428
     },
     {
      "no": 12,
      "epoch": 1795996822.0212,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.1",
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
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.1",
          "metric": "10"
         }
        ]
       }
      ],
      "reqs": [],
      "t": 22.0212
     },
     {
      "no": 13,
      "epoch": 1795996822.9028,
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
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "t": 22.9028
     },
     {
      "no": 15,
      "epoch": 1795996824.5233,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.4",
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
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "36"
       }
      ],
      "reqs": [],
      "t": 24.5233
     },
     {
      "no": 16,
      "epoch": 1795996829.0139,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 29.0139
     },
     {
      "no": 19,
      "epoch": 1795996832.5016,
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
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.1.1"
      ],
      "lsas": [],
      "reqs": [],
      "t": 32.5016
     },
     {
      "no": 21,
      "epoch": 1795996838.6953,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 38.6953
     },
     {
      "no": 23,
      "epoch": 1795996842.7131,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.2",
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
      "t": 42.7131
     },
     {
      "no": 25,
      "epoch": 1795996848.2929,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 48.2929
     },
     {
      "no": 27,
      "epoch": 1795996851.7495,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.2",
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
      "t": 51.7495
     },
     {
      "no": 29,
      "epoch": 1795996857.3676,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 57.3676
     },
     {
      "no": 31,
      "epoch": 1795996860.7869,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.2",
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
      "t": 60.7869
     },
     {
      "no": 33,
      "epoch": 1795996867.194,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.1",
      "area": "0.0.0.1",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.1",
      "bdr": "198.18.0.4",
      "nbrs": [
       "198.18.2.4"
      ],
      "lsas": [],
      "reqs": [],
      "t": 67.194
     },
     {
      "no": 35,
      "epoch": 1795996870.1758,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.2.4",
      "area": "0.0.0.2",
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
      "t": 70.1758
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.1",
      "name": "R1 (198.18.1.1)",
      "ip": "198.18.0.1",
      "n": 8,
      "cadence": 9.6146,
      "segments": [
       {
        "first": 0.5868,
        "last": 67.194,
        "n": 8,
        "no": 2,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.1",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.2.4"
        ]
       }
      ],
      "times": [
       0.5868,
       9.7281,
       19.3428,
       29.0139,
       38.6953,
       48.2929,
       57.3676,
       67.194
      ]
     },
     {
      "rid": "198.18.2.4",
      "name": "R4 (198.18.2.4)",
      "ip": "198.18.0.4",
      "n": 8,
      "cadence": 9.5018,
      "segments": [
       {
        "first": 3.6966,
        "last": 32.5016,
        "n": 4,
        "no": 4,
        "area": "0.0.0.1",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.1",
        "bdr": "198.18.0.4",
        "nbrs": [
         "198.18.1.1"
        ]
       },
       {
        "first": 42.7131,
        "last": 70.1758,
        "n": 4,
        "no": 23,
        "area": "0.0.0.2",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "0.0.0.0",
        "bdr": "0.0.0.0",
        "nbrs": []
       }
      ],
      "times": [
       3.6966,
       13.401,
       22.9028,
       32.5016,
       42.7131,
       51.7495,
       60.7869,
       70.1758
      ]
     }
    ],
    "builds": [
     {
      "start": 22.0212,
      "end": 22.0212,
      "counts": {
       "LS Update": 1
      },
      "frames": [
       12
      ],
      "lsas": [
       {
        "t": 22.0212,
        "from": "198.18.1.1",
        "no": 12,
        "age": 1,
        "type": 1,
        "id": "198.18.1.1",
        "adv": "198.18.1.1",
        "seq": "0x8000000d",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.0.1",
          "data": "198.18.0.1",
          "metric": "10"
         }
        ]
       }
      ]
     },
     {
      "start": 24.5233,
      "end": 24.5233,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       15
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
       "T+0.59",
       "T+67.19",
       8,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.1 / 198.18.0.4",
       "198.18.2.4"
      ],
      [
       "R4 (198.18.2.4)",
       "T+3.70",
       "T+32.50",
       4,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.1 / 198.18.0.4",
       "198.18.1.1"
      ],
      [
       "R4 (198.18.2.4)",
       "T+42.71",
       "T+70.18",
       4,
       "0.0.0.2",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "0.0.0.0 / 0.0.0.0",
       "none"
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
       "T+22.02",
       "R1 (198.18.1.1)",
       "Router 198.18.1.1",
       "198.18.1.1",
       "0x8000000d",
       1,
       "newer copy, replaces the old one; links: transit 198.18.0.1",
       12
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
       "T+0.587s",
       "0.59",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       2
      ],
      [
       "T+3.697s",
       "3.70",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       4
      ],
      [
       "T+9.728s",
       "9.73",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       5
      ],
      [
       "T+13.401s",
       "13.40",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       7
      ],
      [
       "T+19.343s",
       "19.34",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       9
      ],
      [
       "T+22.021s",
       "22.02",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "64",
       12
      ],
      [
       "T+22.903s",
       "22.90",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       13
      ],
      [
       "T+24.523s",
       "24.52",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "LS Acknowledge: 1 LSA(s)",
       "44",
       15
      ],
      [
       "T+29.014s",
       "29.01",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       16
      ],
      [
       "T+32.502s",
       "32.50",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       19
      ],
      [
       "T+38.695s",
       "38.70",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       21
      ],
      [
       "T+42.713s",
       "42.71",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.2, DR 0.0.0.0",
       "44",
       23
      ],
      [
       "T+48.293s",
       "48.29",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       25
      ],
      [
       "T+51.749s",
       "51.75",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.2, DR 0.0.0.0",
       "44",
       27
      ],
      [
       "T+57.368s",
       "57.37",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       29
      ],
      [
       "T+60.787s",
       "60.79",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.2, DR 0.0.0.0",
       "44",
       31
      ],
      [
       "T+67.194s",
       "67.19",
       "R1 (198.18.1.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       33
      ],
      [
       "T+70.176s",
       "70.18",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.2, DR 0.0.0.0",
       "44",
       35
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 3.67 s.",
   "data": {
    "neighbors": [
     {
      "protocol": "CDP",
      "frames": 2,
      "names": [
       "name-02",
       "name-01"
      ]
     }
    ],
    "ospf": {
     "packets": 18,
     "hello_s": 3.67,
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
       "name-02, name-01"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 228 bps, 100% of bytes.",
   "data": {
    "conversations": 2,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 1984.0,
      "share_pct": 100.0,
      "rate_bps": 228.0821
     }
    ],
    "patterns": {
     "Keepalive / heartbeat": 50.9,
     "Control plane / multicast hellos": 49.1
    },
    "rtp": [],
    "headline": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 228 bps, 100% of bytes",
    "points": [
     "Traffic by pattern: keepalive / heartbeat 51%, control plane / multicast hellos 49%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 1.9 KB (100%), 228 bps"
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
       "1.9 KB",
       "100.0%",
       "228 bps",
       "1.9 KB / 0 B"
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
       "Keepalive / heartbeat",
       9,
       "1010 B",
       "66.6 s",
       "121 bps",
       "ip.addr==198.18.0.1 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.4:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       9,
       "974 B",
       "66.5 s",
       "117 bps",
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
     "02:00:5e:00:00:01": "R1",
     "02:00:5e:00:00:02": "R4"
    },
    "_ports": {
     "02:00:5e:00:00:01": "Et0/1",
     "02:00:5e:00:00:02": "Et0/1"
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
  "headline": "Packet breakdown: 5 packets, 4 kinds of message (OSPF)",
  "points": [
   "Area mismatch (T+42.71 to the end of the capture): R1 sends 0.0.0.1, R4 sends 0.0.0.2",
   "Flooding at T+22.02: 1 LSA(s) updated"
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
   "tone": "good"
  },
  {
   "label": "Critical findings",
   "tone": "bad"
  }
 ]
}
```
