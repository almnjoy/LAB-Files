# Packet capture analysis: Packet breakdown: 4 packets, 3 kinds of message (OSPF)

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

- Source: capture-b8509a57 (pcap)
- Packets: 32, duration 57.214 s, 3.4 KB

## Verdict (engine)

**info**: Packet breakdown: 4 packets, 3 kinds of message (OSPF)

- Flooding at T+7.56: 1 flushed
- Flooding at T+11.83: 1 flushed

Key numbers: Frames 32; Duration 57.2 s; OSPF routers 2; OSPF packets 18; LSAs flooded 2; LSAs flushed 2; Critical findings 0

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[info] 4 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.1), OSPF LS Update (flush, MaxAge), OSPF LS Acknowledge.
   Filter: `ospf`
2. **[info] Flooding at T+7.56: 1 flushed** (ospf)
   T+7.557 to T+7.557: 1 LS Update. Flushed (age 3600): Summary (Type 3) 198.18.3.0 (adv 198.18.4.1). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 5
3. **[info] Flooding at T+11.83: 1 flushed** (ospf)
   T+11.827 to T+11.827: 1 LS Acknowledge, 1 LS Update. Flushed (age 3600): Summary (Type 3) 198.18.3.0 (adv 198.18.1.3). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 8, 9
4. **[info] 2 conversation(s) across 1 service(s)** (flows)
   2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 272 bps, 100% of bytes. Traffic by pattern: control plane / multicast hellos 100%.
   Filter: `ip`
5. **[ok] R3 sends a hello every 9.4 s** (ospf)
   7 hellos, median gap 9.39 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.3`
6. **[ok] R4 sends a hello every 9.3 s** (ospf)
   7 hellos, median gap 9.25 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.4`

## Details by area

### Capture overview

32 frames over 57.2 s (3.4 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 18 | 56.2% |
| LOOP | 12 | 37.5% |
| CDP | 2 | 6.2% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.4 <-> 224.0.0.5 | 9 | 966 B |
| 198.18.0.3 <-> 224.0.0.5 | 9 | 966 B |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 6 | 360 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 6 | 360 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 1 | 408 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 1 | 408 B |

### Packet breakdown

4 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+0.000s | OSPF Hello (area 0.0.0.1) | R3 -> 224.0.0.5 | 114 | 1 |
| 2 | T+0.048s | OSPF Hello (area 0.0.0.1) | R4 -> 224.0.0.5 | 114 | 2 |
| 3 | T+7.557s | OSPF LS Update (flush, MaxAge) | R4 -> 224.0.0.5 | 90 | 5 |
| 4 | T+10.059s | OSPF LS Acknowledge | R3 -> 224.0.0.5 | 78 | 8 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.1): R3 -> 224.0.0.5

T+0.000s (+0.000 s), frame 1, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x00c3 (195) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xabb6 [validation disabled] _(offset 24, 2 B)_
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

T+0.048s (+0.048 s), frame 2, 114 bytes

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
  - Identification: 0x00cf (207) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xaba9 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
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
    - Active Neighbor: 198.18.1.3 _(offset 78, 4 B)_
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

#### #3 OSPF LS Update (flush, MaxAge): R4 -> 224.0.0.5

T+7.557s (+7.557 s), frame 5, 90 bytes

An LSA sent with age 3600 (MaxAge): every router removes it from its database. This is how OSPF withdraws something.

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
  - Total Length: 76 _(offset 16, 2 B)_
  - Identification: 0x00d1 (209) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xabbf [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 56 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xddb3 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 32 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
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
      - Link State ID: 198.18.3.0 _(offset 66, 4 B)_
      - Advertising Router: 198.18.4.1 _(offset 70, 4 B)_
      - Sequence Number: 0x80000002 _(offset 74, 4 B)_
      - Checksum: 0xf86e _(offset 78, 2 B)_
      - Length: 28 _(offset 80, 2 B)_
      - Netmask: 255.255.255.0 _(offset 82, 4 B)_
      - TOS: 0 _(offset 86, 1 B)_
      - Metric: 16777215 _(offset 87, 3 B)_

#### #4 OSPF LS Acknowledge: R3 -> 224.0.0.5

T+10.059s (+10.059 s), frame 8, 78 bytes

LSA headers only: got it, stop retransmitting. Without it the sender resends every 5 s.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.3, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x00c6 (198) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xabd7 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xdfc1 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 58, 20 B)_
    - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 58, 2 B)_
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
    - Link State ID: 198.18.3.0 _(offset 62, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 66, 4 B)_
    - Sequence Number: 0x80000002 _(offset 70, 4 B)_
    - Checksum: 0xf86e _(offset 74, 2 B)_
    - Length: 28 _(offset 76, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 18 OSPF packet(s): 14 Hello, 2 LS Update, 2 LS Acknowledge.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R3 (198.18.1.3) | T+0.00 | T+56.77 | 7 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.3 / 198.18.0.4 | 198.18.2.4 |
| R4 (198.18.2.4) | T+0.05 | T+56.17 | 7 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.3 / 198.18.0.4 | 198.18.1.3 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+7.56 | R4 (198.18.2.4) | Summary (Type 3) 198.18.3.0/255.255.255.0 | 198.18.4.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 5 |
| T+11.83 | R3 (198.18.1.3) | Summary (Type 3) 198.18.3.0/255.255.255.0 | 198.18.1.3 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 9 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+0.000s | 0.00 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 1 |
| T+0.048s | 0.05 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 2 |
| T+7.557s | 7.56 | R4 (198.18.2.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 5 |
| T+9.284s | 9.28 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 6 |
| T+9.939s | 9.94 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 7 |
| T+10.059s | 10.06 | R3 (198.18.1.3) -> 224.0.0.5 | LS Acknowledge: 1 LSA(s) | 44 | 8 |
| T+11.827s | 11.83 | R3 (198.18.1.3) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 9 |
| T+14.328s | 14.33 | R4 (198.18.2.4) -> 224.0.0.5 | LS Acknowledge: 1 LSA(s) | 44 | 11 |
| T+19.241s | 19.24 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 14 |
| T+19.463s | 19.46 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 15 |
| T+28.520s | 28.52 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 18 |
| T+28.881s | 28.88 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 19 |
| T+37.664s | 37.66 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 22 |
| T+38.095s | 38.10 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 24 |
| T+46.920s | 46.92 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 26 |
| T+47.461s | 47.46 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 28 |
| T+56.173s | 56.17 | R4 (198.18.2.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 30 |
| T+56.770s | 56.77 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.3 | 48 | 31 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 1.73 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 2 | name-01, name-02 |

### Traffic patterns

2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 272 bps, 100% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 1.9 KB | 100.0% | 272 bps | 1.9 KB / 0 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.3: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 9 | 966 B | 56.8 s | 136 bps | ip.addr==198.18.0.3 && ip.addr==224.0.0.5 |
| 198.18.0.4: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 9 | 966 B | 56.1 s | 138 bps | ip.addr==198.18.0.4 && ip.addr==224.0.0.5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R3 | Ethernet0/0 | 02:00:5e:00:00:01 |
| - | CDP | R4 | Ethernet0/0 | 02:00:5e:00:00:02 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-b8509a57",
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
  "packets": 32,
  "duration_s": 57.214,
  "bytes": 3468.0,
  "bytes_h": "3.4 KB",
  "start": "",
  "avg_pps": 0.6,
  "focus_packets": 32,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "info",
   "category": "breakdown",
   "title": "4 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.1), OSPF LS Update (flush, MaxAge), OSPF LS Acknowledge.",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+7.56: 1 flushed",
   "detail": "T+7.557 to T+7.557: 1 LS Update. Flushed (age 3600): Summary (Type 3) 198.18.3.0 (adv 198.18.4.1). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    5
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+11.83: 1 flushed",
   "detail": "T+11.827 to T+11.827: 1 LS Acknowledge, 1 LS Update. Flushed (age 3600): Summary (Type 3) 198.18.3.0 (adv 198.18.1.3). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    8,
    9
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "2 conversation(s) across 1 service(s)",
   "detail": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 272 bps, 100% of bytes. Traffic by pattern: control plane / multicast hellos 100%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R3 sends a hello every 9.4 s",
   "detail": "7 hellos, median gap 9.39 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.3",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R4 sends a hello every 9.3 s",
   "detail": "7 hellos, median gap 9.25 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.4",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "32 frames over 57.2 s (3.4 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      0.95,
      1.91,
      2.86,
      3.81,
      4.77,
      5.72,
      6.67,
      7.63,
      8.58,
      9.54,
      10.49,
      11.44,
      12.4,
      13.35,
      14.3,
      15.26,
      16.21,
      17.16,
      18.12,
      19.07,
      20.02,
      20.98,
      21.93,
      22.89,
      23.84,
      24.79,
      25.75,
      26.7,
      27.65,
      28.61,
      29.56,
      30.51,
      31.47,
      32.42,
      33.37,
      34.33,
      35.28,
      36.24,
      37.19,
      38.14,
      39.1,
      40.05,
      41.0,
      41.96,
      42.91,
      43.86,
      44.82,
      45.77,
      46.72,
      47.68,
      48.63,
      49.59,
      50.54,
      51.49,
      52.45,
      53.4,
      54.35,
      55.31,
      56.26
     ],
     "all": [
      2,
      1,
      0,
      0,
      0,
      0,
      0,
      2,
      0,
      1,
      2,
      0,
      2,
      0,
      0,
      1,
      0,
      0,
      1,
      1,
      2,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      1,
      1,
      1,
      0,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      4,
      0,
      0,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      3,
      0,
      0,
      0,
      0,
      1,
      0,
      0,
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
     "bin_s": 0.954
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
       "56.2%"
      ],
      [
       "LOOP",
       12,
       "37.5%"
      ],
      [
       "CDP",
       2,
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
       "198.18.0.4 <-> 224.0.0.5",
       9,
       "966 B"
      ],
      [
       "198.18.0.3 <-> 224.0.0.5",
       9,
       "966 B"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       6,
       "360 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       6,
       "360 B"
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
   "summary": "4 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.",
   "data": {
    "cards": [
     {
      "n": 1,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 0.0,
      "clock": "T+0.000s",
      "from": "R3",
      "to": "224.0.0.5",
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "frame": 1,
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
          "text": "Identification: 0x00c3 (195)",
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
          "text": "Header Checksum: 0xabb6 [validation disabled]",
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
      "t": 0.048,
      "clock": "T+0.048s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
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
          "text": "Identification: 0x00cf (207)",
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
          "text": "Header Checksum: 0xaba9 [validation disabled]",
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
            "text": "Active Neighbor: 198.18.1.3",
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
      "kind": "OSPF LS Update (flush, MaxAge)",
      "t": 7.557,
      "clock": "T+7.557s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 5,
      "link": "",
      "len": 90,
      "summary": "An LSA sent with age 3600 (MaxAge): every router removes it from its database. This is how OSPF withdraws something.",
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
          "text": "Total Length: 76",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x00d1 (209)",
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
          "text": "Header Checksum: 0xabbf [validation disabled]",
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
        "size": 56,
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
            "text": "Packet Length: 56",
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
            "text": "Checksum: 0xddb3 [correct]",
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
          "size": 32,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 1",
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
              "text": "Link State ID: 198.18.3.0",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.1",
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
              "text": "Checksum: 0xf86e",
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
              "text": "Netmask: 255.255.255.0",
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
      "t": 10.059,
      "clock": "T+10.059s",
      "from": "R3",
      "to": "224.0.0.5",
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "frame": 8,
      "link": "",
      "len": 78,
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
          "text": "Total Length: 64",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x00c6 (198)",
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
          "text": "Header Checksum: 0xabd7 [validation disabled]",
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
            "text": "Checksum: 0xdfc1 [correct]",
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
            "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
            "text": "Link State ID: 198.18.3.0",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.1",
            "pos": 66,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000002",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xf86e",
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
       "R3 -> 224.0.0.5",
       114,
       1
      ],
      [
       2,
       "T+0.048s",
       "OSPF Hello (area 0.0.0.1)",
       "R4 -> 224.0.0.5",
       114,
       2
      ],
      [
       3,
       "T+7.557s",
       "OSPF LS Update (flush, MaxAge)",
       "R4 -> 224.0.0.5",
       90,
       5
      ],
      [
       4,
       "T+10.059s",
       "OSPF LS Acknowledge",
       "R3 -> 224.0.0.5",
       78,
       8
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 18 OSPF packet(s): 14 Hello, 2 LS Update, 2 LS Acknowledge.",
   "data": {
    "names": {
     "198.18.1.3": "R3 (198.18.1.3)",
     "198.18.2.4": "R4 (198.18.2.4)"
    },
    "messages": [
     {
      "no": 1,
      "epoch": 1795996800.0,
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
      "t": 0.0
     },
     {
      "no": 2,
      "epoch": 1795996800.0481,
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
      "t": 0.0481
     },
     {
      "no": 5,
      "epoch": 1795996807.5565,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.4",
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
        "id": "198.18.3.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "t": 7.5565
     },
     {
      "no": 6,
      "epoch": 1795996809.2841,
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
      "t": 9.2841
     },
     {
      "no": 7,
      "epoch": 1795996809.9386,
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
      "t": 9.9386
     },
     {
      "no": 8,
      "epoch": 1795996810.0595,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.3",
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
        "age": 3600,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28"
       }
      ],
      "reqs": [],
      "t": 10.0595
     },
     {
      "no": 9,
      "epoch": 1795996811.8269,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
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
        "id": "198.18.3.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "t": 11.8269
     },
     {
      "no": 11,
      "epoch": 1795996814.3285,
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
        "age": 3600,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28"
       }
      ],
      "reqs": [],
      "t": 14.3285
     },
     {
      "no": 14,
      "epoch": 1795996819.2414,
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
      "t": 19.2414
     },
     {
      "no": 15,
      "epoch": 1795996819.4627,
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
      "t": 19.4627
     },
     {
      "no": 18,
      "epoch": 1795996828.5203,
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
      "t": 28.5203
     },
     {
      "no": 19,
      "epoch": 1795996828.8814,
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
      "t": 28.8814
     },
     {
      "no": 22,
      "epoch": 1795996837.6641,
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
      "t": 37.6641
     },
     {
      "no": 24,
      "epoch": 1795996838.0955,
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
      "t": 38.0955
     },
     {
      "no": 26,
      "epoch": 1795996846.9197,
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
      "t": 46.9197
     },
     {
      "no": 28,
      "epoch": 1795996847.4611,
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
      "t": 47.4611
     },
     {
      "no": 30,
      "epoch": 1795996856.1733,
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
      "t": 56.1733
     },
     {
      "no": 31,
      "epoch": 1795996856.7701,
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
      "t": 56.7701
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.3",
      "name": "R3 (198.18.1.3)",
      "ip": "198.18.0.3",
      "n": 7,
      "cadence": 9.3921,
      "segments": [
       {
        "first": 0.0,
        "last": 56.7701,
        "n": 7,
        "no": 1,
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
       0.0,
       9.9386,
       19.4627,
       28.8814,
       38.0955,
       47.4611,
       56.7701
      ]
     },
     {
      "rid": "198.18.2.4",
      "name": "R4 (198.18.2.4)",
      "ip": "198.18.0.4",
      "n": 7,
      "cadence": 9.2546,
      "segments": [
       {
        "first": 0.0481,
        "last": 56.1733,
        "n": 7,
        "no": 2,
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
       0.0481,
       9.2841,
       19.2414,
       28.5203,
       37.6641,
       46.9197,
       56.1733
      ]
     }
    ],
    "builds": [
     {
      "start": 7.5565,
      "end": 7.5565,
      "counts": {
       "LS Update": 1
      },
      "frames": [
       5
      ],
      "lsas": [
       {
        "t": 7.5565,
        "from": "198.18.2.4",
        "no": 5,
        "age": 3600,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ]
     },
     {
      "start": 10.0595,
      "end": 11.8269,
      "counts": {
       "LS Acknowledge": 1,
       "LS Update": 1
      },
      "frames": [
       8,
       9
      ],
      "lsas": [
       {
        "t": 11.8269,
        "from": "198.18.1.3",
        "no": 9,
        "age": 3600,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ]
     },
     {
      "start": 14.3285,
      "end": 14.3285,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       11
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
       "T+0.00",
       "T+56.77",
       7,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.3 / 198.18.0.4",
       "198.18.2.4"
      ],
      [
       "R4 (198.18.2.4)",
       "T+0.05",
       "T+56.17",
       7,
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
       "T+7.56",
       "R4 (198.18.2.4)",
       "Summary (Type 3) 198.18.3.0/255.255.255.0",
       "198.18.4.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       5
      ],
      [
       "T+11.83",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.3.0/255.255.255.0",
       "198.18.1.3",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       9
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
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       1
      ],
      [
       "T+0.048s",
       "0.05",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       2
      ],
      [
       "T+7.557s",
       "7.56",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       5
      ],
      [
       "T+9.284s",
       "9.28",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       6
      ],
      [
       "T+9.939s",
       "9.94",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       7
      ],
      [
       "T+10.059s",
       "10.06",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Acknowledge: 1 LSA(s)",
       "44",
       8
      ],
      [
       "T+11.827s",
       "11.83",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       9
      ],
      [
       "T+14.328s",
       "14.33",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "LS Acknowledge: 1 LSA(s)",
       "44",
       11
      ],
      [
       "T+19.241s",
       "19.24",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       14
      ],
      [
       "T+19.463s",
       "19.46",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       15
      ],
      [
       "T+28.520s",
       "28.52",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       18
      ],
      [
       "T+28.881s",
       "28.88",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       19
      ],
      [
       "T+37.664s",
       "37.66",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       22
      ],
      [
       "T+38.095s",
       "38.10",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       24
      ],
      [
       "T+46.920s",
       "46.92",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       26
      ],
      [
       "T+47.461s",
       "47.46",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       28
      ],
      [
       "T+56.173s",
       "56.17",
       "R4 (198.18.2.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       30
      ],
      [
       "T+56.770s",
       "56.77",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.3",
       "48",
       31
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 1.73 s.",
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
     "packets": 18,
     "hello_s": 1.73,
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
   "summary": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 272 bps, 100% of bytes.",
   "data": {
    "conversations": 2,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 1932.0,
      "share_pct": 100.0,
      "rate_bps": 272.2558
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 100.0
    },
    "rtp": [],
    "headline": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 272 bps, 100% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 100%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 1.9 KB (100%), 272 bps"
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
       "272 bps",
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
       "198.18.0.3:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       9,
       "966 B",
       "56.8 s",
       "136 bps",
       "ip.addr==198.18.0.3 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.4:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       9,
       "966 B",
       "56.1 s",
       "138 bps",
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
     "02:00:5e:00:00:01": "R3",
     "02:00:5e:00:00:02": "R4"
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
       "R3",
       "Ethernet0/0",
       "02:00:5e:00:00:01"
      ],
      [
       "-",
       "CDP",
       "R4",
       "Ethernet0/0",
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
  "headline": "Packet breakdown: 4 packets, 3 kinds of message (OSPF)",
  "points": [
   "Flooding at T+7.56: 1 flushed",
   "Flooding at T+11.83: 1 flushed"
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
   "tone": "warn"
  },
  {
   "label": "Critical findings",
   "tone": "good"
  }
 ]
}
```
