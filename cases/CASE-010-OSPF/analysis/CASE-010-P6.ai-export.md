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

- Source: capture-aca2d4b6 (pcap)
- Packets: 30, duration 45.394 s, 3.5 KB

## Verdict (engine)

**info**: Packet breakdown: 5 packets, 4 kinds of message (OSPF)

- Flooding at T+15.84: 2 LSA(s) updated, 4 flushed
- Flooding at T+21.30: 2 LSA(s) updated, 4 flushed
- Type 3 LSA ID 198.18.3.255 has host bits set (mask 255.255.255.0)

Key numbers: Frames 30; Duration 45.4 s; OSPF routers 2; OSPF packets 18; LSAs flooded 12; LSAs flushed 8; Critical findings 0

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[info] 5 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.0), OSPF LS Update (Type 3 summary), OSPF LS Update (flush, MaxAge), OSPF LS Acknowledge.
   Filter: `ospf`
2. **[info] Flooding at T+15.84: 2 LSA(s) updated, 4 flushed** (ospf)
   T+15.837 to T+16.038: 3 LS Update. New or refreshed: Summary (Type 3) 198.18.3.255 (adv 198.18.4.1) seq 0x80000001, Summary (Type 3) 198.18.3.0 (adv 198.18.4.1) seq 0x80000002. Flushed (age 3600): Summary (Type 3) 198.18.5.0 (adv 198.18.4.1), Summary (Type 3) 198.18.6.0 (adv 198.18.4.1), Summary (Type 3) 198.18.7.0 (adv 198.18.4.1), Summary (Type 3) 198.18.3.255 (adv 198.18.4.1). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 8, 9, 10
3. **[info] Flooding at T+21.30: 2 LSA(s) updated, 4 flushed** (ospf)
   T+21.297 to T+21.497: 3 LS Update. New or refreshed: Summary (Type 3) 198.18.3.255 (adv 198.18.1.3) seq 0x80000001, Summary (Type 3) 198.18.3.0 (adv 198.18.1.3) seq 0x80000002. Flushed (age 3600): Summary (Type 3) 198.18.5.0 (adv 198.18.1.3), Summary (Type 3) 198.18.6.0 (adv 198.18.1.3), Summary (Type 3) 198.18.7.0 (adv 198.18.1.3), Summary (Type 3) 198.18.3.255 (adv 198.18.1.3). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 15, 16, 17
4. **[info] Type 3 LSA ID 198.18.3.255 has host bits set (mask 255.255.255.0)** (ospf)
   RFC 2328 Appendix E: when two summaries share a network number with different masks, the router sets host bits in the Link State ID of one of them so both can exist. The real prefix is still ID AND mask.
   Filter: `ospf.lsa == 3 && ospf.lsa.id == 198.18.3.255` · frames 8
5. **[info] 2 conversation(s) across 1 service(s)** (flows)
   2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 398 bps, 100% of bytes. Traffic by pattern: control plane / multicast hellos 100%.
   Filter: `ip`
6. **[ok] R3 sends a hello every 9.5 s** (ospf)
   5 hellos, median gap 9.52 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.3`
7. **[ok] R2 sends a hello every 9.4 s** (ospf)
   5 hellos, median gap 9.39 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.2`

## Details by area

### Capture overview

30 frames over 45.4 s (3.5 KB), 6 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 18 | 60.0% |
| LOOP | 10 | 33.3% |
| CDP | 2 | 6.7% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.3 <-> 224.0.0.5 | 9 | 1.1 KB |
| 198.18.0.2 <-> 224.0.0.5 | 9 | 1.1 KB |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 5 | 300 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 5 | 300 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 1 | 408 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 1 | 408 B |

### Packet breakdown

5 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+1.042s | OSPF Hello (area 0.0.0.0) | R3 -> 224.0.0.5 | 114 | 2 |
| 2 | T+7.987s | OSPF Hello (area 0.0.0.0) | R2 -> 224.0.0.5 | 114 | 4 |
| 3 | T+15.837s | OSPF LS Update (Type 3 summary) | R2 -> 224.0.0.5 | 90 | 8 |
| 4 | T+15.888s | OSPF LS Update (flush, MaxAge) | R2 -> 224.0.0.5 | 174 | 9 |
| 5 | T+18.338s | OSPF LS Acknowledge | R3 -> 224.0.0.5 | 178 | 12 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.0): R3 -> 224.0.0.5

T+1.042s (+1.042 s), frame 2, 114 bytes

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
  - Identification: 0x00a5 (165) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb6d4 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0xa08b [correct] _(offset 46, 2 B)_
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
    - Backup Designated Router: 198.18.0.3 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.2.2 _(offset 78, 4 B)_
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

#### #2 OSPF Hello (area 0.0.0.0): R2 -> 224.0.0.5

T+7.987s (+7.987 s), frame 4, 114 bytes

Finds neighbors and keeps them: area, mask, hello/dead timers, priority, the DR/BDR it believes in, and every router ID it has heard. Two routers only become neighbors when area, mask, timers and flags match.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 100 _(offset 16, 2 B)_
  - Identification: 0x00b5 (181) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb6c5 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 48 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x9fc4 [correct] _(offset 46, 2 B)_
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
    - Router Priority: 200 _(offset 65, 1 B)_
    - Router Dead Interval [sec]: 40 _(offset 66, 4 B)_
    - Designated Router: 198.18.0.2 _(offset 70, 4 B)_
    - Backup Designated Router: 198.18.0.3 _(offset 74, 4 B)_
    - Active Neighbor: 198.18.1.3 _(offset 78, 4 B)_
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

#### #3 OSPF LS Update (Type 3 summary): R2 -> 224.0.0.5

T+15.837s (+15.837 s), frame 8, 90 bytes

Carries Type 3 summary LSAs: an ABR telling one area about the prefixes of another (prefix, mask, cost, no topology).

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 76 _(offset 16, 2 B)_
  - Identification: 0x00b7 (183) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb6db [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 56 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0x5561 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 32 B)_
    - Number of LSAs: 1 _(offset 58, 4 B)_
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
      - Link State ID: 198.18.3.255 _(offset 66, 4 B)_
      - Advertising Router: 198.18.4.1 _(offset 70, 4 B)_
      - Sequence Number: 0x80000001 _(offset 74, 4 B)_
      - Checksum: 0x541d _(offset 78, 2 B)_
      - Length: 28 _(offset 80, 2 B)_
      - Netmask: 255.255.255.0 _(offset 82, 4 B)_
      - TOS: 0 _(offset 86, 1 B)_
      - Metric: 11 _(offset 87, 3 B)_

#### #4 OSPF LS Update (flush, MaxAge): R2 -> 224.0.0.5

T+15.888s (+15.888 s), frame 9, 174 bytes

An LSA sent with age 3600 (MaxAge): every router removes it from its database. This is how OSPF withdraws something.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 01:00:5e:00:00:05**
  - Destination: 01:00:5e:00:00:05 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.2, Dst: 224.0.0.5**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 160 _(offset 16, 2 B)_
  - Identification: 0x00b8 (184) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb686 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.2 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 140 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.2 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0xe024 [correct] _(offset 46, 2 B)_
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
      - Link State ID: 198.18.3.0 _(offset 66, 4 B)_
      - Advertising Router: 198.18.4.1 _(offset 70, 4 B)_
      - Sequence Number: 0x80000002 _(offset 74, 4 B)_
      - Checksum: 0x4330 _(offset 78, 2 B)_
      - Length: 28 _(offset 80, 2 B)_
      - Netmask: 255.255.252.0 _(offset 82, 4 B)_
      - TOS: 0 _(offset 86, 1 B)_
      - Metric: 11 _(offset 87, 3 B)_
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
      - Link State ID: 198.18.5.0 _(offset 94, 4 B)_
      - Advertising Router: 198.18.4.1 _(offset 98, 4 B)_
      - Sequence Number: 0x80000002 _(offset 102, 4 B)_
      - Checksum: 0xc2b5 _(offset 106, 2 B)_
      - Length: 28 _(offset 108, 2 B)_
      - Netmask: 255.255.255.0 _(offset 110, 4 B)_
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
      - Link State ID: 198.18.6.0 _(offset 122, 4 B)_
      - Advertising Router: 198.18.4.1 _(offset 126, 4 B)_
      - Sequence Number: 0x80000002 _(offset 130, 4 B)_
      - Checksum: 0xcdab _(offset 134, 2 B)_
      - Length: 28 _(offset 136, 2 B)_
      - Netmask: 255.255.255.0 _(offset 138, 4 B)_
      - TOS: 0 _(offset 142, 1 B)_
      - Metric: 16777215 _(offset 143, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 146, 28 B)_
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
      - LS Type: Summary-LSA (IP network) (3) _(offset 149, 1 B)_
      - Link State ID: 198.18.7.0 _(offset 150, 4 B)_
      - Advertising Router: 198.18.4.1 _(offset 154, 4 B)_
      - Sequence Number: 0x80000002 _(offset 158, 4 B)_
      - Checksum: 0xd8a1 _(offset 162, 2 B)_
      - Length: 28 _(offset 164, 2 B)_
      - Netmask: 255.255.255.0 _(offset 166, 4 B)_
      - TOS: 0 _(offset 170, 1 B)_
      - Metric: 16777215 _(offset 171, 3 B)_

#### #5 OSPF LS Acknowledge: R3 -> 224.0.0.5

T+18.338s (+18.338 s), frame 12, 178 bytes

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
  - Total Length: 164 _(offset 16, 2 B)_
  - Identification: 0x00a9 (169) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xb690 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.3 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 144 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.3 _(offset 38, 4 B)_
    - Area ID: 0.0.0.0 (Backbone) _(offset 42, 4 B)_
    - Checksum: 0xf200 [correct] _(offset 46, 2 B)_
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
    - Link State ID: 198.18.3.255 _(offset 62, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 66, 4 B)_
    - Sequence Number: 0x80000001 _(offset 70, 4 B)_
    - Checksum: 0x541d _(offset 74, 2 B)_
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
    - Link State ID: 198.18.3.0 _(offset 82, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 86, 4 B)_
    - Sequence Number: 0x80000002 _(offset 90, 4 B)_
    - Checksum: 0x4330 _(offset 94, 2 B)_
    - Length: 28 _(offset 96, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 98, 20 B)_
    - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 98, 2 B)_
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
    - Link State ID: 198.18.5.0 _(offset 102, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 106, 4 B)_
    - Sequence Number: 0x80000002 _(offset 110, 4 B)_
    - Checksum: 0xc2b5 _(offset 114, 2 B)_
    - Length: 28 _(offset 116, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 118, 20 B)_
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
    - Link State ID: 198.18.6.0 _(offset 122, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 126, 4 B)_
    - Sequence Number: 0x80000002 _(offset 130, 4 B)_
    - Checksum: 0xcdab _(offset 134, 2 B)_
    - Length: 28 _(offset 136, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 138, 20 B)_
    - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 138, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 138, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 140, 1 B)_
      - 0... .... = DN: Not set _(offset 140, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 140, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 140, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 140, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 140, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 140, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 140, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 140, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 141, 1 B)_
    - Link State ID: 198.18.7.0 _(offset 142, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 146, 4 B)_
    - Sequence Number: 0x80000002 _(offset 150, 4 B)_
    - Checksum: 0xd8a1 _(offset 154, 2 B)_
    - Length: 28 _(offset 156, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 158, 20 B)_
    - .000 1110 0001 0000 = LS Age (seconds): 3600 _(offset 158, 2 B)_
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
    - LS Type: Summary-LSA (IP network) (3) _(offset 161, 1 B)_
    - Link State ID: 198.18.3.255 _(offset 162, 4 B)_
    - Advertising Router: 198.18.4.1 _(offset 166, 4 B)_
    - Sequence Number: 0x80000002 _(offset 170, 4 B)_
    - Checksum: 0xe397 _(offset 174, 2 B)_
    - Length: 28 _(offset 176, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 18 OSPF packet(s): 10 Hello, 6 LS Update, 2 LS Acknowledge.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R3 (198.18.1.3) | T+1.04 | T+39.31 | 5 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.2 / 198.18.0.3 | 198.18.2.2 |
| R2 (198.18.2.2) | T+7.99 | T+45.39 | 5 | 0.0.0.0 | 255.255.255.0 | 10 / 40 s | 200 | 198.18.0.2 / 198.18.0.3 | 198.18.1.3 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+15.84 | R2 (198.18.2.2) | Summary (Type 3) 198.18.3.255/255.255.255.0 | 198.18.4.1 | 0x80000001 | 2 | brand new (first sequence number) | 8 |
| T+15.89 | R2 (198.18.2.2) | Summary (Type 3) 198.18.3.0/255.255.252.0 | 198.18.4.1 | 0x80000002 | 2 | newer copy, replaces the old one | 9 |
| T+15.89 | R2 (198.18.2.2) | Summary (Type 3) 198.18.5.0/255.255.255.0 | 198.18.4.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 9 |
| T+15.89 | R2 (198.18.2.2) | Summary (Type 3) 198.18.6.0/255.255.255.0 | 198.18.4.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 9 |
| T+15.89 | R2 (198.18.2.2) | Summary (Type 3) 198.18.7.0/255.255.255.0 | 198.18.4.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 9 |
| T+16.04 | R2 (198.18.2.2) | Summary (Type 3) 198.18.3.255/255.255.255.0 | 198.18.4.1 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 10 |
| T+21.30 | R3 (198.18.1.3) | Summary (Type 3) 198.18.3.255/255.255.255.0 | 198.18.1.3 | 0x80000001 | 1 | brand new (first sequence number) | 15 |
| T+21.35 | R3 (198.18.1.3) | Summary (Type 3) 198.18.3.0/255.255.252.0 | 198.18.1.3 | 0x80000002 | 1 | newer copy, replaces the old one | 16 |
| T+21.35 | R3 (198.18.1.3) | Summary (Type 3) 198.18.5.0/255.255.255.0 | 198.18.1.3 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 16 |
| T+21.35 | R3 (198.18.1.3) | Summary (Type 3) 198.18.6.0/255.255.255.0 | 198.18.1.3 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 16 |
| T+21.35 | R3 (198.18.1.3) | Summary (Type 3) 198.18.7.0/255.255.255.0 | 198.18.1.3 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 16 |
| T+21.50 | R3 (198.18.1.3) | Summary (Type 3) 198.18.3.255/255.255.255.0 | 198.18.1.3 | 0x80000002 | 3600 | flush (MaxAge): withdraw it from every database | 17 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+1.042s | 1.04 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 2 |
| T+7.987s | 7.99 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 4 |
| T+10.638s | 10.64 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 6 |
| T+15.837s | 15.84 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 8 |
| T+15.888s | 15.89 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 4 LSA(s) | 140 | 9 |
| T+16.038s | 16.04 | R2 (198.18.2.2) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 10 |
| T+17.318s | 17.32 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 11 |
| T+18.338s | 18.34 | R3 (198.18.1.3) -> 224.0.0.5 | LS Acknowledge: 6 LSA(s) | 144 | 12 |
| T+19.996s | 20.00 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 13 |
| T+21.297s | 21.30 | R3 (198.18.1.3) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 15 |
| T+21.347s | 21.35 | R3 (198.18.1.3) -> 224.0.0.5 | LS Update: 4 LSA(s) | 140 | 16 |
| T+21.497s | 21.50 | R3 (198.18.1.3) -> 224.0.0.5 | LS Update: 1 LSA(s) | 56 | 17 |
| T+23.798s | 23.80 | R2 (198.18.2.2) -> 224.0.0.5 | LS Acknowledge: 6 LSA(s) | 144 | 18 |
| T+26.467s | 26.47 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 21 |
| T+29.442s | 29.44 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 22 |
| T+35.924s | 35.92 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 25 |
| T+39.314s | 39.31 | R3 (198.18.1.3) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 26 |
| T+45.394s | 45.39 | R2 (198.18.2.2) -> 224.0.0.5 | Hello: area 0.0.0.0, DR 198.18.0.2 | 48 | 30 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 2.3 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 2 | name-01, name-02 |

### Traffic patterns

2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 398 bps, 100% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 2.2 KB | 100.0% | 398 bps | 2.2 KB / 0 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.3: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 9 | 1.1 KB | 38.3 s | 230 bps | ip.addr==198.18.0.3 && ip.addr==224.0.0.5 |
| 198.18.0.2: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 9 | 1.1 KB | 37.4 s | 236 bps | ip.addr==198.18.0.2 && ip.addr==224.0.0.5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R2 | Ethernet0/1 | 02:00:5e:00:00:02 |
| - | CDP | R3 | Ethernet0/1 | 02:00:5e:00:00:01 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-aca2d4b6",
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
  "packets": 30,
  "duration_s": 45.394,
  "bytes": 3620.0,
  "bytes_h": "3.5 KB",
  "start": "",
  "avg_pps": 0.7,
  "focus_packets": 30,
  "tcp_streams": 0,
  "hosts": 6
 },
 "findings": [
  {
   "severity": "info",
   "category": "breakdown",
   "title": "5 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.0), OSPF LS Update (Type 3 summary), OSPF LS Update (flush, MaxAge), OSPF LS Acknowledge.",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+15.84: 2 LSA(s) updated, 4 flushed",
   "detail": "T+15.837 to T+16.038: 3 LS Update. New or refreshed: Summary (Type 3) 198.18.3.255 (adv 198.18.4.1) seq 0x80000001, Summary (Type 3) 198.18.3.0 (adv 198.18.4.1) seq 0x80000002. Flushed (age 3600): Summary (Type 3) 198.18.5.0 (adv 198.18.4.1), Summary (Type 3) 198.18.6.0 (adv 198.18.4.1), Summary (Type 3) 198.18.7.0 (adv 198.18.4.1), Summary (Type 3) 198.18.3.255 (adv 198.18.4.1). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    8,
    9,
    10
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+21.30: 2 LSA(s) updated, 4 flushed",
   "detail": "T+21.297 to T+21.497: 3 LS Update. New or refreshed: Summary (Type 3) 198.18.3.255 (adv 198.18.1.3) seq 0x80000001, Summary (Type 3) 198.18.3.0 (adv 198.18.1.3) seq 0x80000002. Flushed (age 3600): Summary (Type 3) 198.18.5.0 (adv 198.18.1.3), Summary (Type 3) 198.18.6.0 (adv 198.18.1.3), Summary (Type 3) 198.18.7.0 (adv 198.18.1.3), Summary (Type 3) 198.18.3.255 (adv 198.18.1.3). Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    15,
    16,
    17
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Type 3 LSA ID 198.18.3.255 has host bits set (mask 255.255.255.0)",
   "detail": "RFC 2328 Appendix E: when two summaries share a network number with different masks, the router sets host bits in the Link State ID of one of them so both can exist. The real prefix is still ID AND mask.",
   "evidence": "ospf.lsa == 3 && ospf.lsa.id == 198.18.3.255",
   "frames": [
    8
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "2 conversation(s) across 1 service(s)",
   "detail": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 398 bps, 100% of bytes. Traffic by pattern: control plane / multicast hellos 100%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R3 sends a hello every 9.5 s",
   "detail": "5 hellos, median gap 9.52 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.3",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R2 sends a hello every 9.4 s",
   "detail": "5 hellos, median gap 9.39 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.2",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "30 frames over 45.4 s (3.5 KB), 6 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      0.76,
      1.51,
      2.27,
      3.03,
      3.78,
      4.54,
      5.3,
      6.05,
      6.81,
      7.57,
      8.32,
      9.08,
      9.84,
      10.59,
      11.35,
      12.11,
      12.86,
      13.62,
      14.37,
      15.13,
      15.89,
      16.64,
      17.4,
      18.16,
      18.91,
      19.67,
      20.43,
      21.18,
      21.94,
      22.7,
      23.45,
      24.21,
      24.97,
      25.72,
      26.48,
      27.24,
      27.99,
      28.75,
      29.51,
      30.26,
      31.02,
      31.78,
      32.53,
      33.29,
      34.05,
      34.8,
      35.56,
      36.32,
      37.07,
      37.83,
      38.58,
      39.34,
      40.1,
      40.85,
      41.61,
      42.37,
      43.12,
      43.88,
      44.64
     ],
     "all": [
      1,
      1,
      0,
      0,
      0,
      0,
      1,
      0,
      0,
      0,
      1,
      0,
      0,
      1,
      1,
      0,
      0,
      0,
      0,
      1,
      2,
      1,
      1,
      0,
      1,
      0,
      2,
      0,
      3,
      0,
      0,
      1,
      2,
      0,
      1,
      0,
      0,
      0,
      1,
      1,
      0,
      0,
      0,
      0,
      0,
      0,
      1,
      1,
      0,
      0,
      0,
      1,
      1,
      0,
      0,
      0,
      0,
      0,
      0,
      3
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
     "bin_s": 0.757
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
       "60.0%"
      ],
      [
       "LOOP",
       10,
       "33.3%"
      ],
      [
       "CDP",
       2,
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
       "198.18.0.3 <-> 224.0.0.5",
       9,
       "1.1 KB"
      ],
      [
       "198.18.0.2 <-> 224.0.0.5",
       9,
       "1.1 KB"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       5,
       "300 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       5,
       "300 B"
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
      "kind": "OSPF Hello (area 0.0.0.0)",
      "t": 1.042,
      "clock": "T+1.042s",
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
          "text": "Identification: 0x00a5 (165)",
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
          "text": "Header Checksum: 0xb6d4 [validation disabled]",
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
            "text": "Area ID: 0.0.0.0 (Backbone)",
            "pos": 42,
            "size": 4
           },
           {
            "name": "ospf.checksum",
            "text": "Checksum: 0xa08b [correct]",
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
            "text": "Backup Designated Router: 198.18.0.3",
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
      "kind": "OSPF Hello (area 0.0.0.0)",
      "t": 7.987,
      "clock": "T+7.987s",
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
          "text": "Identification: 0x00b5 (181)",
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
          "text": "Header Checksum: 0xb6c5 [validation disabled]",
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
            "text": "Checksum: 0x9fc4 [correct]",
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
            "text": "Router Priority: 200",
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
            "text": "Backup Designated Router: 198.18.0.3",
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
      "t": 15.837,
      "clock": "T+15.837s",
      "from": "R2",
      "to": "224.0.0.5",
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "frame": 8,
      "link": "",
      "len": 90,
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
          "text": "Total Length: 76",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x00b7 (183)",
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
          "text": "Header Checksum: 0xb6db [validation disabled]",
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
            "text": "Checksum: 0x5561 [correct]",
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
              "text": "Link State ID: 198.18.3.255",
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
              "text": "Sequence Number: 0x80000001",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x541d",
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
              "text": "Metric: 11",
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
      "kind": "OSPF LS Update (flush, MaxAge)",
      "t": 15.888,
      "clock": "T+15.888s",
      "from": "R2",
      "to": "224.0.0.5",
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "frame": 9,
      "link": "",
      "len": 174,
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
          "text": "Total Length: 160",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x00b8 (184)",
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
          "text": "Header Checksum: 0xb686 [validation disabled]",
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
            "text": "Checksum: 0xe024 [correct]",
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
              "text": "Checksum: 0x4330",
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
              "text": "Metric: 11",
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
              "text": "Link State ID: 198.18.5.0",
              "pos": 94,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.1",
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
              "text": "Checksum: 0xc2b5",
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
              "text": "Link State ID: 198.18.6.0",
              "pos": 122,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.1",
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
              "text": "Checksum: 0xcdab",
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
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 146,
            "size": 28,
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
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 149,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.7.0",
              "pos": 150,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.1",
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
              "text": "Checksum: 0xd8a1",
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
              "text": "Metric: 16777215",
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
      "n": 5,
      "kind": "OSPF LS Acknowledge",
      "t": 18.338,
      "clock": "T+18.338s",
      "from": "R3",
      "to": "224.0.0.5",
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "frame": 12,
      "link": "",
      "len": 178,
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
          "text": "Total Length: 164",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x00a9 (169)",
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
          "text": "Header Checksum: 0xb690 [validation disabled]",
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
            "text": "Message Type: LS Acknowledge (5)",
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
            "text": "Source OSPF Router: 198.18.1.3",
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
            "text": "Checksum: 0xf200 [correct]",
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
            "text": "Link State ID: 198.18.3.255",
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
            "text": "Sequence Number: 0x80000001",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x541d",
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
            "text": "Link State ID: 198.18.3.0",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.1",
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
            "text": "Checksum: 0x4330",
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
            "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
            "text": "Link State ID: 198.18.5.0",
            "pos": 102,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.1",
            "pos": 106,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000002",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xc2b5",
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
            "text": "Link State ID: 198.18.6.0",
            "pos": 122,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.1",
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
            "text": "Checksum: 0xcdab",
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
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 138,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
            "pos": 138,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 138,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 140,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 140,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 140,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 141,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.7.0",
            "pos": 142,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.1",
            "pos": 146,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000002",
            "pos": 150,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xd8a1",
            "pos": 154,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 156,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 158,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 1110 0001 0000 = LS Age (seconds): 3600",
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
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 161,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.3.255",
            "pos": 162,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.1",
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
            "text": "Checksum: 0xe397",
            "pos": 174,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 176,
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
       "T+1.042s",
       "OSPF Hello (area 0.0.0.0)",
       "R3 -> 224.0.0.5",
       114,
       2
      ],
      [
       2,
       "T+7.987s",
       "OSPF Hello (area 0.0.0.0)",
       "R2 -> 224.0.0.5",
       114,
       4
      ],
      [
       3,
       "T+15.837s",
       "OSPF LS Update (Type 3 summary)",
       "R2 -> 224.0.0.5",
       90,
       8
      ],
      [
       4,
       "T+15.888s",
       "OSPF LS Update (flush, MaxAge)",
       "R2 -> 224.0.0.5",
       174,
       9
      ],
      [
       5,
       "T+18.338s",
       "OSPF LS Acknowledge",
       "R3 -> 224.0.0.5",
       178,
       12
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 18 OSPF packet(s): 10 Hello, 6 LS Update, 2 LS Acknowledge.",
   "data": {
    "names": {
     "198.18.1.3": "R3 (198.18.1.3)",
     "198.18.2.2": "R2 (198.18.2.2)"
    },
    "messages": [
     {
      "no": 2,
      "epoch": 1795996801.0425,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "t": 1.0425
     },
     {
      "no": 4,
      "epoch": 1795996807.9871,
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
      "prio": "200",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "t": 7.9871
     },
     {
      "no": 6,
      "epoch": 1795996810.638,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "t": 10.638
     },
     {
      "no": 8,
      "epoch": 1795996815.8366,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
        "age": 2,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.4.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "11"
       }
      ],
      "reqs": [],
      "t": 15.8366
     },
     {
      "no": 9,
      "epoch": 1795996815.8876,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
        "id": "198.18.3.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "11"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "t": 15.8876
     },
     {
      "no": 10,
      "epoch": 1795996816.0383,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.2",
      "area": "0.0.0.0",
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
        "id": "198.18.3.255",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "t": 16.0383
     },
     {
      "no": 11,
      "epoch": 1795996817.3183,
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
      "prio": "200",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "t": 17.3183
     },
     {
      "no": 12,
      "epoch": 1795996818.3379,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.3",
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
        "age": 2,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.4.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 2,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28"
       }
      ],
      "reqs": [],
      "t": 18.3379
     },
     {
      "no": 13,
      "epoch": 1795996819.9963,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "t": 19.9963
     },
     {
      "no": 15,
      "epoch": 1795996821.2967,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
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
        "age": 1,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "11"
       }
      ],
      "reqs": [],
      "t": 21.2967
     },
     {
      "no": 16,
      "epoch": 1795996821.3472,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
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
        "age": 1,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "11"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "t": 21.3472
     },
     {
      "no": 17,
      "epoch": 1795996821.4973,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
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
        "id": "198.18.3.255",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ],
      "reqs": [],
      "t": 21.4973
     },
     {
      "no": 18,
      "epoch": 1795996823.7982,
      "src": "198.18.0.2",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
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
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 1,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28"
       },
       {
        "age": 3600,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28"
       }
      ],
      "reqs": [],
      "t": 23.7982
     },
     {
      "no": 21,
      "epoch": 1795996826.4672,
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
      "prio": "200",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "t": 26.4672
     },
     {
      "no": 22,
      "epoch": 1795996829.4419,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "t": 29.4419
     },
     {
      "no": 25,
      "epoch": 1795996835.9245,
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
      "prio": "200",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "t": 35.9245
     },
     {
      "no": 26,
      "epoch": 1795996839.3137,
      "src": "198.18.0.3",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.3",
      "area": "0.0.0.0",
      "plen": "48",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.2.2"
      ],
      "lsas": [],
      "reqs": [],
      "t": 39.3137
     },
     {
      "no": 30,
      "epoch": 1795996845.3941,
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
      "prio": "200",
      "dr": "198.18.0.2",
      "bdr": "198.18.0.3",
      "nbrs": [
       "198.18.1.3"
      ],
      "lsas": [],
      "reqs": [],
      "t": 45.3941
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.3",
      "name": "R3 (198.18.1.3)",
      "ip": "198.18.0.3",
      "n": 5,
      "cadence": 9.5206,
      "segments": [
       {
        "first": 1.0425,
        "last": 39.3137,
        "n": 5,
        "no": 2,
        "area": "0.0.0.0",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.2",
        "bdr": "198.18.0.3",
        "nbrs": [
         "198.18.2.2"
        ]
       }
      ],
      "times": [
       1.0425,
       10.638,
       19.9963,
       29.4419,
       39.3137
      ]
     },
     {
      "rid": "198.18.2.2",
      "name": "R2 (198.18.2.2)",
      "ip": "198.18.0.2",
      "n": 5,
      "cadence": 9.3942,
      "segments": [
       {
        "first": 7.9871,
        "last": 45.3941,
        "n": 5,
        "no": 4,
        "area": "0.0.0.0",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "200",
        "dr": "198.18.0.2",
        "bdr": "198.18.0.3",
        "nbrs": [
         "198.18.1.3"
        ]
       }
      ],
      "times": [
       7.9871,
       17.3183,
       26.4672,
       35.9245,
       45.3941
      ]
     }
    ],
    "builds": [
     {
      "start": 15.8366,
      "end": 16.0383,
      "counts": {
       "LS Update": 3
      },
      "frames": [
       8,
       9,
       10
      ],
      "lsas": [
       {
        "t": 15.8366,
        "from": "198.18.2.2",
        "no": 8,
        "age": 2,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.4.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "11"
       },
       {
        "t": 15.8876,
        "from": "198.18.2.2",
        "no": 9,
        "age": 2,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "11"
       },
       {
        "t": 15.8876,
        "from": "198.18.2.2",
        "no": 9,
        "age": 3600,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 15.8876,
        "from": "198.18.2.2",
        "no": 9,
        "age": 3600,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 15.8876,
        "from": "198.18.2.2",
        "no": 9,
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 16.0383,
        "from": "198.18.2.2",
        "no": 10,
        "age": 3600,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.4.1",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ]
     },
     {
      "start": 18.3379,
      "end": 18.3379,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       12
      ],
      "lsas": []
     },
     {
      "start": 21.2967,
      "end": 21.4973,
      "counts": {
       "LS Update": 3
      },
      "frames": [
       15,
       16,
       17
      ],
      "lsas": [
       {
        "t": 21.2967,
        "from": "198.18.1.3",
        "no": 15,
        "age": 1,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.1.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "11"
       },
       {
        "t": 21.3472,
        "from": "198.18.1.3",
        "no": 16,
        "age": 1,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.252.0",
        "metric": "11"
       },
       {
        "t": 21.3472,
        "from": "198.18.1.3",
        "no": 16,
        "age": 3600,
        "type": 3,
        "id": "198.18.5.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 21.3472,
        "from": "198.18.1.3",
        "no": 16,
        "age": 3600,
        "type": 3,
        "id": "198.18.6.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 21.3472,
        "from": "198.18.1.3",
        "no": 16,
        "age": 3600,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       },
       {
        "t": 21.4973,
        "from": "198.18.1.3",
        "no": 17,
        "age": 3600,
        "type": 3,
        "id": "198.18.3.255",
        "adv": "198.18.1.3",
        "seq": "0x80000002",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "16777215"
       }
      ]
     },
     {
      "start": 23.7982,
      "end": 23.7982,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
       18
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
       "T+1.04",
       "T+39.31",
       5,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.2 / 198.18.0.3",
       "198.18.2.2"
      ],
      [
       "R2 (198.18.2.2)",
       "T+7.99",
       "T+45.39",
       5,
       "0.0.0.0",
       "255.255.255.0",
       "10 / 40 s",
       "200",
       "198.18.0.2 / 198.18.0.3",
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
       "T+15.84",
       "R2 (198.18.2.2)",
       "Summary (Type 3) 198.18.3.255/255.255.255.0",
       "198.18.4.1",
       "0x80000001",
       2,
       "brand new (first sequence number)",
       8
      ],
      [
       "T+15.89",
       "R2 (198.18.2.2)",
       "Summary (Type 3) 198.18.3.0/255.255.252.0",
       "198.18.4.1",
       "0x80000002",
       2,
       "newer copy, replaces the old one",
       9
      ],
      [
       "T+15.89",
       "R2 (198.18.2.2)",
       "Summary (Type 3) 198.18.5.0/255.255.255.0",
       "198.18.4.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       9
      ],
      [
       "T+15.89",
       "R2 (198.18.2.2)",
       "Summary (Type 3) 198.18.6.0/255.255.255.0",
       "198.18.4.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       9
      ],
      [
       "T+15.89",
       "R2 (198.18.2.2)",
       "Summary (Type 3) 198.18.7.0/255.255.255.0",
       "198.18.4.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       9
      ],
      [
       "T+16.04",
       "R2 (198.18.2.2)",
       "Summary (Type 3) 198.18.3.255/255.255.255.0",
       "198.18.4.1",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       10
      ],
      [
       "T+21.30",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.3.255/255.255.255.0",
       "198.18.1.3",
       "0x80000001",
       1,
       "brand new (first sequence number)",
       15
      ],
      [
       "T+21.35",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.3.0/255.255.252.0",
       "198.18.1.3",
       "0x80000002",
       1,
       "newer copy, replaces the old one",
       16
      ],
      [
       "T+21.35",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.5.0/255.255.255.0",
       "198.18.1.3",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       16
      ],
      [
       "T+21.35",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.6.0/255.255.255.0",
       "198.18.1.3",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       16
      ],
      [
       "T+21.35",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.7.0/255.255.255.0",
       "198.18.1.3",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       16
      ],
      [
       "T+21.50",
       "R3 (198.18.1.3)",
       "Summary (Type 3) 198.18.3.255/255.255.255.0",
       "198.18.1.3",
       "0x80000002",
       3600,
       "flush (MaxAge): withdraw it from every database",
       17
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
       "T+1.042s",
       "1.04",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       2
      ],
      [
       "T+7.987s",
       "7.99",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       4
      ],
      [
       "T+10.638s",
       "10.64",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       6
      ],
      [
       "T+15.837s",
       "15.84",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       8
      ],
      [
       "T+15.888s",
       "15.89",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 4 LSA(s)",
       "140",
       9
      ],
      [
       "T+16.038s",
       "16.04",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       10
      ],
      [
       "T+17.318s",
       "17.32",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       11
      ],
      [
       "T+18.338s",
       "18.34",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Acknowledge: 6 LSA(s)",
       "144",
       12
      ],
      [
       "T+19.996s",
       "20.00",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       13
      ],
      [
       "T+21.297s",
       "21.30",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       15
      ],
      [
       "T+21.347s",
       "21.35",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Update: 4 LSA(s)",
       "140",
       16
      ],
      [
       "T+21.497s",
       "21.50",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "56",
       17
      ],
      [
       "T+23.798s",
       "23.80",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "LS Acknowledge: 6 LSA(s)",
       "144",
       18
      ],
      [
       "T+26.467s",
       "26.47",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       21
      ],
      [
       "T+29.442s",
       "29.44",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       22
      ],
      [
       "T+35.924s",
       "35.92",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       25
      ],
      [
       "T+39.314s",
       "39.31",
       "R3 (198.18.1.3) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       26
      ],
      [
       "T+45.394s",
       "45.39",
       "R2 (198.18.2.2) -> 224.0.0.5",
       "Hello: area 0.0.0.0, DR 198.18.0.2",
       "48",
       30
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 2.3 s.",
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
     "hello_s": 2.3,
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
   "summary": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 398 bps, 100% of bytes.",
   "data": {
    "conversations": 2,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 2204.0,
      "share_pct": 100.0,
      "rate_bps": 397.5501
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 100.0
    },
    "rtp": [],
    "headline": "2 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 398 bps, 100% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 100%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 2.2 KB (100%), 398 bps"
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
       "2.2 KB",
       "100.0%",
       "398 bps",
       "2.2 KB / 0 B"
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
       "1.1 KB",
       "38.3 s",
       "230 bps",
       "ip.addr==198.18.0.3 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.2:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       9,
       "1.1 KB",
       "37.4 s",
       "236 bps",
       "ip.addr==198.18.0.2 && ip.addr==224.0.0.5"
      ]
     ]
    }
   ]
  },
  "l2": {
   "summary": "",
   "data": {
    "names": {
     "02:00:5e:00:00:02": "R2",
     "02:00:5e:00:00:01": "R3"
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
       "R2",
       "Ethernet0/1",
       "02:00:5e:00:00:02"
      ],
      [
       "-",
       "CDP",
       "R3",
       "Ethernet0/1",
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
  "headline": "Packet breakdown: 5 packets, 4 kinds of message (OSPF)",
  "points": [
   "Flooding at T+15.84: 2 LSA(s) updated, 4 flushed",
   "Flooding at T+21.30: 2 LSA(s) updated, 4 flushed",
   "Type 3 LSA ID 198.18.3.255 has host bits set (mask 255.255.255.0)"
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
