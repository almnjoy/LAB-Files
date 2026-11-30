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

- Source: capture-db7c50fe (pcap)
- Packets: 53, duration 67.643 s, 6.8 KB

## Verdict (engine)

**info**: Packet breakdown: 11 packets, 10 kinds of message (OSPF)

- Area mismatch (T+0.65 to T+9.60): R4 sends 0.0.0.2, R1 sends 0.0.0.1
- New Network LSA 198.18.0.1 from R1
- Adjacency built at T+10.75: database exchange in 54 ms
- Flooding at T+20.24: 1 LSA(s) updated

Key numbers: Frames 53; Duration 67.6 s; OSPF routers 2; OSPF packets 33; LSAs flooded 15; LSAs flushed 0; Critical findings 1

## Findings

Most important first. Severity: critical > warning > info > ok > artifact.

1. **[critical] Area mismatch (T+0.65 to T+9.60): R4 sends 0.0.0.2, R1 sends 0.0.0.1** (ospf)
   From T+0.65 to T+9.60 the two routers on this wire advertise different areas: R4 (198.18.1.4) 0.0.0.2, R1 (198.18.2.1) 0.0.0.1. A router drops any hello whose area ID is not the area of the interface it arrived on, so neither side lists the other as a neighbor. An adjacency that was up before only goes down when the dead timer runs out. Nothing in the hello is answered and nothing is logged by default: the evidence is the area field itself.
   Filter: `ospf.msg == 1 && ospf.area_id == 0.0.0.2` · frames 3
2. **[warning] New Network LSA 198.18.0.1 from R1** (ospf)
   At T+10.75 a Network LSA appears for the segment whose DR is 198.18.0.1. Only a DR on a broadcast/NBMA segment originates one.
   Filter: `ospf.lsa == 2 && ospf.lsa.id == 198.18.0.1` · frames 22
3. **[info] 11 packets broken down field by field** (breakdown)
   Kinds: OSPF Hello (area 0.0.0.2), OSPF Hello (area 0.0.0.1), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update (Network LSA), OSPF LS Update (Type 3 summary), OSPF LS Update, OSPF LS Acknowledge.
   Filter: `ospf`
4. **[info] Adjacency built at T+10.75: database exchange in 54 ms** (ospf)
   Exchange from T+10.746 to T+10.800 (54 ms): 5 DB Description, 5 LS Update, 2 LS Request. Master/slave: R4 (198.18.1.4) is master (higher router ID wins the MS bit), R1 (198.18.2.1) adopts its DD sequence 9003. MTU in the DBDs: 1500.
   Filter: `ospf.msg >= 2` · frames 12, 14, 15, 16, 17, 18, 19, 20
5. **[info] Flooding at T+20.24: 1 LSA(s) updated** (ospf)
   T+20.242 to T+20.242: 1 LS Update. New or refreshed: Router 198.18.1.4 seq 0x80000011. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.
   Filter: `ospf.msg == 4 || ospf.msg == 5` · frames 31
6. **[info] 3 conversation(s) across 2 service(s)** (flows)
   3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 337 bps, 65% of bytes. Traffic by pattern: control plane / multicast hellos 65%, other IP 35%.
   Filter: `ip`
7. **[ok] R4 sends a hello every 9.6 s** (ospf)
   9 hellos, median gap 9.56 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.1.4`
8. **[ok] R1 sends a hello every 9.4 s** (ospf)
   8 hellos, median gap 9.44 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.
   Filter: `ospf.msg == 1 && ospf.srcrouter == 198.18.2.1`

## Details by area

### Capture overview

53 frames over 67.6 s (6.8 KB), 7 addresses, 0 TCP connections.

**Protocol mix**

| Protocol | Frames | Share |
|---|---|---|
| OSPF | 33 | 62.3% |
| LOOP | 14 | 26.4% |
| CDP | 4 | 7.5% |
| ARP | 2 | 3.8% |

**Top conversations**

| Hosts | Frames | Bytes |
|---|---|---|
| 198.18.0.1 <-> 224.0.0.5 | 12 | 1.4 KB |
| 198.18.0.4 <-> 224.0.0.5 | 11 | 1.4 KB |
| 198.18.0.1 <-> 198.18.0.4 | 10 | 1.5 KB |
| 02:00:5e:00:00:01 <-> 02:00:5e:00:00:01 | 7 | 420 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:02 | 7 | 420 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02 | 2 | 816 B |
| 01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01 | 2 | 816 B |
| 02:00:5e:00:00:02 <-> 02:00:5e:00:00:01 | 1 | 60 B |
| 02:00:5e:00:00:02 <-> ff:ff:ff:ff:ff:ff | 1 | 60 B |

### Packet breakdown

11 packets, one of every kind of OSPF message in the capture, decoded field by field. Click a field to light up its bytes. Rare messages (UPDATE, NOTIFICATION, OPEN) are all shown; routine ones (KEEPALIVE, ping) once per sender.

**Packets broken down below**

| # | Clock | Message | From -> to | Bytes | Frame |
|---|---|---|---|---|---|
| 1 | T+0.653s | OSPF Hello (area 0.0.0.2) | R4 -> 224.0.0.5 | 110 | 2 |
| 2 | T+1.506s | OSPF Hello (area 0.0.0.1) | R1 -> 224.0.0.5 | 110 | 3 |
| 3 | T+9.600s | OSPF Hello (area 0.0.0.1) | R4 -> 224.0.0.5 | 110 | 7 |
| 4 | T+10.746s | OSPF DB Description (I/M/MS: start) | R4 -> R1 | 78 | 12 |
| 5 | T+10.748s | OSPF DB Description (summary) | R1 -> R4 | 138 | 15 |
| 6 | T+10.749s | OSPF LS Request | R1 -> R4 | 154 | 17 |
| 7 | T+10.749s | OSPF DB Description (empty) | R1 -> R4 | 78 | 18 |
| 8 | T+10.750s | OSPF LS Update (Network LSA) | R4 -> R1 | 378 | 19 |
| 9 | T+10.751s | OSPF LS Update (Type 3 summary) | R1 -> R4 | 154 | 21 |
| 10 | T+10.800s | OSPF LS Update | R1 -> 224.0.0.5 | 98 | 23 |
| 11 | T+13.251s | OSPF LS Acknowledge | R1 -> 224.0.0.5 | 238 | 25 |

Packets decoded field by field:

#### #1 OSPF Hello (area 0.0.0.2): R4 -> 224.0.0.5

T+0.653s (+0.653 s), frame 2, 110 bytes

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
  - Identification: 0x0085 (133) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xa4f7 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.2 _(offset 42, 4 B)_
    - Checksum: 0xb190 [correct] _(offset 46, 2 B)_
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
    - Designated Router: 198.18.0.4 _(offset 70, 4 B)_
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

#### #2 OSPF Hello (area 0.0.0.1): R1 -> 224.0.0.5

T+1.506s (+1.506 s), frame 3, 110 bytes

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
  - Total Length: 96 _(offset 16, 2 B)_
  - Identification: 0x006f (111) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xa510 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xb79a [correct] _(offset 46, 2 B)_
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
    - Designated Router: 198.18.0.1 _(offset 70, 4 B)_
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

#### #3 OSPF Hello (area 0.0.0.1): R4 -> 224.0.0.5

T+9.600s (+9.600 s), frame 7, 110 bytes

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
  - Identification: 0x0096 (150) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xa4e6 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: Hello Packet (1) _(offset 35, 1 B)_
    - Packet Length: 44 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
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

#### #4 OSPF DB Description (I/M/MS: start): R4 -> R1

T+10.746s (+10.746 s), frame 12, 78 bytes

Opens the database exchange. I = initial, M = more to come, MS = I want to be master. Both sides send one; the higher router ID stays master and the other adopts its DD sequence number.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.1**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x0098 (152) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x5209 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.1 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x7ac6 [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 9003 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #5 OSPF DB Description (summary): R1 -> R4

T+10.748s (+10.748 s), frame 15, 138 bytes

A page of the table of contents: LSA headers only (type, ID, advertising router, sequence, age), so the neighbor can see what it is missing.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 124 _(offset 16, 2 B)_
  - Identification: 0x0074 (116) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x51f1 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 92 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x597a [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - OSPF DB Description _(offset 58, 68 B)_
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
    - DD Sequence: 9003 _(offset 62, 4 B)_
  - LSA-type 1 (Router-LSA), len 36 _(offset 66, 20 B)_
    - .000 0001 0110 1001 = LS Age (seconds): 361 _(offset 66, 2 B)_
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
    - Sequence Number: 0x80000002 _(offset 78, 4 B)_
    - Checksum: 0x0be0 _(offset 82, 2 B)_
    - Length: 36 _(offset 84, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 86, 20 B)_
    - .000 0001 1001 0001 = LS Age (seconds): 401 _(offset 86, 2 B)_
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
    - LS Type: Summary-LSA (IP network) (3) _(offset 89, 1 B)_
    - Link State ID: 198.18.2.1 _(offset 90, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 94, 4 B)_
    - Sequence Number: 0x80000001 _(offset 98, 4 B)_
    - Checksum: 0x47ec _(offset 102, 2 B)_
    - Length: 28 _(offset 104, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 106, 20 B)_
    - .000 0001 1001 0001 = LS Age (seconds): 401 _(offset 106, 2 B)_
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
    - Link State ID: 198.18.3.0 _(offset 110, 4 B)_
    - Advertising Router: 198.18.2.1 _(offset 114, 4 B)_
    - Sequence Number: 0x80000001 _(offset 118, 4 B)_
    - Checksum: 0xc850 _(offset 122, 2 B)_
    - Length: 28 _(offset 124, 2 B)_
  - OSPF LLS Data Block _(offset 126, 12 B)_
    - Checksum: 0xfff6 _(offset 126, 2 B)_
    - LLS Data Length: 12 bytes _(offset 128, 2 B)_
    - Extended options TLV _(offset 130, 8 B)_
      - TLV Type: 1 _(offset 130, 2 B)_
      - TLV Length: 4 _(offset 132, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 134, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 134, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 134, 4 B)_

#### #6 OSPF LS Request: R1 -> R4

T+10.749s (+10.749 s), frame 17, 154 bytes

I am missing these LSAs (or have older copies): send them. Type, Link State ID and advertising router for each.

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 140 _(offset 16, 2 B)_
  - Identification: 0x0075 (117) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x51e0 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Request (3) _(offset 35, 1 B)_
    - Packet Length: 120 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0xe0bd [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - Link State Request _(offset 58, 12 B)_
    - LS Type: Router-LSA (1) _(offset 58, 4 B)_
    - Link State ID: 198.18.4.3 _(offset 62, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 66, 4 B)_
  - Link State Request _(offset 70, 12 B)_
    - LS Type: Router-LSA (1) _(offset 70, 4 B)_
    - Link State ID: 198.18.1.4 _(offset 74, 4 B)_
    - Advertising Router: 198.18.1.4 _(offset 78, 4 B)_
  - Link State Request _(offset 82, 12 B)_
    - LS Type: Network-LSA (2) _(offset 82, 4 B)_
    - Link State ID: 198.18.5.3 _(offset 86, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 90, 4 B)_
  - Link State Request _(offset 94, 12 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 94, 4 B)_
    - Link State ID: 198.18.6.2 _(offset 98, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 102, 4 B)_
  - Link State Request _(offset 106, 12 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 106, 4 B)_
    - Link State ID: 198.18.4.3 _(offset 110, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 114, 4 B)_
  - Link State Request _(offset 118, 12 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 118, 4 B)_
    - Link State ID: 198.18.3.0 _(offset 122, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 126, 4 B)_
  - Link State Request _(offset 130, 12 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 130, 4 B)_
    - Link State ID: 198.18.7.0 _(offset 134, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 138, 4 B)_
  - Link State Request _(offset 142, 12 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 142, 4 B)_
    - Link State ID: 198.18.8.0 _(offset 146, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 150, 4 B)_

#### #7 OSPF DB Description (empty): R1 -> R4

T+10.749s (+10.749 s), frame 18, 78 bytes

The slave's acknowledgement of a DBD, or the last page (M bit clear).

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 64 _(offset 16, 2 B)_
  - Identification: 0x0076 (118) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x522b [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: DB Description (2) _(offset 35, 1 B)_
    - Packet Length: 32 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x80d2 [correct] _(offset 46, 2 B)_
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
    - DD Sequence: 9004 _(offset 62, 4 B)_
  - OSPF LLS Data Block _(offset 66, 12 B)_
    - Checksum: 0xfff6 _(offset 66, 2 B)_
    - LLS Data Length: 12 bytes _(offset 68, 2 B)_
    - Extended options TLV _(offset 70, 8 B)_
      - TLV Type: 1 _(offset 70, 2 B)_
      - TLV Length: 4 _(offset 72, 2 B)_
      - Options: 0x00000001, (LR) LSDB Resynchronization _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set _(offset 74, 4 B)_
        - .... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set _(offset 74, 4 B)_

#### #8 OSPF LS Update (Network LSA): R4 -> R1

T+10.750s (+10.750 s), frame 19, 378 bytes

Carries a Network LSA: only the DR of a broadcast segment originates one. It lists every router attached to the segment.

- **Ethernet II, Src: 02:00:5e:00:00:01, Dst: 02:00:5e:00:00:02**
  - Destination: 02:00:5e:00:00:02 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:01 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.4, Dst: 198.18.0.1**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 364 _(offset 16, 2 B)_
  - Identification: 0x009b (155) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x50da [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.4 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.1 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 344 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.1.4 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x01b8 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 320 B)_
    - Number of LSAs: 8 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 36 _(offset 62, 36 B)_
      - .000 0000 0100 0111 = LS Age (seconds): 71 _(offset 62, 2 B)_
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
      - Link State ID: 198.18.4.3 _(offset 66, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 70, 4 B)_
      - Sequence Number: 0x80000007 _(offset 74, 4 B)_
      - Checksum: 0x8c20 _(offset 78, 2 B)_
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
      - Type: Transit  ID: 198.18.5.3       Data: 198.18.5.3       Metric: 10 _(offset 86, 12 B)_
        - Link ID: 198.18.5.3 - IP address of Designated Router _(offset 86, 4 B)_
        - Link Data: 198.18.5.3 _(offset 90, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 94, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 95, 1 B)_
        - 0 Metric: 10 _(offset 96, 2 B)_
    - LSA-type 1 (Router-LSA), len 108 _(offset 98, 108 B)_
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
      - LS Type: Router-LSA (1) _(offset 101, 1 B)_
      - Link State ID: 198.18.1.4 _(offset 102, 4 B)_
      - Advertising Router: 198.18.1.4 _(offset 106, 4 B)_
      - Sequence Number: 0x8000000f _(offset 110, 4 B)_
      - Checksum: 0xfaf5 _(offset 114, 2 B)_
      - Length: 108 _(offset 116, 2 B)_
      - Flags: 0x00 _(offset 118, 1 B)_
        - 0... .... = (H) Host: No _(offset 118, 1 B)_
        - ..0. .... = (S) Shortcut-capable ABR: No _(offset 118, 1 B)_
        - ...0 .... = (N) NSSA translation: No _(offset 118, 1 B)_
        - .... 0... = (W) Wild-card multicast receiver: No _(offset 118, 1 B)_
        - .... .0.. = (V) Virtual link endpoint: No _(offset 118, 1 B)_
        - .... ..0. = (E) AS boundary router: No _(offset 118, 1 B)_
        - .... ...0 = (B) Area border router: No _(offset 118, 1 B)_
      - Number of Links: 7 _(offset 120, 2 B)_
      - Type: Stub     ID: 198.18.1.4         Data: 255.255.255.255 Metric: 1 _(offset 122, 12 B)_
        - Link ID: 198.18.1.4 - IP network/subnet number _(offset 122, 4 B)_
        - Link Data: 255.255.255.255 _(offset 126, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 130, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 131, 1 B)_
        - 0 Metric: 1 _(offset 132, 2 B)_
      - Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1 _(offset 134, 12 B)_
        - Link ID: 198.18.9.0 - IP network/subnet number _(offset 134, 4 B)_
        - Link Data: 255.255.255.0 _(offset 138, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 142, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 143, 1 B)_
        - 0 Metric: 1 _(offset 144, 2 B)_
      - Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1 _(offset 146, 12 B)_
        - Link ID: 198.18.10.0 - IP network/subnet number _(offset 146, 4 B)_
        - Link Data: 255.255.255.0 _(offset 150, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 154, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 155, 1 B)_
        - 0 Metric: 1 _(offset 156, 2 B)_
      - Type: Stub     ID: 198.18.11.0      Data: 255.255.255.0   Metric: 1 _(offset 158, 12 B)_
        - Link ID: 198.18.11.0 - IP network/subnet number _(offset 158, 4 B)_
        - Link Data: 255.255.255.0 _(offset 162, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 166, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 167, 1 B)_
        - 0 Metric: 1 _(offset 168, 2 B)_
      - Type: Stub     ID: 198.18.12.0      Data: 255.255.255.0   Metric: 1 _(offset 170, 12 B)_
        - Link ID: 198.18.12.0 - IP network/subnet number _(offset 170, 4 B)_
        - Link Data: 255.255.255.0 _(offset 174, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 178, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 179, 1 B)_
        - 0 Metric: 1 _(offset 180, 2 B)_
      - Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10 _(offset 182, 12 B)_
        - Link ID: 198.18.0.0 - IP network/subnet number _(offset 182, 4 B)_
        - Link Data: 255.255.255.0 _(offset 186, 4 B)_
        - Link Type: 3 - Connection to a stub network _(offset 190, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 191, 1 B)_
        - 0 Metric: 10 _(offset 192, 2 B)_
      - Type: Transit  ID: 198.18.5.3       Data: 198.18.5.4       Metric: 10 _(offset 194, 12 B)_
        - Link ID: 198.18.5.3 - IP address of Designated Router _(offset 194, 4 B)_
        - Link Data: 198.18.5.4 _(offset 198, 4 B)_
        - Link Type: 2 - Connection to a transit network _(offset 202, 1 B)_
        - Number of Metrics: 0 - TOS _(offset 203, 1 B)_
        - 0 Metric: 10 _(offset 204, 2 B)_
    - LSA-type 2 (Network-LSA), len 32 _(offset 206, 32 B)_
      - .000 0000 0100 0111 = LS Age (seconds): 71 _(offset 206, 2 B)_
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
      - LS Type: Network-LSA (2) _(offset 209, 1 B)_
      - Link State ID: 198.18.5.3 _(offset 210, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 214, 4 B)_
      - Sequence Number: 0x80000003 _(offset 218, 4 B)_
      - Checksum: 0x5888 _(offset 222, 2 B)_
      - Length: 32 _(offset 224, 2 B)_
      - Netmask: 255.255.255.0 _(offset 226, 4 B)_
      - Attached Router: 198.18.4.3 _(offset 230, 4 B)_
      - Attached Router: 198.18.1.4 _(offset 234, 4 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 238, 28 B)_
      - .000 0001 0110 0001 = LS Age (seconds): 353 _(offset 238, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 238, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 240, 1 B)_
        - 0... .... = DN: Not set _(offset 240, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 240, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 240, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 240, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 240, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 240, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 240, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 240, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 241, 1 B)_
      - Link State ID: 198.18.6.2 _(offset 242, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 246, 4 B)_
      - Sequence Number: 0x80000001 _(offset 250, 4 B)_
      - Checksum: 0x41dc _(offset 254, 2 B)_
      - Length: 28 _(offset 256, 2 B)_
      - Netmask: 255.255.255.255 _(offset 258, 4 B)_
      - TOS: 0 _(offset 262, 1 B)_
      - Metric: 11 _(offset 263, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 266, 28 B)_
      - .000 0001 1000 1010 = LS Age (seconds): 394 _(offset 266, 2 B)_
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
      - Link State ID: 198.18.4.3 _(offset 270, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 274, 4 B)_
      - Sequence Number: 0x80000001 _(offset 278, 4 B)_
      - Checksum: 0xae75 _(offset 282, 2 B)_
      - Length: 28 _(offset 284, 2 B)_
      - Netmask: 255.255.255.255 _(offset 286, 4 B)_
      - TOS: 0 _(offset 290, 1 B)_
      - Metric: 1 _(offset 291, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 294, 28 B)_
      - .000 0001 0110 0001 = LS Age (seconds): 353 _(offset 294, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 294, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 296, 1 B)_
        - 0... .... = DN: Not set _(offset 296, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 296, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 296, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 296, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 296, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 296, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 296, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 296, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 297, 1 B)_
      - Link State ID: 198.18.3.0 _(offset 298, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 302, 4 B)_
      - Sequence Number: 0x80000001 _(offset 306, 4 B)_
      - Checksum: 0xf016 _(offset 310, 2 B)_
      - Length: 28 _(offset 312, 2 B)_
      - Netmask: 255.255.255.0 _(offset 314, 4 B)_
      - TOS: 0 _(offset 318, 1 B)_
      - Metric: 20 _(offset 319, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 322, 28 B)_
      - .000 0001 1000 1001 = LS Age (seconds): 393 _(offset 322, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 322, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 324, 1 B)_
        - 0... .... = DN: Not set _(offset 324, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 324, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 324, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 324, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 324, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 324, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 324, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 324, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 325, 1 B)_
      - Link State ID: 198.18.7.0 _(offset 326, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 330, 4 B)_
      - Sequence Number: 0x80000001 _(offset 334, 4 B)_
      - Checksum: 0x13f2 _(offset 338, 2 B)_
      - Length: 28 _(offset 340, 2 B)_
      - Netmask: 255.255.255.0 _(offset 342, 4 B)_
      - TOS: 0 _(offset 346, 1 B)_
      - Metric: 10 _(offset 347, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 350, 28 B)_
      - .000 0001 0110 0001 = LS Age (seconds): 353 _(offset 350, 2 B)_
      - 0... .... .... .... = Do Not Age Flag: 0 _(offset 350, 2 B)_
      - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 352, 1 B)_
        - 0... .... = DN: Not set _(offset 352, 1 B)_
        - .0.. .... = (O) Opaque: Not set _(offset 352, 1 B)_
        - ..1. .... = (DC) Demand Circuits: Supported _(offset 352, 1 B)_
        - ...0 .... = (L) LLS Data block: Not Present _(offset 352, 1 B)_
        - .... 0... = (N) NSSA: Not supported _(offset 352, 1 B)_
        - .... .0.. = (MC) Multicast: Not capable _(offset 352, 1 B)_
        - .... ..1. = (E) External Routing: Capable _(offset 352, 1 B)_
        - .... ...0 = (MT) Multi-Topology Routing: No _(offset 352, 1 B)_
      - LS Type: Summary-LSA (IP network) (3) _(offset 353, 1 B)_
      - Link State ID: 198.18.8.0 _(offset 354, 4 B)_
      - Advertising Router: 198.18.4.3 _(offset 358, 4 B)_
      - Sequence Number: 0x80000001 _(offset 362, 4 B)_
      - Checksum: 0x2d28 _(offset 366, 2 B)_
      - Length: 28 _(offset 368, 2 B)_
      - Netmask: 255.255.255.0 _(offset 370, 4 B)_
      - TOS: 0 _(offset 374, 1 B)_
      - Metric: 11 _(offset 375, 3 B)_

#### #9 OSPF LS Update (Type 3 summary): R1 -> R4

T+10.751s (+10.751 s), frame 21, 154 bytes

Carries Type 3 summary LSAs: an ABR telling one area about the prefixes of another (prefix, mask, cost, no topology).

- **Ethernet II, Src: 02:00:5e:00:00:02, Dst: 02:00:5e:00:00:01**
  - Destination: 02:00:5e:00:00:01 _(offset 0, 6 B)_
  - Source: 02:00:5e:00:00:02 _(offset 6, 6 B)_
  - Type: IPv4 (0x0800) _(offset 12, 2 B)_
- **Internet Protocol Version 4, Src: 198.18.0.1, Dst: 198.18.0.4**
  - 0100 .... = Version: 4 _(offset 14, 1 B)_
  - .... 0101 = Header Length: 20 bytes (5) _(offset 14, 1 B)_
  - Differentiated Services Field: 0xc0 (DSCP: CS6, ECN: Not-ECT) _(offset 15, 1 B)_
    - 1100 00.. = Differentiated Services Codepoint: Class Selector 6 (48) _(offset 15, 1 B)_
    - .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0) _(offset 15, 1 B)_
  - Total Length: 140 _(offset 16, 2 B)_
  - Identification: 0x0077 (119) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0x51de [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 198.18.0.4 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 120 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x9f47 [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LS Update Packet _(offset 58, 96 B)_
    - Number of LSAs: 3 _(offset 58, 4 B)_
    - LSA-type 1 (Router-LSA), len 36 _(offset 62, 36 B)_
      - .000 0001 0110 1010 = LS Age (seconds): 362 _(offset 62, 2 B)_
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
      - Link State ID: 198.18.2.1 _(offset 66, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 70, 4 B)_
      - Sequence Number: 0x80000002 _(offset 74, 4 B)_
      - Checksum: 0x0be0 _(offset 78, 2 B)_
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
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 98, 28 B)_
      - .000 0001 1001 0010 = LS Age (seconds): 402 _(offset 98, 2 B)_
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
      - Link State ID: 198.18.2.1 _(offset 102, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 106, 4 B)_
      - Sequence Number: 0x80000001 _(offset 110, 4 B)_
      - Checksum: 0x47ec _(offset 114, 2 B)_
      - Length: 28 _(offset 116, 2 B)_
      - Netmask: 255.255.255.255 _(offset 118, 4 B)_
      - TOS: 0 _(offset 122, 1 B)_
      - Metric: 1 _(offset 123, 3 B)_
    - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 126, 28 B)_
      - .000 0001 1001 0010 = LS Age (seconds): 402 _(offset 126, 2 B)_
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
      - Link State ID: 198.18.3.0 _(offset 130, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 134, 4 B)_
      - Sequence Number: 0x80000001 _(offset 138, 4 B)_
      - Checksum: 0xc850 _(offset 142, 2 B)_
      - Length: 28 _(offset 144, 2 B)_
      - Netmask: 255.255.255.0 _(offset 146, 4 B)_
      - TOS: 0 _(offset 150, 1 B)_
      - Metric: 10 _(offset 151, 3 B)_

#### #10 OSPF LS Update: R1 -> 224.0.0.5

T+10.800s (+10.800 s), frame 23, 98 bytes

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
  - Total Length: 84 _(offset 16, 2 B)_
  - Identification: 0x0079 (121) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xa512 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Update (4) _(offset 35, 1 B)_
    - Packet Length: 64 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x555d [correct] _(offset 46, 2 B)_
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
      - Link State ID: 198.18.2.1 _(offset 66, 4 B)_
      - Advertising Router: 198.18.2.1 _(offset 70, 4 B)_
      - Sequence Number: 0x80000003 _(offset 74, 4 B)_
      - Checksum: 0x971f _(offset 78, 2 B)_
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

#### #11 OSPF LS Acknowledge: R1 -> 224.0.0.5

T+13.251s (+13.251 s), frame 25, 238 bytes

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
  - Total Length: 224 _(offset 16, 2 B)_
  - Identification: 0x007c (124) _(offset 18, 2 B)_
  - 000. .... = Flags: 0x0 _(offset 20, 1 B)_
    - 0... .... = Reserved bit: Not set _(offset 20, 1 B)_
    - .0.. .... = Don't fragment: Not set _(offset 20, 1 B)_
    - ..0. .... = More fragments: Not set _(offset 20, 1 B)_
  - ...0 0000 0000 0000 = Fragment Offset: 0 _(offset 20, 2 B)_
  - Time to Live: 1 _(offset 22, 1 B)_
  - Protocol: OSPF IGP (89) _(offset 23, 1 B)_
  - Header Checksum: 0xa483 [validation disabled] _(offset 24, 2 B)_
  - Source Address: 198.18.0.1 _(offset 26, 4 B)_
  - Destination Address: 224.0.0.5 _(offset 30, 4 B)_
- **Open Shortest Path First**
  - OSPF Header _(offset 34, 24 B)_
    - Version: 2 _(offset 34, 1 B)_
    - Message Type: LS Acknowledge (5) _(offset 35, 1 B)_
    - Packet Length: 204 _(offset 36, 2 B)_
    - Source OSPF Router: 198.18.2.1 _(offset 38, 4 B)_
    - Area ID: 0.0.0.1 _(offset 42, 4 B)_
    - Checksum: 0x717b [correct] _(offset 46, 2 B)_
    - Auth Type: Null (0) _(offset 48, 2 B)_
    - Auth Data (none): 0000000000000000 _(offset 50, 8 B)_
  - LSA-type 1 (Router-LSA), len 36 _(offset 58, 20 B)_
    - .000 0000 0100 0111 = LS Age (seconds): 71 _(offset 58, 2 B)_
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
    - Link State ID: 198.18.4.3 _(offset 62, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 66, 4 B)_
    - Sequence Number: 0x80000007 _(offset 70, 4 B)_
    - Checksum: 0x8c20 _(offset 74, 2 B)_
    - Length: 36 _(offset 76, 2 B)_
  - LSA-type 1 (Router-LSA), len 108 _(offset 78, 20 B)_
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
    - LS Type: Router-LSA (1) _(offset 81, 1 B)_
    - Link State ID: 198.18.1.4 _(offset 82, 4 B)_
    - Advertising Router: 198.18.1.4 _(offset 86, 4 B)_
    - Sequence Number: 0x8000000f _(offset 90, 4 B)_
    - Checksum: 0xfaf5 _(offset 94, 2 B)_
    - Length: 108 _(offset 96, 2 B)_
  - LSA-type 2 (Network-LSA), len 32 _(offset 98, 20 B)_
    - .000 0000 0100 0111 = LS Age (seconds): 71 _(offset 98, 2 B)_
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
    - LS Type: Network-LSA (2) _(offset 101, 1 B)_
    - Link State ID: 198.18.5.3 _(offset 102, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 106, 4 B)_
    - Sequence Number: 0x80000003 _(offset 110, 4 B)_
    - Checksum: 0x5888 _(offset 114, 2 B)_
    - Length: 32 _(offset 116, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 118, 20 B)_
    - .000 0001 0110 0001 = LS Age (seconds): 353 _(offset 118, 2 B)_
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
    - Link State ID: 198.18.6.2 _(offset 122, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 126, 4 B)_
    - Sequence Number: 0x80000001 _(offset 130, 4 B)_
    - Checksum: 0x41dc _(offset 134, 2 B)_
    - Length: 28 _(offset 136, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 138, 20 B)_
    - .000 0001 1000 1010 = LS Age (seconds): 394 _(offset 138, 2 B)_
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
    - Link State ID: 198.18.4.3 _(offset 142, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 146, 4 B)_
    - Sequence Number: 0x80000001 _(offset 150, 4 B)_
    - Checksum: 0xae75 _(offset 154, 2 B)_
    - Length: 28 _(offset 156, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 158, 20 B)_
    - .000 0001 0110 0001 = LS Age (seconds): 353 _(offset 158, 2 B)_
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
    - Link State ID: 198.18.3.0 _(offset 162, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 166, 4 B)_
    - Sequence Number: 0x80000001 _(offset 170, 4 B)_
    - Checksum: 0xf016 _(offset 174, 2 B)_
    - Length: 28 _(offset 176, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 178, 20 B)_
    - .000 0001 1000 1001 = LS Age (seconds): 393 _(offset 178, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 178, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 180, 1 B)_
      - 0... .... = DN: Not set _(offset 180, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 180, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 180, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 180, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 180, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 180, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 180, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 180, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 181, 1 B)_
    - Link State ID: 198.18.7.0 _(offset 182, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 186, 4 B)_
    - Sequence Number: 0x80000001 _(offset 190, 4 B)_
    - Checksum: 0x13f2 _(offset 194, 2 B)_
    - Length: 28 _(offset 196, 2 B)_
  - LSA-type 3 (Summary-LSA (IP network)), len 28 _(offset 198, 20 B)_
    - .000 0001 0110 0001 = LS Age (seconds): 353 _(offset 198, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 198, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 200, 1 B)_
      - 0... .... = DN: Not set _(offset 200, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 200, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 200, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 200, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 200, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 200, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 200, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 200, 1 B)_
    - LS Type: Summary-LSA (IP network) (3) _(offset 201, 1 B)_
    - Link State ID: 198.18.8.0 _(offset 202, 4 B)_
    - Advertising Router: 198.18.4.3 _(offset 206, 4 B)_
    - Sequence Number: 0x80000001 _(offset 210, 4 B)_
    - Checksum: 0x2d28 _(offset 214, 2 B)_
    - Length: 28 _(offset 216, 2 B)_
  - LSA-type 1 (Router-LSA), len 108 _(offset 218, 20 B)_
    - .000 0000 0000 0001 = LS Age (seconds): 1 _(offset 218, 2 B)_
    - 0... .... .... .... = Do Not Age Flag: 0 _(offset 218, 2 B)_
    - Options: 0x22, (DC) Demand Circuits, (E) External Routing _(offset 220, 1 B)_
      - 0... .... = DN: Not set _(offset 220, 1 B)_
      - .0.. .... = (O) Opaque: Not set _(offset 220, 1 B)_
      - ..1. .... = (DC) Demand Circuits: Supported _(offset 220, 1 B)_
      - ...0 .... = (L) LLS Data block: Not Present _(offset 220, 1 B)_
      - .... 0... = (N) NSSA: Not supported _(offset 220, 1 B)_
      - .... .0.. = (MC) Multicast: Not capable _(offset 220, 1 B)_
      - .... ..1. = (E) External Routing: Capable _(offset 220, 1 B)_
      - .... ...0 = (MT) Multi-Topology Routing: No _(offset 220, 1 B)_
    - LS Type: Router-LSA (1) _(offset 221, 1 B)_
    - Link State ID: 198.18.1.4 _(offset 222, 4 B)_
    - Advertising Router: 198.18.1.4 _(offset 226, 4 B)_
    - Sequence Number: 0x80000010 _(offset 230, 4 B)_
    - Checksum: 0xa216 _(offset 234, 2 B)_
    - Length: 108 _(offset 236, 2 B)_

### OSPF neighbors, adjacencies and LSAs

2 router(s) on this wire, 33 OSPF packet(s): 17 Hello, 6 LS Update, 5 DB Description, 3 LS Acknowledge, 2 LS Request.

**Hellos: what each router advertises**

| Router | From | To | Hellos | Area | Mask | Hello / dead | Priority | DR / BDR it names | Neighbors it has heard |
|---|---|---|---|---|---|---|---|---|---|
| R4 (198.18.1.4) | T+0.65 | T+0.65 | 1 | 0.0.0.2 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.4 / 0.0.0.0 | none |
| R4 (198.18.1.4) | T+9.60 | T+9.60 | 1 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 0.0.0.0 / 0.0.0.0 | none |
| R4 (198.18.1.4) | T+10.75 | T+67.64 | 7 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.2.1 |
| R1 (198.18.2.1) | T+1.51 | T+67.29 | 8 | 0.0.0.1 | 255.255.255.0 | 10 / 40 s | 1 | 198.18.0.1 / 198.18.0.4 | 198.18.1.4 |

**LSAs carried in LS Updates**

| At | Sent by | LSA | Adv router | Seq | Age | What it means | Frame |
|---|---|---|---|---|---|---|---|
| T+10.75 | R4 (198.18.1.4) | Router 198.18.4.3 | 198.18.4.3 | 0x80000007 | 71 | newer copy, replaces the old one; links: transit 198.18.5.3 | 19 |
| T+10.75 | R4 (198.18.1.4) | Router 198.18.1.4 | 198.18.1.4 | 0x8000000f | 2 | newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, stub 198.18.12.0, stub 198.18.0.0, transit 198.18.5.3 | 19 |
| T+10.75 | R4 (198.18.1.4) | Network 198.18.5.3/255.255.255.0 | 198.18.4.3 | 0x80000003 | 71 | newer copy, replaces the old one | 19 |
| T+10.75 | R4 (198.18.1.4) | Summary (Type 3) 198.18.6.2/255.255.255.255 | 198.18.4.3 | 0x80000001 | 353 | brand new (first sequence number) | 19 |
| T+10.75 | R4 (198.18.1.4) | Summary (Type 3) 198.18.4.3/255.255.255.255 | 198.18.4.3 | 0x80000001 | 394 | brand new (first sequence number) | 19 |
| T+10.75 | R4 (198.18.1.4) | Summary (Type 3) 198.18.3.0/255.255.255.0 | 198.18.4.3 | 0x80000001 | 353 | brand new (first sequence number) | 19 |
| T+10.75 | R4 (198.18.1.4) | Summary (Type 3) 198.18.7.0/255.255.255.0 | 198.18.4.3 | 0x80000001 | 393 | brand new (first sequence number) | 19 |
| T+10.75 | R4 (198.18.1.4) | Summary (Type 3) 198.18.8.0/255.255.255.0 | 198.18.4.3 | 0x80000001 | 353 | brand new (first sequence number) | 19 |
| T+10.75 | R1 (198.18.2.1) | Router 198.18.2.1 | 198.18.2.1 | 0x80000002 | 362 | newer copy, replaces the old one; links: stub 198.18.0.0 | 21 |
| T+10.75 | R1 (198.18.2.1) | Summary (Type 3) 198.18.2.1/255.255.255.255 | 198.18.2.1 | 0x80000001 | 402 | brand new (first sequence number) | 21 |
| T+10.75 | R1 (198.18.2.1) | Summary (Type 3) 198.18.3.0/255.255.255.0 | 198.18.2.1 | 0x80000001 | 402 | brand new (first sequence number) | 21 |
| T+10.75 | R1 (198.18.2.1) | Network 198.18.0.1/255.255.255.0 | 198.18.2.1 | 0x80000001 | 1 | brand new (first sequence number) | 22 |
| T+10.80 | R1 (198.18.2.1) | Router 198.18.2.1 | 198.18.2.1 | 0x80000003 | 1 | newer copy, replaces the old one; links: transit 198.18.0.1 | 23 |
| T+10.80 | R4 (198.18.1.4) | Router 198.18.1.4 | 198.18.1.4 | 0x80000010 | 1 | newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, stub 198.18.12.0, transit 198.18.0.1, transit 198.18.5.3 | 24 |
| T+20.24 | R4 (198.18.1.4) | Router 198.18.1.4 | 198.18.1.4 | 0x80000011 | 1 | newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, stub 198.18.12.0, transit 198.18.0.1, transit 198.18.5.3 | 31 |

**Every OSPF packet on the wire**

| Clock | At (s) | From -> to | Message | OSPF bytes | Frame |
|---|---|---|---|---|---|
| T+0.653s | 0.65 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.2, DR 198.18.0.4 | 44 | 2 |
| T+1.506s | 1.51 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 44 | 3 |
| T+9.600s | 9.60 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 0.0.0.0 | 44 | 7 |
| T+10.745s | 10.75 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 11 |
| T+10.746s | 10.75 | R4 (198.18.1.4) -> 198.18.0.1 | DB Description: DD seq 9003 I M MS | 32 | 12 |
| T+10.747s | 10.75 | R4 (198.18.1.4) -> 198.18.0.1 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 13 |
| T+10.747s | 10.75 | R1 (198.18.2.1) -> 198.18.0.4 | DB Description: DD seq 7310 I M MS | 32 | 14 |
| T+10.748s | 10.75 | R1 (198.18.2.1) -> 198.18.0.4 | DB Description: DD seq 9003 M | 92 | 15 |
| T+10.748s | 10.75 | R4 (198.18.1.4) -> 198.18.0.1 | DB Description: DD seq 9004 MS | 192 | 16 |
| T+10.749s | 10.75 | R1 (198.18.2.1) -> 198.18.0.4 | LS Request: 8 request(s) | 120 | 17 |
| T+10.749s | 10.75 | R1 (198.18.2.1) -> 198.18.0.4 | DB Description: DD seq 9004 | 32 | 18 |
| T+10.750s | 10.75 | R4 (198.18.1.4) -> 198.18.0.1 | LS Update: 8 LSA(s) | 344 | 19 |
| T+10.750s | 10.75 | R4 (198.18.1.4) -> 198.18.0.1 | LS Request: 3 request(s) | 60 | 20 |
| T+10.751s | 10.75 | R1 (198.18.2.1) -> 198.18.0.4 | LS Update: 3 LSA(s) | 120 | 21 |
| T+10.753s | 10.75 | R1 (198.18.2.1) -> 224.0.0.5 | LS Update: 1 LSA(s) | 60 | 22 |
| T+10.800s | 10.80 | R1 (198.18.2.1) -> 224.0.0.5 | LS Update: 1 LSA(s) | 64 | 23 |
| T+10.800s | 10.80 | R4 (198.18.1.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 136 | 24 |
| T+13.251s | 13.25 | R1 (198.18.2.1) -> 224.0.0.5 | LS Acknowledge: 9 LSA(s) | 204 | 25 |
| T+13.253s | 13.25 | R4 (198.18.1.4) -> 224.0.0.5 | LS Acknowledge: 5 LSA(s) | 124 | 26 |
| T+19.062s | 19.06 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 28 |
| T+20.189s | 20.19 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 30 |
| T+20.242s | 20.24 | R4 (198.18.1.4) -> 224.0.0.5 | LS Update: 1 LSA(s) | 136 | 31 |
| T+22.743s | 22.74 | R1 (198.18.2.1) -> 224.0.0.5 | LS Acknowledge: 1 LSA(s) | 44 | 32 |
| T+28.595s | 28.60 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 34 |
| T+30.010s | 30.01 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 36 |
| T+38.335s | 38.34 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 38 |
| T+39.582s | 39.58 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 39 |
| T+48.126s | 48.13 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 42 |
| T+49.029s | 49.03 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 43 |
| T+58.049s | 58.05 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 47 |
| T+58.209s | 58.21 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 48 |
| T+67.292s | 67.29 | R1 (198.18.2.1) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 52 |
| T+67.643s | 67.64 | R4 (198.18.1.4) -> 224.0.0.5 | Hello: area 0.0.0.1, DR 198.18.0.1 | 48 | 53 |

### Link and Layer 2

0 link-level event(s). OSPF hello every 0.26 s.

**Neighbors announced on this link**

| Protocol | Frames | Device |
|---|---|---|
| CDP | 4 | name-01, name-02 |

### Traffic patterns

3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 337 bps, 65% of bytes.

**What the traffic is (grouped by server and port)**

| Server | Service | Looks like | Conversations | Clients | Bytes | Share | Avg rate | Client -> server / back |
|---|---|---|---|---|---|---|---|---|
| 224.0.0.5 | OSPF | Control plane / multicast hellos | 2 | 2 | 2.8 KB | 65.2% | 337 bps | 2.8 KB / 0 B |
| 198.18.0.1 | OSPF | Other IP | 1 | 1 | 1.5 KB | 34.8% | 12 kbps | 902 B / 602 B |

**Largest individual conversations**

| Client | Server | Service | Looks like | Packets | Bytes | Lasted | Rate | Filter |
|---|---|---|---|---|---|---|---|---|
| 198.18.0.4: | 198.18.0.1 | OSPF | Other IP | 10 | 1.5 KB | 0.0 s | 0 bps | ip.addr==198.18.0.4 && ip.addr==198.18.0.1 |
| 198.18.0.1: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 12 | 1.4 KB | 65.8 s | 172 bps | ip.addr==198.18.0.1 && ip.addr==224.0.0.5 |
| 198.18.0.4: | 224.0.0.5 | OSPF | Control plane / multicast hellos | 11 | 1.4 KB | 67.0 s | 167 bps | ip.addr==198.18.0.4 && ip.addr==224.0.0.5 |

### Spanning tree and Layer 2 control plane

**Who is on each end (CDP / LLDP)**

| Link | Proto | Device | Its port | Source MAC |
|---|---|---|---|---|
| - | CDP | R1 | Ethernet0/1 | 02:00:5e:00:00:02 |
| - | CDP | R4 | Ethernet0/1 | 02:00:5e:00:00:01 |

## Appendix: all facts (JSON)

```json
{
 "source": "capture-db7c50fe",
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
  "packets": 53,
  "duration_s": 67.643,
  "bytes": 6914.0,
  "bytes_h": "6.8 KB",
  "start": "",
  "avg_pps": 0.8,
  "focus_packets": 53,
  "tcp_streams": 0,
  "hosts": 7
 },
 "findings": [
  {
   "severity": "critical",
   "category": "ospf",
   "title": "Area mismatch (T+0.65 to T+9.60): R4 sends 0.0.0.2, R1 sends 0.0.0.1",
   "detail": "From T+0.65 to T+9.60 the two routers on this wire advertise different areas: R4 (198.18.1.4) 0.0.0.2, R1 (198.18.2.1) 0.0.0.1. A router drops any hello whose area ID is not the area of the interface it arrived on, so neither side lists the other as a neighbor. An adjacency that was up before only goes down when the dead timer runs out. Nothing in the hello is answered and nothing is logged by default: the evidence is the area field itself.",
   "evidence": "ospf.msg == 1 && ospf.area_id == 0.0.0.2",
   "frames": [
    3
   ],
   "metrics": {}
  },
  {
   "severity": "warning",
   "category": "ospf",
   "title": "New Network LSA 198.18.0.1 from R1",
   "detail": "At T+10.75 a Network LSA appears for the segment whose DR is 198.18.0.1. Only a DR on a broadcast/NBMA segment originates one.",
   "evidence": "ospf.lsa == 2 && ospf.lsa.id == 198.18.0.1",
   "frames": [
    22
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "breakdown",
   "title": "11 packets broken down field by field",
   "detail": "Kinds: OSPF Hello (area 0.0.0.2), OSPF Hello (area 0.0.0.1), OSPF DB Description (I/M/MS: start), OSPF DB Description (summary), OSPF LS Request, OSPF DB Description (empty), OSPF LS Update (Network LSA), OSPF LS Update (Type 3 summary), OSPF LS Update, OSPF LS Acknowledge.",
   "evidence": "ospf",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Adjacency built at T+10.75: database exchange in 54 ms",
   "detail": "Exchange from T+10.746 to T+10.800 (54 ms): 5 DB Description, 5 LS Update, 2 LS Request. Master/slave: R4 (198.18.1.4) is master (higher router ID wins the MS bit), R1 (198.18.2.1) adopts its DD sequence 9003. MTU in the DBDs: 1500.",
   "evidence": "ospf.msg >= 2",
   "frames": [
    12,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "ospf",
   "title": "Flooding at T+20.24: 1 LSA(s) updated",
   "detail": "T+20.242 to T+20.242: 1 LS Update. New or refreshed: Router 198.18.1.4 seq 0x80000011. Every LS Update is answered by an LS Acknowledge, or it is sent again every 5 s.",
   "evidence": "ospf.msg == 4 || ospf.msg == 5",
   "frames": [
    31
   ],
   "metrics": {}
  },
  {
   "severity": "info",
   "category": "flows",
   "title": "3 conversation(s) across 2 service(s)",
   "detail": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 337 bps, 65% of bytes. Traffic by pattern: control plane / multicast hellos 65%, other IP 35%.",
   "evidence": "ip",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R4 sends a hello every 9.6 s",
   "detail": "9 hellos, median gap 9.56 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.1.4",
   "frames": [],
   "metrics": {}
  },
  {
   "severity": "ok",
   "category": "ospf",
   "title": "R1 sends a hello every 9.4 s",
   "detail": "8 hellos, median gap 9.44 s. IOS jitters the 10 s timer slightly, so 9 to 10 s is normal.",
   "evidence": "ospf.msg == 1 && ospf.srcrouter == 198.18.2.1",
   "frames": [],
   "metrics": {}
  }
 ],
 "sections": {
  "overview": {
   "summary": "53 frames over 67.6 s (6.8 KB), 7 addresses, 0 TCP connections.",
   "data": {
    "timeline": {
     "x": [
      0.0,
      1.13,
      2.25,
      3.38,
      4.51,
      5.64,
      6.76,
      7.89,
      9.02,
      10.15,
      11.27,
      12.4,
      13.53,
      14.66,
      15.78,
      16.91,
      18.04,
      19.17,
      20.29,
      21.42,
      22.55,
      23.68,
      24.8,
      25.93,
      27.06,
      28.18,
      29.31,
      30.44,
      31.57,
      32.69,
      33.82,
      34.95,
      36.08,
      37.2,
      38.33,
      39.46,
      40.59,
      41.71,
      42.84,
      43.97,
      45.1,
      46.22,
      47.35,
      48.48,
      49.6,
      50.73,
      51.86,
      52.99,
      54.11,
      55.24,
      56.37,
      57.5,
      58.62,
      59.75,
      60.88,
      62.01,
      63.13,
      64.26,
      65.39,
      66.52
     ],
     "all": [
      2,
      1,
      1,
      0,
      0,
      1,
      1,
      0,
      4,
      14,
      0,
      2,
      0,
      0,
      1,
      0,
      1,
      3,
      0,
      0,
      1,
      0,
      0,
      1,
      0,
      1,
      2,
      0,
      0,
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
      0,
      0,
      1,
      1,
      1,
      1,
      0,
      0,
      0,
      0,
      2,
      0,
      2,
      0,
      2,
      0,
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
     "bin_s": 1.127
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
       33,
       "62.3%"
      ],
      [
       "LOOP",
       14,
       "26.4%"
      ],
      [
       "CDP",
       4,
       "7.5%"
      ],
      [
       "ARP",
       2,
       "3.8%"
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
       12,
       "1.4 KB"
      ],
      [
       "198.18.0.4 <-> 224.0.0.5",
       11,
       "1.4 KB"
      ],
      [
       "198.18.0.1 <-> 198.18.0.4",
       10,
       "1.5 KB"
      ],
      [
       "02:00:5e:00:00:01 <-> 02:00:5e:00:00:01",
       7,
       "420 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:02",
       7,
       "420 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:02",
       2,
       "816 B"
      ],
      [
       "01:00:0c:cc:cc:cc <-> 02:00:5e:00:00:01",
       2,
       "816 B"
      ],
      [
       "02:00:5e:00:00:02 <-> 02:00:5e:00:00:01",
       1,
       "60 B"
      ],
      [
       "02:00:5e:00:00:02 <-> ff:ff:ff:ff:ff:ff",
       1,
       "60 B"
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
      "kind": "OSPF Hello (area 0.0.0.2)",
      "t": 0.653,
      "clock": "T+0.653s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 2,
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
          "text": "Identification: 0x0085 (133)",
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
          "text": "Header Checksum: 0xa4f7 [validation disabled]",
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
            "text": "Source OSPF Router: 198.18.1.4",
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
            "text": "Checksum: 0xb190 [correct]",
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
            "text": "Designated Router: 198.18.0.4",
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
     },
     {
      "n": 2,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 1.506,
      "clock": "T+1.506s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 3,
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
          "text": "Total Length: 96",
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
          "text": "Header Checksum: 0xa510 [validation disabled]",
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
            "text": "Checksum: 0xb79a [correct]",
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
            "text": "Designated Router: 198.18.0.1",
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
     },
     {
      "n": 3,
      "kind": "OSPF Hello (area 0.0.0.1)",
      "t": 9.6,
      "clock": "T+9.600s",
      "from": "R4",
      "to": "224.0.0.5",
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "frame": 7,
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
          "text": "Identification: 0x0096 (150)",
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
          "text": "Header Checksum: 0xa4e6 [validation disabled]",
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
     },
     {
      "n": 4,
      "kind": "OSPF DB Description (I/M/MS: start)",
      "t": 10.746,
      "clock": "T+10.746s",
      "from": "R4",
      "to": "R1",
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "frame": 12,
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
          "text": "Identification: 0x0098 (152)",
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
          "text": "Header Checksum: 0x5209 [validation disabled]",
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
            "text": "Checksum: 0x7ac6 [correct]",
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
            "text": "DD Sequence: 9003",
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
      "n": 5,
      "kind": "OSPF DB Description (summary)",
      "t": 10.748,
      "clock": "T+10.748s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 15,
      "link": "",
      "len": 138,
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
          "text": "Total Length: 124",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0074 (116)",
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
          "text": "Header Checksum: 0x51f1 [validation disabled]",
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
            "text": "Message Type: DB Description (2)",
            "pos": 35,
            "size": 1
           },
           {
            "name": "ospf.packet_length",
            "text": "Packet Length: 92",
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
            "text": "Checksum: 0x597a [correct]",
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
          "size": 68,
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
            "text": "DD Sequence: 9003",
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
            "text": ".000 0001 0110 1001 = LS Age (seconds): 361",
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
            "text": "Sequence Number: 0x80000002",
            "pos": 78,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x0be0",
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
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 86,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 1001 0001 = LS Age (seconds): 401",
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
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 89,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.2.1",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
            "pos": 94,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 98,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x47ec",
            "pos": 102,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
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
            "text": ".000 0001 1001 0001 = LS Age (seconds): 401",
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
            "text": "Link State ID: 198.18.3.0",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.2.1",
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
            "text": "Checksum: 0xc850",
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
          "text": "OSPF LLS Data Block",
          "pos": 126,
          "size": 12,
          "children": [
           {
            "name": "ospf.lls.checksum",
            "text": "Checksum: 0xfff6",
            "pos": 126,
            "size": 2
           },
           {
            "name": "ospf.lls.data_length",
            "text": "LLS Data Length: 12 bytes",
            "pos": 128,
            "size": 2
           },
           {
            "name": "",
            "text": "Extended options TLV",
            "pos": 130,
            "size": 8,
            "children": [
             {
              "name": "ospf.tlv_type",
              "text": "TLV Type: 1",
              "pos": 130,
              "size": 2
             },
             {
              "name": "ospf.tlv_length",
              "text": "TLV Length: 4",
              "pos": 132,
              "size": 2
             },
             {
              "name": "ospf.lls.ext.options",
              "text": "Options: 0x00000001, (LR) LSDB Resynchronization",
              "pos": 134,
              "size": 4,
              "children": [
               {
                "name": "ospf.lls.ext.options.rs",
                "text": ".... .... .... .... .... .... .... ..0. = (RS) Restart Signal: Not set",
                "pos": 134,
                "size": 4
               },
               {
                "name": "ospf.lls.ext.options.lr",
                "text": ".... .... .... .... .... .... .... ...1 = (LR) LSDB Resynchronization: Set",
                "pos": 134,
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
      "kind": "OSPF LS Request",
      "t": 10.749,
      "clock": "T+10.749s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 17,
      "link": "",
      "len": 154,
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
          "text": "Total Length: 140",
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
          "text": "Header Checksum: 0x51e0 [validation disabled]",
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
        "size": 120,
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
            "text": "Packet Length: 120",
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
            "text": "Checksum: 0xe0bd [correct]",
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
            "text": "Link State ID: 198.18.4.3",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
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
            "text": "LS Type: Router-LSA (1)",
            "pos": 70,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.1.4",
            "pos": 74,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.4",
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
            "text": "LS Type: Network-LSA (2)",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.5.3",
            "pos": 86,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 90,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 94,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 94,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.6.2",
            "pos": 98,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 102,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 106,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 106,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.4.3",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 114,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 118,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 118,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.3.0",
            "pos": 122,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 126,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 130,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.7.0",
            "pos": 134,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 138,
            "size": 4
           }
          ]
         },
         {
          "name": "",
          "text": "Link State Request",
          "pos": 142,
          "size": 12,
          "children": [
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 142,
            "size": 4
           },
           {
            "name": "ospf.link_state_id",
            "text": "Link State ID: 198.18.8.0",
            "pos": 146,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 150,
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
      "n": 7,
      "kind": "OSPF DB Description (empty)",
      "t": 10.749,
      "clock": "T+10.749s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 18,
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
          "text": "Identification: 0x0076 (118)",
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
          "text": "Header Checksum: 0x522b [validation disabled]",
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
            "text": "Checksum: 0x80d2 [correct]",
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
            "text": "DD Sequence: 9004",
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
      "n": 8,
      "kind": "OSPF LS Update (Network LSA)",
      "t": 10.75,
      "clock": "T+10.750s",
      "from": "R4",
      "to": "R1",
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "frame": 19,
      "link": "",
      "len": 378,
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
          "text": "Total Length: 364",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x009b (155)",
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
          "text": "Header Checksum: 0x50da [validation disabled]",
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
        "size": 344,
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
            "text": "Packet Length: 344",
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
            "text": "Checksum: 0x01b8 [correct]",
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
          "size": 320,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 8",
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
              "text": ".000 0000 0100 0111 = LS Age (seconds): 71",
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
              "text": "Link State ID: 198.18.4.3",
              "pos": 66,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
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
              "text": "Checksum: 0x8c20",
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
              "text": "Type: Transit  ID: 198.18.5.3       Data: 198.18.5.3       Metric: 10",
              "pos": 86,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.5.3 - IP address of Designated Router",
                "pos": 86,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.5.3",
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
           },
           {
            "name": "",
            "text": "LSA-type 1 (Router-LSA), len 108",
            "pos": 98,
            "size": 108,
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
              "text": "LS Type: Router-LSA (1)",
              "pos": 101,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.1.4",
              "pos": 102,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.1.4",
              "pos": 106,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x8000000f",
              "pos": 110,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xfaf5",
              "pos": 114,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 108",
              "pos": 116,
              "size": 2
             },
             {
              "name": "ospf.v2.router.lsa.flags",
              "text": "Flags: 0x00",
              "pos": 118,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.router.lsa.flags.h",
                "text": "0... .... = (H) Host: No",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.s",
                "text": "..0. .... = (S) Shortcut-capable ABR: No",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.n",
                "text": "...0 .... = (N) NSSA translation: No",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.w",
                "text": ".... 0... = (W) Wild-card multicast receiver: No",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.v",
                "text": ".... .0.. = (V) Virtual link endpoint: No",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.e",
                "text": ".... ..0. = (E) AS boundary router: No",
                "pos": 118,
                "size": 1
               },
               {
                "name": "ospf.v2.router.lsa.flags.b",
                "text": ".... ...0 = (B) Area border router: No",
                "pos": 118,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa.number_of_links",
              "text": "Number of Links: 7",
              "pos": 120,
              "size": 2
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.1.4         Data: 255.255.255.255 Metric: 1",
              "pos": 122,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.1.4 - IP network/subnet number",
                "pos": 122,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.255",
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
              "text": "Type: Stub     ID: 198.18.9.0      Data: 255.255.255.0   Metric: 1",
              "pos": 134,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.9.0 - IP network/subnet number",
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
              "text": "Type: Stub     ID: 198.18.10.0      Data: 255.255.255.0   Metric: 1",
              "pos": 146,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.10.0 - IP network/subnet number",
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
                "text": "0 Metric: 1",
                "pos": 156,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.11.0      Data: 255.255.255.0   Metric: 1",
              "pos": 158,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.11.0 - IP network/subnet number",
                "pos": 158,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 162,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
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
                "text": "0 Metric: 1",
                "pos": 168,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.12.0      Data: 255.255.255.0   Metric: 1",
              "pos": 170,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.12.0 - IP network/subnet number",
                "pos": 170,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 174,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 178,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 179,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 1",
                "pos": 180,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Stub     ID: 198.18.0.0       Data: 255.255.255.0   Metric: 10",
              "pos": 182,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.0.0 - IP network/subnet number",
                "pos": 182,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 255.255.255.0",
                "pos": 186,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 3 - Connection to a stub network",
                "pos": 190,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 191,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 10",
                "pos": 192,
                "size": 2
               }
              ]
             },
             {
              "name": "",
              "text": "Type: Transit  ID: 198.18.5.3       Data: 198.18.5.4       Metric: 10",
              "pos": 194,
              "size": 12,
              "children": [
               {
                "name": "ospf.lsa.router.linkid",
                "text": "Link ID: 198.18.5.3 - IP address of Designated Router",
                "pos": 194,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linkdata",
                "text": "Link Data: 198.18.5.4",
                "pos": 198,
                "size": 4
               },
               {
                "name": "ospf.lsa.router.linktype",
                "text": "Link Type: 2 - Connection to a transit network",
                "pos": 202,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.nummetrics",
                "text": "Number of Metrics: 0 - TOS",
                "pos": 203,
                "size": 1
               },
               {
                "name": "ospf.lsa.router.metric0",
                "text": "0 Metric: 10",
                "pos": 204,
                "size": 2
               }
              ]
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 2 (Network-LSA), len 32",
            "pos": 206,
            "size": 32,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0000 0100 0111 = LS Age (seconds): 71",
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
              "text": "LS Type: Network-LSA (2)",
              "pos": 209,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.5.3",
              "pos": 210,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
              "pos": 214,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000003",
              "pos": 218,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x5888",
              "pos": 222,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 32",
              "pos": 224,
              "size": 2
             },
             {
              "name": "ospf.lsa.network.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 226,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.4.3",
              "pos": 230,
              "size": 4
             },
             {
              "name": "ospf.lsa.network.attchrtr",
              "text": "Attached Router: 198.18.1.4",
              "pos": 234,
              "size": 4
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 238,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 0110 0001 = LS Age (seconds): 353",
              "pos": 238,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 238,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 240,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 240,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 240,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 241,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.6.2",
              "pos": 242,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
              "pos": 246,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000001",
              "pos": 250,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x41dc",
              "pos": 254,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 256,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.255",
              "pos": 258,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 262,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 11",
              "pos": 263,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 266,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 1000 1010 = LS Age (seconds): 394",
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
              "text": "Link State ID: 198.18.4.3",
              "pos": 270,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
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
              "text": "Checksum: 0xae75",
              "pos": 282,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 284,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.255",
              "pos": 286,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 290,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 1",
              "pos": 291,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 294,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 0110 0001 = LS Age (seconds): 353",
              "pos": 294,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 294,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 296,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 296,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 296,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 297,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.3.0",
              "pos": 298,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
              "pos": 302,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000001",
              "pos": 306,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0xf016",
              "pos": 310,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 312,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 314,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 318,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 20",
              "pos": 319,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 322,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 1000 1001 = LS Age (seconds): 393",
              "pos": 322,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 322,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 324,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 324,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 324,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 325,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.7.0",
              "pos": 326,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
              "pos": 330,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000001",
              "pos": 334,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x13f2",
              "pos": 338,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 340,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 342,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 346,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 10",
              "pos": 347,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 350,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 0110 0001 = LS Age (seconds): 353",
              "pos": 350,
              "size": 2
             },
             {
              "name": "ospf.lsa.donotage",
              "text": "0... .... .... .... = Do Not Age Flag: 0",
              "pos": 350,
              "size": 2
             },
             {
              "name": "ospf.v2.options",
              "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
              "pos": 352,
              "size": 1,
              "children": [
               {
                "name": "ospf.v2.options.dn",
                "text": "0... .... = DN: Not set",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.o",
                "text": ".0.. .... = (O) Opaque: Not set",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.dc",
                "text": "..1. .... = (DC) Demand Circuits: Supported",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.l",
                "text": "...0 .... = (L) LLS Data block: Not Present",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.n",
                "text": ".... 0... = (N) NSSA: Not supported",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mc",
                "text": ".... .0.. = (MC) Multicast: Not capable",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.e",
                "text": ".... ..1. = (E) External Routing: Capable",
                "pos": 352,
                "size": 1
               },
               {
                "name": "ospf.v2.options.mt",
                "text": ".... ...0 = (MT) Multi-Topology Routing: No",
                "pos": 352,
                "size": 1
               }
              ]
             },
             {
              "name": "ospf.lsa",
              "text": "LS Type: Summary-LSA (IP network) (3)",
              "pos": 353,
              "size": 1
             },
             {
              "name": "ospf.lsa.id",
              "text": "Link State ID: 198.18.8.0",
              "pos": 354,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.4.3",
              "pos": 358,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000001",
              "pos": 362,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x2d28",
              "pos": 366,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 368,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 370,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 374,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 11",
              "pos": 375,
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
      "n": 9,
      "kind": "OSPF LS Update (Type 3 summary)",
      "t": 10.751,
      "clock": "T+10.751s",
      "from": "R1",
      "to": "R4",
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "frame": 21,
      "link": "",
      "len": 154,
      "summary": "Carries Type 3 summary LSAs: an ABR telling one area about the prefixes of another (prefix, mask, cost, no topology).",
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
          "text": "Total Length: 140",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0077 (119)",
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
          "text": "Header Checksum: 0x51de [validation disabled]",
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
        "size": 120,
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
            "text": "Packet Length: 120",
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
            "text": "Checksum: 0x9f47 [correct]",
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
          "size": 96,
          "children": [
           {
            "name": "ospf.ls.number_of_lsas",
            "text": "Number of LSAs: 3",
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
              "text": ".000 0001 0110 1010 = LS Age (seconds): 362",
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
              "text": "Link State ID: 198.18.2.1",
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
              "text": "Checksum: 0x0be0",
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
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 98,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 1001 0010 = LS Age (seconds): 402",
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
              "text": "Link State ID: 198.18.2.1",
              "pos": 102,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.1",
              "pos": 106,
              "size": 4
             },
             {
              "name": "ospf.lsa.seqnum",
              "text": "Sequence Number: 0x80000001",
              "pos": 110,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x47ec",
              "pos": 114,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 116,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.255",
              "pos": 118,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 122,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 1",
              "pos": 123,
              "size": 3
             }
            ]
           },
           {
            "name": "",
            "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
            "pos": 126,
            "size": 28,
            "children": [
             {
              "name": "ospf.lsa.age",
              "text": ".000 0001 1001 0010 = LS Age (seconds): 402",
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
              "text": "Link State ID: 198.18.3.0",
              "pos": 130,
              "size": 4
             },
             {
              "name": "ospf.advrouter",
              "text": "Advertising Router: 198.18.2.1",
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
              "text": "Checksum: 0xc850",
              "pos": 142,
              "size": 2
             },
             {
              "name": "ospf.lsa.length",
              "text": "Length: 28",
              "pos": 144,
              "size": 2
             },
             {
              "name": "ospf.lsa.asbr.netmask",
              "text": "Netmask: 255.255.255.0",
              "pos": 146,
              "size": 4
             },
             {
              "name": "ospf.lsa.tos",
              "text": "TOS: 0",
              "pos": 150,
              "size": 1
             },
             {
              "name": "ospf.metric",
              "text": "Metric: 10",
              "pos": 151,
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
      "t": 10.8,
      "clock": "T+10.800s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 23,
      "link": "",
      "len": 98,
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
          "text": "Total Length: 84",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x0079 (121)",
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
          "text": "Header Checksum: 0xa512 [validation disabled]",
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
            "text": "Checksum: 0x555d [correct]",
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
              "text": "Link State ID: 198.18.2.1",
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
              "text": "Sequence Number: 0x80000003",
              "pos": 74,
              "size": 4
             },
             {
              "name": "ospf.lsa.chksum",
              "text": "Checksum: 0x971f",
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
      "n": 11,
      "kind": "OSPF LS Acknowledge",
      "t": 13.251,
      "clock": "T+13.251s",
      "from": "R1",
      "to": "224.0.0.5",
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "frame": 25,
      "link": "",
      "len": 238,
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
          "text": "Total Length: 224",
          "pos": 16,
          "size": 2,
          "note": "Total IP packet length (header + payload)."
         },
         {
          "name": "ip.id",
          "text": "Identification: 0x007c (124)",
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
          "text": "Header Checksum: 0xa483 [validation disabled]",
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
        "size": 204,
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
            "text": "Packet Length: 204",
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
            "text": "Checksum: 0x717b [correct]",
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
            "text": ".000 0000 0100 0111 = LS Age (seconds): 71",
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
            "text": "Link State ID: 198.18.4.3",
            "pos": 62,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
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
            "text": "Checksum: 0x8c20",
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
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 108",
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
            "text": "LS Type: Router-LSA (1)",
            "pos": 81,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.1.4",
            "pos": 82,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.4",
            "pos": 86,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x8000000f",
            "pos": 90,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xfaf5",
            "pos": 94,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 108",
            "pos": 96,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 2 (Network-LSA), len 32",
          "pos": 98,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0100 0111 = LS Age (seconds): 71",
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
            "text": "LS Type: Network-LSA (2)",
            "pos": 101,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.5.3",
            "pos": 102,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 106,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000003",
            "pos": 110,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x5888",
            "pos": 114,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 32",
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
            "text": ".000 0001 0110 0001 = LS Age (seconds): 353",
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
            "text": "Link State ID: 198.18.6.2",
            "pos": 122,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 126,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 130,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x41dc",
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
            "text": ".000 0001 1000 1010 = LS Age (seconds): 394",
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
            "text": "Link State ID: 198.18.4.3",
            "pos": 142,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 146,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 150,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xae75",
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
            "text": ".000 0001 0110 0001 = LS Age (seconds): 353",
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
            "text": "Link State ID: 198.18.3.0",
            "pos": 162,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 166,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 170,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xf016",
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
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 178,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 1000 1001 = LS Age (seconds): 393",
            "pos": 178,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 178,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 180,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 180,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 180,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 181,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.7.0",
            "pos": 182,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 186,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 190,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x13f2",
            "pos": 194,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 196,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 3 (Summary-LSA (IP network)), len 28",
          "pos": 198,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0001 0110 0001 = LS Age (seconds): 353",
            "pos": 198,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 198,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 200,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 200,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 200,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Summary-LSA (IP network) (3)",
            "pos": 201,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.8.0",
            "pos": 202,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.4.3",
            "pos": 206,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000001",
            "pos": 210,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0x2d28",
            "pos": 214,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 28",
            "pos": 216,
            "size": 2
           }
          ]
         },
         {
          "name": "",
          "text": "LSA-type 1 (Router-LSA), len 108",
          "pos": 218,
          "size": 20,
          "children": [
           {
            "name": "ospf.lsa.age",
            "text": ".000 0000 0000 0001 = LS Age (seconds): 1",
            "pos": 218,
            "size": 2
           },
           {
            "name": "ospf.lsa.donotage",
            "text": "0... .... .... .... = Do Not Age Flag: 0",
            "pos": 218,
            "size": 2
           },
           {
            "name": "ospf.v2.options",
            "text": "Options: 0x22, (DC) Demand Circuits, (E) External Routing",
            "pos": 220,
            "size": 1,
            "children": [
             {
              "name": "ospf.v2.options.dn",
              "text": "0... .... = DN: Not set",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.o",
              "text": ".0.. .... = (O) Opaque: Not set",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.dc",
              "text": "..1. .... = (DC) Demand Circuits: Supported",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.l",
              "text": "...0 .... = (L) LLS Data block: Not Present",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.n",
              "text": ".... 0... = (N) NSSA: Not supported",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mc",
              "text": ".... .0.. = (MC) Multicast: Not capable",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.e",
              "text": ".... ..1. = (E) External Routing: Capable",
              "pos": 220,
              "size": 1
             },
             {
              "name": "ospf.v2.options.mt",
              "text": ".... ...0 = (MT) Multi-Topology Routing: No",
              "pos": 220,
              "size": 1
             }
            ]
           },
           {
            "name": "ospf.lsa",
            "text": "LS Type: Router-LSA (1)",
            "pos": 221,
            "size": 1
           },
           {
            "name": "ospf.lsa.id",
            "text": "Link State ID: 198.18.1.4",
            "pos": 222,
            "size": 4
           },
           {
            "name": "ospf.advrouter",
            "text": "Advertising Router: 198.18.1.4",
            "pos": 226,
            "size": 4
           },
           {
            "name": "ospf.lsa.seqnum",
            "text": "Sequence Number: 0x80000010",
            "pos": 230,
            "size": 4
           },
           {
            "name": "ospf.lsa.chksum",
            "text": "Checksum: 0xa216",
            "pos": 234,
            "size": 2
           },
           {
            "name": "ospf.lsa.length",
            "text": "Length: 108",
            "pos": 236,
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
       "T+0.653s",
       "OSPF Hello (area 0.0.0.2)",
       "R4 -> 224.0.0.5",
       110,
       2
      ],
      [
       2,
       "T+1.506s",
       "OSPF Hello (area 0.0.0.1)",
       "R1 -> 224.0.0.5",
       110,
       3
      ],
      [
       3,
       "T+9.600s",
       "OSPF Hello (area 0.0.0.1)",
       "R4 -> 224.0.0.5",
       110,
       7
      ],
      [
       4,
       "T+10.746s",
       "OSPF DB Description (I/M/MS: start)",
       "R4 -> R1",
       78,
       12
      ],
      [
       5,
       "T+10.748s",
       "OSPF DB Description (summary)",
       "R1 -> R4",
       138,
       15
      ],
      [
       6,
       "T+10.749s",
       "OSPF LS Request",
       "R1 -> R4",
       154,
       17
      ],
      [
       7,
       "T+10.749s",
       "OSPF DB Description (empty)",
       "R1 -> R4",
       78,
       18
      ],
      [
       8,
       "T+10.750s",
       "OSPF LS Update (Network LSA)",
       "R4 -> R1",
       378,
       19
      ],
      [
       9,
       "T+10.751s",
       "OSPF LS Update (Type 3 summary)",
       "R1 -> R4",
       154,
       21
      ],
      [
       10,
       "T+10.800s",
       "OSPF LS Update",
       "R1 -> 224.0.0.5",
       98,
       23
      ],
      [
       11,
       "T+13.251s",
       "OSPF LS Acknowledge",
       "R1 -> 224.0.0.5",
       238,
       25
      ]
     ]
    }
   ]
  },
  "ospf": {
   "summary": "2 router(s) on this wire, 33 OSPF packet(s): 17 Hello, 6 LS Update, 5 DB Description, 3 LS Acknowledge, 2 LS Request.",
   "data": {
    "names": {
     "198.18.1.4": "R4 (198.18.1.4)",
     "198.18.2.1": "R1 (198.18.2.1)"
    },
    "messages": [
     {
      "no": 2,
      "epoch": 1795996800.6529,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 1,
      "type": "Hello",
      "rid": "198.18.1.4",
      "area": "0.0.0.2",
      "plen": "44",
      "mask": "255.255.255.0",
      "hello": "10",
      "dead": "40",
      "prio": "1",
      "dr": "198.18.0.4",
      "bdr": "0.0.0.0",
      "nbrs": [],
      "lsas": [],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 0.6529
     },
     {
      "no": 3,
      "epoch": 1795996801.5062,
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
      "t": 1.5062
     },
     {
      "no": 7,
      "epoch": 1795996809.5996,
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
      "t": 9.5996
     },
     {
      "no": 11,
      "epoch": 1795996810.7453,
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
      "t": 10.7453
     },
     {
      "no": 12,
      "epoch": 1795996810.7463,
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
      "ddseq": "9003",
      "i": true,
      "m": true,
      "ms": true,
      "t": 10.7463
     },
     {
      "no": 13,
      "epoch": 1795996810.7465,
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
      "t": 10.7465
     },
     {
      "no": 14,
      "epoch": 1795996810.7474,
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
      "ddseq": "7310",
      "i": true,
      "m": true,
      "ms": true,
      "t": 10.7474
     },
     {
      "no": 15,
      "epoch": 1795996810.7476,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.2.1",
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
        "age": 361,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "36"
       },
       {
        "age": 401,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 401,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9003",
      "i": false,
      "m": true,
      "ms": false,
      "t": 10.7476
     },
     {
      "no": 16,
      "epoch": 1795996810.7482,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 2,
      "type": "DB Description",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "192",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 70,
        "type": 1,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000007",
        "len": "36"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000000f",
        "len": "108"
       },
       {
        "age": 70,
        "type": 2,
        "id": "198.18.5.3",
        "adv": "198.18.4.3",
        "seq": "0x80000003",
        "len": "32"
       },
       {
        "age": 352,
        "type": 3,
        "id": "198.18.6.2",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 393,
        "type": 3,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 352,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 392,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 352,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": "1500",
      "ddseq": "9004",
      "i": false,
      "m": false,
      "ms": true,
      "t": 10.7482
     },
     {
      "no": 17,
      "epoch": 1795996810.7491,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "120",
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
        "id": "198.18.4.3",
        "adv": "198.18.4.3"
       },
       {
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4"
       },
       {
        "type": 2,
        "id": "198.18.5.3",
        "adv": "198.18.4.3"
       },
       {
        "type": 3,
        "id": "198.18.6.2",
        "adv": "198.18.4.3"
       },
       {
        "type": 3,
        "id": "198.18.4.3",
        "adv": "198.18.4.3"
       },
       {
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.3"
       },
       {
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.3"
       },
       {
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.4.3"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 10.7491
     },
     {
      "no": 18,
      "epoch": 1795996810.7493,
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
      "ddseq": "9004",
      "i": false,
      "m": false,
      "ms": false,
      "t": 10.7493
     },
     {
      "no": 19,
      "epoch": 1795996810.7499,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.1.4",
      "area": "0.0.0.1",
      "plen": "344",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 71,
        "type": 1,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000007",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.5.3",
          "data": "198.18.5.3",
          "metric": "10"
         }
        ]
       },
       {
        "age": 2,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000000f",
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
          "type": "stub",
          "id": "198.18.12.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         },
         {
          "type": "transit",
          "id": "198.18.5.3",
          "data": "198.18.5.4",
          "metric": "10"
         }
        ]
       },
       {
        "age": 71,
        "type": 2,
        "id": "198.18.5.3",
        "adv": "198.18.4.3",
        "seq": "0x80000003",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "age": 353,
        "type": 3,
        "id": "198.18.6.2",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "11"
       },
       {
        "age": 394,
        "type": 3,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "age": 353,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "20"
       },
       {
        "age": 393,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       },
       {
        "age": 353,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "11"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 10.7499
     },
     {
      "no": 20,
      "epoch": 1795996810.75,
      "src": "198.18.0.4",
      "dst": "198.18.0.1",
      "type_n": 3,
      "type": "LS Request",
      "rid": "198.18.1.4",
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
        "id": "198.18.2.1",
        "adv": "198.18.2.1"
       },
       {
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1"
       },
       {
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.2.1"
       }
      ],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 10.75
     },
     {
      "no": 21,
      "epoch": 1795996810.7514,
      "src": "198.18.0.1",
      "dst": "198.18.0.4",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.1",
      "area": "0.0.0.1",
      "plen": "120",
      "mask": null,
      "hello": null,
      "dead": null,
      "prio": null,
      "dr": null,
      "bdr": null,
      "nbrs": null,
      "lsas": [
       {
        "age": 362,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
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
        "age": 402,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "age": 402,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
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
      "t": 10.7514
     },
     {
      "no": 22,
      "epoch": 1795996810.7527,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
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
      "lsas": [
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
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
      "t": 10.7527
     },
     {
      "no": 23,
      "epoch": 1795996810.7997,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 4,
      "type": "LS Update",
      "rid": "198.18.2.1",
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
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000003",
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
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 10.7997
     },
     {
      "no": 24,
      "epoch": 1795996810.8003,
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
        "seq": "0x80000010",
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
          "type": "stub",
          "id": "198.18.12.0",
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
          "id": "198.18.5.3",
          "data": "198.18.5.4",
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
      "t": 10.8003
     },
     {
      "no": 25,
      "epoch": 1795996813.2511,
      "src": "198.18.0.1",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.2.1",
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
        "age": 71,
        "type": 1,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000007",
        "len": "36"
       },
       {
        "age": 2,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000000f",
        "len": "108"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x80000010",
        "len": "108"
       },
       {
        "age": 71,
        "type": 2,
        "id": "198.18.5.3",
        "adv": "198.18.4.3",
        "seq": "0x80000003",
        "len": "32"
       },
       {
        "age": 353,
        "type": 3,
        "id": "198.18.6.2",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 394,
        "type": 3,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 353,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 393,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 353,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 13.2511
     },
     {
      "no": 26,
      "epoch": 1795996813.2527,
      "src": "198.18.0.4",
      "dst": "224.0.0.5",
      "type_n": 5,
      "type": "LS Acknowledge",
      "rid": "198.18.1.4",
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
        "age": 362,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
        "len": "36"
       },
       {
        "age": 1,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000003",
        "len": "36"
       },
       {
        "age": 402,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 402,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28"
       },
       {
        "age": 1,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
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
      "t": 13.2527
     },
     {
      "no": 28,
      "epoch": 1795996819.0625,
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
      "t": 19.0625
     },
     {
      "no": 30,
      "epoch": 1795996820.1886,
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
      "t": 20.1886
     },
     {
      "no": 31,
      "epoch": 1795996820.2421,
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
        "seq": "0x80000011",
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
          "type": "stub",
          "id": "198.18.12.0",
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
          "id": "198.18.5.3",
          "data": "198.18.5.4",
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
      "t": 20.2421
     },
     {
      "no": 32,
      "epoch": 1795996822.7433,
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
        "seq": "0x80000011",
        "len": "108"
       }
      ],
      "reqs": [],
      "mtu": null,
      "ddseq": null,
      "i": null,
      "m": null,
      "ms": null,
      "t": 22.7433
     },
     {
      "no": 34,
      "epoch": 1795996828.5953,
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
      "t": 28.5953
     },
     {
      "no": 36,
      "epoch": 1795996830.0101,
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
      "t": 30.0101
     },
     {
      "no": 38,
      "epoch": 1795996838.335,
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
      "t": 38.335
     },
     {
      "no": 39,
      "epoch": 1795996839.5822,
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
      "t": 39.5822
     },
     {
      "no": 42,
      "epoch": 1795996848.1264,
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
      "t": 48.1264
     },
     {
      "no": 43,
      "epoch": 1795996849.0286,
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
      "t": 49.0286
     },
     {
      "no": 47,
      "epoch": 1795996858.0493,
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
      "t": 58.0493
     },
     {
      "no": 48,
      "epoch": 1795996858.209,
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
      "t": 58.209
     },
     {
      "no": 52,
      "epoch": 1795996867.2917,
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
      "t": 67.2917
     },
     {
      "no": 53,
      "epoch": 1795996867.6429,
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
      "t": 67.6429
     }
    ],
    "routers": [
     {
      "rid": "198.18.1.4",
      "name": "R4 (198.18.1.4)",
      "ip": "198.18.0.4",
      "n": 9,
      "cadence": 9.5632,
      "segments": [
       {
        "first": 0.6529,
        "last": 0.6529,
        "n": 1,
        "no": 2,
        "area": "0.0.0.2",
        "mask": "255.255.255.0",
        "hello": "10",
        "dead": "40",
        "prio": "1",
        "dr": "198.18.0.4",
        "bdr": "0.0.0.0",
        "nbrs": []
       },
       {
        "first": 9.5996,
        "last": 9.5996,
        "n": 1,
        "no": 7,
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
        "first": 10.7465,
        "last": 67.6429,
        "n": 7,
        "no": 13,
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
       0.6529,
       9.5996,
       10.7465,
       19.0625,
       28.5953,
       38.335,
       48.1264,
       58.0493,
       67.6429
      ]
     },
     {
      "rid": "198.18.2.1",
      "name": "R1 (198.18.2.1)",
      "ip": "198.18.0.1",
      "n": 8,
      "cadence": 9.4433,
      "segments": [
       {
        "first": 1.5062,
        "last": 67.2917,
        "n": 8,
        "no": 3,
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
       1.5062,
       10.7453,
       20.1886,
       30.0101,
       39.5822,
       49.0286,
       58.209,
       67.2917
      ]
     }
    ],
    "builds": [
     {
      "start": 10.7463,
      "end": 10.8003,
      "counts": {
       "DB Description": 5,
       "LS Update": 5,
       "LS Request": 2
      },
      "frames": [
       12,
       14,
       15,
       16,
       17,
       18,
       19,
       20,
       21,
       22,
       23,
       24
      ],
      "master": "198.18.1.4",
      "slave": "198.18.2.1",
      "ddseq": "9003",
      "mtu": [
       "1500"
      ],
      "first_dbd": 10.7463,
      "init_from": [
       "198.18.1.4",
       "198.18.2.1"
      ],
      "lsas": [
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 71,
        "type": 1,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000007",
        "len": "36",
        "links": [
         {
          "type": "transit",
          "id": "198.18.5.3",
          "data": "198.18.5.3",
          "metric": "10"
         }
        ]
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 2,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x8000000f",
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
          "type": "stub",
          "id": "198.18.12.0",
          "data": "255.255.255.0",
          "metric": "1"
         },
         {
          "type": "stub",
          "id": "198.18.0.0",
          "data": "255.255.255.0",
          "metric": "10"
         },
         {
          "type": "transit",
          "id": "198.18.5.3",
          "data": "198.18.5.4",
          "metric": "10"
         }
        ]
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 71,
        "type": 2,
        "id": "198.18.5.3",
        "adv": "198.18.4.3",
        "seq": "0x80000003",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 353,
        "type": 3,
        "id": "198.18.6.2",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "11"
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 394,
        "type": 3,
        "id": "198.18.4.3",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 353,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "20"
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 393,
        "type": 3,
        "id": "198.18.7.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       },
       {
        "t": 10.7499,
        "from": "198.18.1.4",
        "no": 19,
        "age": 353,
        "type": 3,
        "id": "198.18.8.0",
        "adv": "198.18.4.3",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "11"
       },
       {
        "t": 10.7514,
        "from": "198.18.2.1",
        "no": 21,
        "age": 362,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000002",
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
        "t": 10.7514,
        "from": "198.18.2.1",
        "no": 21,
        "age": 402,
        "type": 3,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.255",
        "metric": "1"
       },
       {
        "t": 10.7514,
        "from": "198.18.2.1",
        "no": 21,
        "age": 402,
        "type": 3,
        "id": "198.18.3.0",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "28",
        "mask": "255.255.255.0",
        "metric": "10"
       },
       {
        "t": 10.7527,
        "from": "198.18.2.1",
        "no": 22,
        "age": 1,
        "type": 2,
        "id": "198.18.0.1",
        "adv": "198.18.2.1",
        "seq": "0x80000001",
        "len": "32",
        "mask": "255.255.255.0"
       },
       {
        "t": 10.7997,
        "from": "198.18.2.1",
        "no": 23,
        "age": 1,
        "type": 1,
        "id": "198.18.2.1",
        "adv": "198.18.2.1",
        "seq": "0x80000003",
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
        "t": 10.8003,
        "from": "198.18.1.4",
        "no": 24,
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x80000010",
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
          "type": "stub",
          "id": "198.18.12.0",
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
          "id": "198.18.5.3",
          "data": "198.18.5.4",
          "metric": "10"
         }
        ]
       }
      ]
     },
     {
      "start": 13.2511,
      "end": 13.2527,
      "counts": {
       "LS Acknowledge": 2
      },
      "frames": [
       25,
       26
      ],
      "lsas": []
     },
     {
      "start": 20.2421,
      "end": 20.2421,
      "counts": {
       "LS Update": 1
      },
      "frames": [
       31
      ],
      "lsas": [
       {
        "t": 20.2421,
        "from": "198.18.1.4",
        "no": 31,
        "age": 1,
        "type": 1,
        "id": "198.18.1.4",
        "adv": "198.18.1.4",
        "seq": "0x80000011",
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
          "type": "stub",
          "id": "198.18.12.0",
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
          "id": "198.18.5.3",
          "data": "198.18.5.4",
          "metric": "10"
         }
        ]
       }
      ]
     },
     {
      "start": 22.7433,
      "end": 22.7433,
      "counts": {
       "LS Acknowledge": 1
      },
      "frames": [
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
       "R4 (198.18.1.4)",
       "T+0.65",
       "T+0.65",
       1,
       "0.0.0.2",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.4 / 0.0.0.0",
       "none"
      ],
      [
       "R4 (198.18.1.4)",
       "T+9.60",
       "T+9.60",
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
       "T+10.75",
       "T+67.64",
       7,
       "0.0.0.1",
       "255.255.255.0",
       "10 / 40 s",
       "1",
       "198.18.0.1 / 198.18.0.4",
       "198.18.2.1"
      ],
      [
       "R1 (198.18.2.1)",
       "T+1.51",
       "T+67.29",
       8,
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
       "T+10.75",
       "R4 (198.18.1.4)",
       "Router 198.18.4.3",
       "198.18.4.3",
       "0x80000007",
       71,
       "newer copy, replaces the old one; links: transit 198.18.5.3",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Router 198.18.1.4",
       "198.18.1.4",
       "0x8000000f",
       2,
       "newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, stub 198.18.12.0, stub 198.18.0.0, transit 198.18.5.3",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Network 198.18.5.3/255.255.255.0",
       "198.18.4.3",
       "0x80000003",
       71,
       "newer copy, replaces the old one",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.6.2/255.255.255.255",
       "198.18.4.3",
       "0x80000001",
       353,
       "brand new (first sequence number)",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.4.3/255.255.255.255",
       "198.18.4.3",
       "0x80000001",
       394,
       "brand new (first sequence number)",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.3.0/255.255.255.0",
       "198.18.4.3",
       "0x80000001",
       353,
       "brand new (first sequence number)",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.7.0/255.255.255.0",
       "198.18.4.3",
       "0x80000001",
       393,
       "brand new (first sequence number)",
       19
      ],
      [
       "T+10.75",
       "R4 (198.18.1.4)",
       "Summary (Type 3) 198.18.8.0/255.255.255.0",
       "198.18.4.3",
       "0x80000001",
       353,
       "brand new (first sequence number)",
       19
      ],
      [
       "T+10.75",
       "R1 (198.18.2.1)",
       "Router 198.18.2.1",
       "198.18.2.1",
       "0x80000002",
       362,
       "newer copy, replaces the old one; links: stub 198.18.0.0",
       21
      ],
      [
       "T+10.75",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.2.1/255.255.255.255",
       "198.18.2.1",
       "0x80000001",
       402,
       "brand new (first sequence number)",
       21
      ],
      [
       "T+10.75",
       "R1 (198.18.2.1)",
       "Summary (Type 3) 198.18.3.0/255.255.255.0",
       "198.18.2.1",
       "0x80000001",
       402,
       "brand new (first sequence number)",
       21
      ],
      [
       "T+10.75",
       "R1 (198.18.2.1)",
       "Network 198.18.0.1/255.255.255.0",
       "198.18.2.1",
       "0x80000001",
       1,
       "brand new (first sequence number)",
       22
      ],
      [
       "T+10.80",
       "R1 (198.18.2.1)",
       "Router 198.18.2.1",
       "198.18.2.1",
       "0x80000003",
       1,
       "newer copy, replaces the old one; links: transit 198.18.0.1",
       23
      ],
      [
       "T+10.80",
       "R4 (198.18.1.4)",
       "Router 198.18.1.4",
       "198.18.1.4",
       "0x80000010",
       1,
       "newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, stub 198.18.12.0, transit 198.18.0.1, transit 198.18.5.3",
       24
      ],
      [
       "T+20.24",
       "R4 (198.18.1.4)",
       "Router 198.18.1.4",
       "198.18.1.4",
       "0x80000011",
       1,
       "newer copy, replaces the old one; links: stub 198.18.1.4, stub 198.18.9.0, stub 198.18.10.0, stub 198.18.11.0, stub 198.18.12.0, transit 198.18.0.1, transit 198.18.5.3",
       31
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
       "T+0.653s",
       "0.65",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.2, DR 198.18.0.4",
       "44",
       2
      ],
      [
       "T+1.506s",
       "1.51",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "44",
       3
      ],
      [
       "T+9.600s",
       "9.60",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 0.0.0.0",
       "44",
       7
      ],
      [
       "T+10.745s",
       "10.75",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       11
      ],
      [
       "T+10.746s",
       "10.75",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "DB Description: DD seq 9003 I M MS",
       "32",
       12
      ],
      [
       "T+10.747s",
       "10.75",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       13
      ],
      [
       "T+10.747s",
       "10.75",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "DB Description: DD seq 7310 I M MS",
       "32",
       14
      ],
      [
       "T+10.748s",
       "10.75",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "DB Description: DD seq 9003 M",
       "92",
       15
      ],
      [
       "T+10.748s",
       "10.75",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "DB Description: DD seq 9004 MS",
       "192",
       16
      ],
      [
       "T+10.749s",
       "10.75",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "LS Request: 8 request(s)",
       "120",
       17
      ],
      [
       "T+10.749s",
       "10.75",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "DB Description: DD seq 9004",
       "32",
       18
      ],
      [
       "T+10.750s",
       "10.75",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "LS Update: 8 LSA(s)",
       "344",
       19
      ],
      [
       "T+10.750s",
       "10.75",
       "R4 (198.18.1.4) -> 198.18.0.1",
       "LS Request: 3 request(s)",
       "60",
       20
      ],
      [
       "T+10.751s",
       "10.75",
       "R1 (198.18.2.1) -> 198.18.0.4",
       "LS Update: 3 LSA(s)",
       "120",
       21
      ],
      [
       "T+10.753s",
       "10.75",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "60",
       22
      ],
      [
       "T+10.800s",
       "10.80",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "64",
       23
      ],
      [
       "T+10.800s",
       "10.80",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "136",
       24
      ],
      [
       "T+13.251s",
       "13.25",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Acknowledge: 9 LSA(s)",
       "204",
       25
      ],
      [
       "T+13.253s",
       "13.25",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Acknowledge: 5 LSA(s)",
       "124",
       26
      ],
      [
       "T+19.062s",
       "19.06",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       28
      ],
      [
       "T+20.189s",
       "20.19",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       30
      ],
      [
       "T+20.242s",
       "20.24",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "LS Update: 1 LSA(s)",
       "136",
       31
      ],
      [
       "T+22.743s",
       "22.74",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "LS Acknowledge: 1 LSA(s)",
       "44",
       32
      ],
      [
       "T+28.595s",
       "28.60",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       34
      ],
      [
       "T+30.010s",
       "30.01",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       36
      ],
      [
       "T+38.335s",
       "38.34",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       38
      ],
      [
       "T+39.582s",
       "39.58",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       39
      ],
      [
       "T+48.126s",
       "48.13",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       42
      ],
      [
       "T+49.029s",
       "49.03",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       43
      ],
      [
       "T+58.049s",
       "58.05",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       47
      ],
      [
       "T+58.209s",
       "58.21",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       48
      ],
      [
       "T+67.292s",
       "67.29",
       "R1 (198.18.2.1) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       52
      ],
      [
       "T+67.643s",
       "67.64",
       "R4 (198.18.1.4) -> 224.0.0.5",
       "Hello: area 0.0.0.1, DR 198.18.0.1",
       "48",
       53
      ]
     ]
    }
   ]
  },
  "link": {
   "summary": "0 link-level event(s). OSPF hello every 0.26 s.",
   "data": {
    "neighbors": [
     {
      "protocol": "CDP",
      "frames": 4,
      "names": [
       "name-01",
       "name-02"
      ]
     }
    ],
    "ospf": {
     "packets": 33,
     "hello_s": 0.26,
     "gaps": 0
    },
    "arp": {
     "requests": 1,
     "replies": 1,
     "unanswered_targets": [],
     "duplicate_ips": []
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
       4,
       "name-01, name-02"
      ]
     ]
    }
   ]
  },
  "flows": {
   "summary": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 337 bps, 65% of bytes.",
   "data": {
    "conversations": 3,
    "services": [
     {
      "server": "224.0.0.5",
      "service": "OSPF",
      "pattern": "Control plane / multicast hellos",
      "flows": 2,
      "clients": 2,
      "bytes": 2818.0,
      "share_pct": 65.2,
      "rate_bps": 336.5281
     },
     {
      "server": "198.18.0.1",
      "service": "OSPF",
      "pattern": "Other IP",
      "flows": 1,
      "clients": 1,
      "bytes": 1504.0,
      "share_pct": 34.8,
      "rate_bps": 12032.0
     }
    ],
    "patterns": {
     "Control plane / multicast hellos": 65.2,
     "Other IP": 34.8
    },
    "rtp": [],
    "headline": "3 conversation(s), mostly control plane / multicast hellos: OSPF to 224.0.0.5, 337 bps, 65% of bytes",
    "points": [
     "Traffic by pattern: control plane / multicast hellos 65%, other IP 35%.",
     "224.0.0.5 OSPF: control plane / multicast hellos, 2 conversation(s), 2.8 KB (65%), 337 bps",
     "198.18.0.1 OSPF: other IP, 1 conversation(s), 1.5 KB (35%), 12 kbps"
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
       "2.8 KB",
       "65.2%",
       "337 bps",
       "2.8 KB / 0 B"
      ],
      [
       "198.18.0.1",
       "OSPF",
       "Other IP",
       1,
       1,
       "1.5 KB",
       "34.8%",
       "12 kbps",
       "902 B / 602 B"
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
       "198.18.0.4:",
       "198.18.0.1",
       "OSPF",
       "Other IP",
       10,
       "1.5 KB",
       "0.0 s",
       "0 bps",
       "ip.addr==198.18.0.4 && ip.addr==198.18.0.1"
      ],
      [
       "198.18.0.1:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       12,
       "1.4 KB",
       "65.8 s",
       "172 bps",
       "ip.addr==198.18.0.1 && ip.addr==224.0.0.5"
      ],
      [
       "198.18.0.4:",
       "224.0.0.5",
       "OSPF",
       "Control plane / multicast hellos",
       11,
       "1.4 KB",
       "67.0 s",
       "167 bps",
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
     "02:00:5e:00:00:02": "R1",
     "02:00:5e:00:00:01": "R4"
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
       "02:00:5e:00:00:02"
      ],
      [
       "-",
       "CDP",
       "R4",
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
  "headline": "Packet breakdown: 11 packets, 10 kinds of message (OSPF)",
  "points": [
   "Area mismatch (T+0.65 to T+9.60): R4 sends 0.0.0.2, R1 sends 0.0.0.1",
   "New Network LSA 198.18.0.1 from R1",
   "Adjacency built at T+10.75: database exchange in 54 ms",
   "Flooding at T+20.24: 1 LSA(s) updated"
  ],
  "cause": "",
  "counts": {
   "critical": 1,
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
   "tone": "good"
  },
  {
   "label": "Critical findings",
   "tone": "bad"
  }
 ]
}
```
