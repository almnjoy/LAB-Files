# CASE-010 · The Depot That Went Dark (OSPF multi-area)

**Almnjoy Labs · Westside Depots · teaching pack**: a small two-area OSPF network, broken three ways and fixed, captured on each link while it happened. The point is to see every OSPF message, what it carries and what each staged fault looks like on the wire: a passive interface, an area mismatch, a network type mismatch, an area range and the filter-list trap.

**Wireshark profile:** [download `ALMNJOY-OSPF-profile.zip`](wireshark/ALMNJOY-OSPF-profile.zip) and import it (Edit > Configuration Profiles > Import > from zip file). Columns for OSPF message type, router ID, area, the DR each hello names and the LSA fields (type, ID, age, sequence), colors per message and per LSA type (flushes red, wrong-area hellos orange), and numbered filter buttons that walk the story. Walkthrough in [On your own in Wireshark](#on-your-own-in-wireshark).

## The lab

| | |
|---|---|
| Area 0 | R1, R2, R3. R1-R2 10.0.12.0/24 point-to-point. R2-R3 10.0.23.0/24 broadcast, R2 is DR (priority 200). |
| Area 1 | R4, dual-homed to R3 (10.0.34.0/24) and R1 (10.0.41.0/24). R1 and R3 are the ABRs. |
| Prefixes | R4's depot LANs 172.16.0.0/22 (four /24 loopbacks). R2 Lo1 10.99.99.0/24 is the payment gateway: it must never be visible in area 1. |
| Router IDs | 1.1.1.1 to 4.4.4.4. Hello 10 s, dead 40 s. |
| Staged faults | 1. R4 Et0/0 passive. 2. R4 Et0/1 in area 2. 3. R2 Et0/0 broadcast while R1 Et0/0 is point-to-point. |
| Fixes | R4: no passive, Et0/1 back to area 1. R2 Et0/0: `ip ospf network point-to-point`. R1 and R3: `area 1 range 172.16.0.0 255.255.252.0`, prefix-list NO-PAY, `area 1 filter-list prefix NO-PAY in`. The trap: filter on only one ABR and area 1 still learns 10.99.99.0 through the other. |

## The captures

One capture per link, taken on the CML link itself. Each file is one event; they were taken minutes apart, so every file has its own clock (T+0 = its first packet). The pcap timestamps are shifted so every file starts at midnight UTC: only the T+ times mean anything.

| File | Link | Frames | What it carries |
|---|---|---|---|
| `pcaps/P1-R3-R4-link_adjacency-build.pcap` | R3 Et0/0 - R4 Et0/0, area 1 | 50 | Fault 1 fixed: R4 comes out of passive, full database exchange |
| `pcaps/P2-R1-R4-link_area-mismatch.pcap` | R1 Et0/1 - R4 Et0/1 | 36 | Fault 2 put back: R4's hellos switch to area 2, the adjacency dies on the dead timer |
| `pcaps/P3-R1-R4-link_area-fixed.pcap` | R1 Et0/1 - R4 Et0/1 | 53 | Fault 2 fixed: R4 back in area 1, exchange, R1 becomes DR and originates a Network LSA |
| `pcaps/P4-R1-R2-link_network-type-mismatch.pcap` | R1 Et0/0 - R2 Et0/0, area 0 | 75 | Fault 3 put back: R2 broadcast, R1 point-to-point. The 40 s wait timer, nine DBD retransmits, a Network LSA SPF can't use |
| `pcaps/P5-R1-R2-link_network-type-fixed.pcap` | R1 Et0/0 - R2 Et0/0 | 81 | Fault 3 fixed: the Network LSA is flushed, both Router LSAs say point-to-point |
| `pcaps/P6-R2-R3-link_area-range-summary.pcap` | R2 Et0/1 - R3 Et0/1, area 0 | 30 | `area 1 range` on R1, then R3: the /24 summaries flushed, the /22 in, and an LSA ID with host bits |
| `pcaps/P7-R3-R4-link_filter-list.pcap` | R3 Et0/0 - R4 Et0/0, area 1 | 32 | `filter-list NO-PAY` on R1, then R3: both Type 3s for 10.99.99.0 flushed, 4.27 s apart |
| `pcaps/P8-R1-R4-link_dead-timer.pcap` | R1 Et0/1 - R4 Et0/1 | 78 | Bonus: R4 goes silent for 53.7 s, R1 drops it on the dead timer, the adjacency rebuilds |

**Open P1 first** (a clean adjacency build, every message type), then P4 (the best one), then the rest in order.

`logs/` has the routers' own view: `R1-network-type-shows.txt` and `R2-network-type-shows.txt` (neighbor, interface, database and route shows in the broken and fixed state of P4/P5), `R1-ospf-log.txt` (R1's OSPF syslog, times rewritten as T+ inside the capture each line falls in), and `first-run/` (all four routers' shows from the first run with the faults in).

## What happened (T+ = seconds from the start of that capture)

### P1 · R4 comes out of passive (R3-R4)

| Time | Event | Wireshark filter |
|---|---|---|
| T+4.26 to T+41.07 | Only R3's hellos. R4 Et0/0 is passive: it sends nothing. | `ospf.msg == 1` |
| **T+41.07** | R4's first hello: DR 0.0.0.0, no neighbors yet. | `ospf.msg == 1 && ospf.srcrouter == 4.4.4.4` |
| T+41.074 | R4's first DBD: I, M, MS set, DD sequence 9615. R3's own opening DBD (9866) follows 1 ms later. | `ospf.msg == 2 && ospf.dbd.i == 1` |
| T+41.075 | R3 answers as slave: MS clear, echoing R4's 9615. R4 (4.4.4.4) has the higher router ID, so R4 is master. | `ospf.msg == 2` |
| T+41.078 | LS Requests both ways. R3 asks for Router LSA 4.4.4.4 and Network LSA 10.0.34.3. | `ospf.msg == 3` |
| T+41.079 to T+41.558 | 6 LS Updates: the requested LSAs, then each router's new Router LSA (now with a transit link to 10.0.34.3) and R3's Network LSA 10.0.34.3 seq 0x80000003. The whole exchange is 484 ms. | `ospf.msg == 4` |
| T+43.58 | LS Acknowledges both ways. | `ospf.msg == 5` |

### P2 · R4 moves to area 2 (R1-R4)

| Time | Event | Wireshark filter |
|---|---|---|
| T+0.59 to T+32.50 | Both send hellos in area 0.0.0.1, R1 is DR (10.0.41.1), each lists the other. | `ospf.msg == 1` |
| T+22.02 | A routine refresh: R1 floods Router LSA 1.1.1.1 seq 0x8000000d, R4 acks at T+24.52. | `ospf.msg >= 4` |
| T+32.50 | R4's last hello in area 1. | `ospf.msg == 1 && ospf.srcrouter == 4.4.4.4` |
| **T+42.71** | R4's first hello with **Area ID 0.0.0.2**, DR 0.0.0.0, no active neighbor. Again at T+51.75, T+60.79, T+70.18. R1 drops every one: the area in the header is not the area of the interface it arrived on. | `ospf.area_id == 0.0.0.2` |
| T+67.19 | R1's last hello in the capture still lists 4.4.4.4. R1 has not noticed anything yet. | `ospf.msg == 1 && ospf.srcrouter == 1.1.1.1` |
| T+72.50 | R1 log: `Nbr 4.4.4.4 ... FULL to DOWN, Neighbor Down: Dead timer expired`. Exactly 40.00 s after R4's last area-1 hello. | (router log) |

No `%OSPF-4-ERRRCV` was logged and nothing on the wire answers the wrong-area hellos. The only evidence is the area field itself, and later the dead timer.

### P3 · R4 back in area 1 (R1-R4)

| Time | Event | Wireshark filter |
|---|---|---|
| T+0.65 | R4 still in area 0.0.0.2. | `ospf.area_id == 0.0.0.2` |
| T+9.60 | R4's hello in area 0.0.0.1 again (`ip ospf 1 area 1`). | `ospf.msg == 1 && ospf.srcrouter == 4.4.4.4` |
| T+10.746 | DBDs: R4 opens with 9003, R1 with 7310, R1 becomes slave and echoes 9003. R4 is master. | `ospf.msg == 2` |
| T+10.75 | R4 sends R1 everything it knows about area 1, including R3's Type 3 summaries (2.2.2.2, 3.3.3.3, 10.0.12.0, 10.0.23.0, 10.99.99.0 at this point). R1 sends its own. | `ospf.msg == 4` |
| T+10.75 | **R1 is DR on 10.0.41.0/24 and originates Network LSA 10.0.41.1, seq 0x80000001** (brand new), attached 1.1.1.1 and 4.4.4.4. | `ospf.lsa == 2 && ospf.lsa.id == 10.0.41.1` |
| T+10.80 | Both Router LSAs now carry a transit link to 10.0.41.1 (R4's is 0x80000010). The exchange took 54 ms. | `ospf.msg == 4` |
| T+13.25 | LS Acknowledges. | `ospf.msg == 5` |

### P4 · R2 goes back to broadcast (R1-R2)

| Time | Event | Wireshark filter |
|---|---|---|
| T+0.00 | R1 and R2 hellos, both DR 0.0.0.0. R2 has just changed network type. | `ospf.msg == 1` |
| **T+7.18 to T+45.23** | **R1 sends the same opening DBD (I/M/MS, sequence 1387) 9 times, every 4.8 s.** That is the retransmit interval. R2 is broadcast now, sitting in the 40 s WAITING state before it elects a DR, and holds R1 at 2WAY (R2's own show: `State WAITING`, `1.1.1.1 2WAY/DROTHER`). | `ospf.msg == 2 && ospf.db.dd_sequence == 1387` |
| T+47.176 | Wait over, R2 elects itself DR and opens with sequence 1179. R1 echoes 1179 as slave. R2 is master. | `ospf.msg == 2` |
| **T+47.18** | **R2 originates Network LSA 10.0.12.2, seq 0x80000001**, attached 2.2.2.2 and 1.1.1.1, and Router LSA 2.2.2.2 0x80000010 with a transit link to 10.0.12.2. R1's Router LSA (0x8000000e) still says point-to-point to 2.2.2.2. R1 log: FULL at T+47.18. | `ospf.lsa == 2` |
| T+49.68 | LS Acknowledges. | `ospf.msg == 5` |
| T+55.40 to T+103.42 | R2's hellos name DR 10.0.12.2, BDR 10.0.12.1. R1's never name a DR. | `ospf.hello.designated_router != 0.0.0.0` |

Both sides say FULL. But R1 describes the link as point-to-point to 2.2.2.2 and R2 describes it as a transit network 10.0.12.2. SPF's two-way check fails both ways and the link carries no routes. The shows in `logs/` prove it: R1 loses 2.2.2.2, 3.3.3.3, 10.0.23.0 and `10.99.99.0 Subnet not in table`. R2 loses 1.1.1.1 and reaches 10.0.41.0 the long way via R3 (cost 30). R2 marks R1's Router LSA `Adv Router is not-reachable`. In an earlier attempt R1 also logged `%OSPF-4-NET_TYPE_MISMATCH ... indicating a potential network type mismatch` (`logs/R1-ospf-log.txt`). It did not repeat during P4.

### P5 · R2 back to point-to-point (R1-R2)

| Time | Event | Wireshark filter |
|---|---|---|
| T+6.26 | R2's last hello naming a DR. | `ospf.hello.designated_router != 0.0.0.0` |
| T+10.041 | New adjacency: R2 opens with 7004, R1 with 1181, R1 is slave. 52 ms. R1 log: FULL at T+10.04. | `ospf.msg == 2` |
| **T+10.09** | **R2 flushes Network LSA 10.0.12.2 (age 3600, seq 0x80000002)** and sends Router LSA 2.2.2.2 0x80000011 with a point-to-point link to 1.1.1.1. R1 sends Router LSA 0x8000000f. | `ospf.lsa.age == 3600` |
| T+12.59 | LS Acknowledges. | `ospf.msg == 5` |

### P6 · `area 1 range` on R1, then R3 (R2-R3, area 0)

| Time | Event | Wireshark filter |
|---|---|---|
| T+1.04 | Hellos: R3 priority 1, R2 priority 200. Both name DR 10.0.23.2 (R2). | `ospf.msg == 1` |
| **T+15.84** | R1's summary for the old 172.16.0.0/24 comes back as **Link State ID 172.16.0.255**, mask /24, seq 0x80000001. | `ospf.lsa.id == 172.16.0.255` |
| T+15.89 | Type 3 **172.16.0.0, mask 255.255.252.0** (the /22, seq 0x80000002 replaces the old /24 at that ID). 172.16.1.0, 2.0, 3.0 flushed at age 3600. | `ospf.msg == 4` |
| T+16.04 | 172.16.0.255 flushed too (seq 0x80000002). Only the /22 is left from R1. | `ospf.lsa.age == 3600` |
| T+21.30 to T+21.50 | R3, the other ABR, does the same, 5.46 s after R1. | `ospf.msg == 4 && ip.src == 10.0.23.3` |
| T+18.34, T+23.80 | LS Acknowledges. | `ospf.msg == 5` |

Why 172.16.0.255: two summaries with the same network number (172.16.0.0/24 and 172.16.0.0/22) cannot share one Link State ID. RFC 2328 Appendix E: the router keeps the ID for one and sets the host bits in the other's ID. The prefix is still ID AND mask, so 172.16.0.255/24 is still 172.16.0.0/24. Here it lived 0.2 s.

### P7 · `filter-list NO-PAY` on R1, then R3 (R3-R4, area 1)

| Time | Event | Wireshark filter |
|---|---|---|
| **T+7.56** | R4 floods R1's flush to R3: **Type 3 10.99.99.0, adv 1.1.1.1, age 3600**. R3 acks at T+10.06. | `ospf.lsa.id == 10.99.99.0` |
| **T+11.83** | R3 flushes its own Type 3 for 10.99.99.0 (adv 3.3.3.3). R4 acks at T+14.33. | `ospf.msg == 4 && ip.src == 10.0.34.3` |

For those 4.27 s, R4 still had a path to the payment gateway through R3. With the filter on R1 alone it would have stayed that way: that is the trap.

### P8 (bonus) · R4 goes quiet (R1-R4)

| Time | Event | Wireshark filter |
|---|---|---|
| T+0 to T+37.43 | Hellos both ways in area 1, every 9.4 s. | `ospf.msg == 1` |
| T+35.79 | R4 relays four Type 3s from R3 (age 2); R1 acks at T+38.29. | `ospf.msg >= 4` |
| T+37.43 | R4's last hello. Then 53.70 s with no OSPF from R4 at all: only its CDP and keepalives. | `ospf.msg == 1 && ip.src == 10.0.41.4` |
| T+77.43 | R1 log: `Dead timer expired`. 40.00 s after R4's last hello. | (router log) |
| T+91.14 | R4 is back. Hello, DBD (R4 master, R1 echoes 8047), LSR, LSU: 126 ms. R1 flushes three Type 3s of its own (172.16.0.0, 4.4.4.4, 10.0.34.0, adv 1.1.1.1) and R4 flushes R3's Type 3 for 10.0.41.0 (adv 3.3.3.3). R1 log: FULL at T+91.14. | `ospf.msg >= 2` |

This was the first try at putting fault 2 back. Whatever was typed on R4 stopped OSPF on Et0/1 instead of moving it to area 2 (P2 is the retry). We never saw R4's config for it.

## Packet by packet: what to look at

- **Hello** (44 to 48 bytes of OSPF, plus an LLS block; 110 to 114 bytes on the wire). Header: Source OSPF Router (router ID) and **Area ID**. Body: network mask, hello 10 / dead 40, priority, **DR and BDR** as the sender sees them, and one **Active Neighbor** line per router ID it has heard. Two routers become neighbors only when area, mask, hello/dead and the stub flag match; a router puts you in its Active Neighbor list once it has heard your hello. P2 shows R4's hello at area 0.0.0.2 with no neighbors; P4 shows the DR field that only one side fills in.
- **DB Description** (32 bytes empty, more with LSA headers). Interface MTU (1500 everywhere here), the **I / M / MS** flags and the **DD sequence**. Both routers open with I/M/MS and their own sequence; the higher router ID stays master and the other answers with MS clear, echoing the master's sequence. The rest of the DBDs are pages of LSA headers: the table of contents.
- **LS Request**. One entry per LSA wanted: LS type, Link State ID, advertising router. Only the LSAs the requester was missing or had an older copy of.
- **LS Update**. Full LSAs. Every LSA starts with a 20-byte header: **LS age** (seconds; 3600 = MaxAge = flush), type, **Link State ID**, advertising router, **sequence number** (0x80000001 is the first one ever, every change adds one), checksum, length. Then the body: a Router LSA lists its links (stub, transit, point-to-point), a Network LSA lists the attached routers, a Type 3 summary carries a mask and a metric.
- **LS Acknowledge**. LSA headers only: got it. Without one the sender resends every 5 s.

## On your own in Wireshark

![P1 adjacency build](img/p1-adjacency-build.gif)
![P2 area mismatch](img/p2-area-mismatch.gif)
![P3 area fixed](img/p3-area-fixed.gif)
![P4 network type mismatch](img/p4-network-type-mismatch.gif)
![P5 network type fixed](img/p5-network-type-fixed.gif)
![P6 area range](img/p6-area-range.gif)
![P7 filter-list](img/p7-filter-list.gif)
![P8 dead timer](img/p8-dead-timer.gif)

| | | |
|---|---|---|
| ![](img/wireshark-p1-dbd-start.png) R4's opening DBD: I, M, MS | ![](img/wireshark-p1-dbd-slave.png) R3 answers as slave, echoing 9615 | ![](img/wireshark-p1-ls-request.png) LS Request |
| ![](img/wireshark-p2-area-2-hello.png) Hello in area 0.0.0.2 | ![](img/wireshark-p2-no-neighbor.png) R4 lists no neighbor | ![](img/wireshark-p2-r1-still-lists-r4.png) R1 still lists R4 |
| ![](img/wireshark-p3-area-1-again.png) Back in area 0.0.0.1 | ![](img/wireshark-p3-network-lsa.png) R1's new Network LSA | ![](img/wireshark-p4-dbd-retransmits.png) R1's DBD, sent 9 times |
| ![](img/wireshark-p4-network-lsa.png) R2's Network LSA 10.0.12.2 | ![](img/wireshark-p4-dr-in-hello.png) Only R2 names a DR | ![](img/wireshark-p5-flush-network-lsa.png) Network LSA flushed |
| ![](img/wireshark-p5-router-lsa-ptp.png) Router LSA, point-to-point again | ![](img/wireshark-p6-host-bits.png) ID 172.16.0.255 | ![](img/wireshark-p6-range-22.png) The /22 and the flushes |
| ![](img/wireshark-p7-flush-r1.png) 10.99.99.0 flushed (adv 1.1.1.1) | ![](img/wireshark-p7-flush-r3.png) ...and from R3 | ![](img/wireshark-p8-silence.png) 53.7 s of silence from R4 |

1. Import the profile and switch to **ALMNJOY-OSPF** (bottom-right of the status bar).
2. Open **P1**. Click **4 Exchange**: 13 packets in 484 ms, then the two LS Acks 2 s later. Select the first DBD and look at the DB Description flags and DD Sequence. Then click **1 Hellos** and watch R4's DR field go from 0.0.0.0 to 10.0.34.3.
3. Open **P2**. Click **2 Wrong area**: four hellos, orange, Area column 0.0.0.2. Clear the filter and watch the Area column change between T+32.50 and T+42.71.
4. Open **P4**. Click **3 DBD start**: the same DBD from R1 every 4.8 s, then R2's. Then **6 Network LSA** and **5 DR named**: only R2's packets.
5. Open **P5**, click **8 Flush**: the Network LSA leaves at age 3600.
6. Open **P6**, click **7 Type 3**, then **Host bits**. Compare the LSA ID and the Netmask.
7. Open **P7**, click **Payment net**: two flushes, two advertising routers, 4.27 s apart.
8. Worth opening: **Statistics > Flow Graph** (limit to displayed packets, OSPF only) on P1 and P4 for the ladder; **Statistics > Conversations > IPv4** to see the unicast DBD/LSR exchange next to the 224.0.0.5 hellos.

## What AI adds

- **The analyzer reads every LSA, not just the first.** One LS Update in P6 carries the /22 and three flushes; the Info column only says "LS Update". The report lists each LSA with its age, sequence and what it means (brand new, newer copy, flush).
- **It compares the two ends of the wire.** Area, mask, timers and the DR field per router over time, so the area mismatch (P2, P3) and the network type mismatch (P4) are named with the exact time span, not found by reading hellos one by one.
- **It times the exchange and finds the retransmits.** P4: nine copies of the same DBD every 4.8 s, then the 86 ms exchange. That points straight at the wait timer.
- **It names master and slave** from the MS bit and the sequence the slave echoes.
- **It recognizes RFC 2328 Appendix E** (an LSA ID with host bits set) and says what it means.
- **Where a human still has to look:** the captures can't say why SPF rejected the link in P4, only that the two LSAs disagree; the route tables in `logs/` prove the effect. Wireshark can't see what R4 was configured with in P8, and nothing on the wire says a hello was dropped (P2): you infer it from the area field and the dead timer.

## What these captures do NOT show

- **No ERRRCV and no drop counter for the area mismatch.** This IOS-XE build logged nothing when R1 dropped R4's area-2 hellos. The counter that should prove it is `show ip ospf traffic Ethernet0/1` (OSPF header errors, Area Mismatch). Worth re-running P2 with that show taken twice, a few seconds apart, and with `debug ip ospf adj` on R1.
- **P2 ends before the fix.** The return to area 1 is in P3 and P8.
- **P4 and P5 show the routing effect only through the shows**, not on the wire (no data traffic was sent across the link). A ping from R4 to 10.99.99.0 during P4 would have made the black hole visible.
- **P6 and P7 are on the area 0 and area 1 sides respectively.** P6 doesn't show what area 1 received; P7 doesn't show R1's side of the flush (R1-R4 link). A capture on R1-R4 during the filter change would show R1's own flush leaving.
- **P8's cause is unknown.** R4 stopped sending OSPF on Et0/1 for 53.7 s; its config at that moment was not captured.
- **Lab realism:** CML IOL nodes, the 40 s dead timer and 5 s retransmit interval are IOS defaults. Hello jitter puts the hellos 9.2 to 9.6 s apart.

## Analyzer reports

One report per capture, each run with the same question:

> Break down the individual OSPF messages (hellos, DB descriptions, LS requests, LS updates, LS acks) and the LSAs they carry. Show what we can see in each packet.

| Capture | Report | AI export |
|---|---|---|
| P1 adjacency build | [PDF](analysis/CASE-010-P1.pdf) · [HTML](analysis/CASE-010-P1.html) | [md](analysis/CASE-010-P1.ai-export.md) |
| P2 area mismatch | [PDF](analysis/CASE-010-P2.pdf) · [HTML](analysis/CASE-010-P2.html) | [md](analysis/CASE-010-P2.ai-export.md) |
| P3 area fixed | [PDF](analysis/CASE-010-P3.pdf) · [HTML](analysis/CASE-010-P3.html) | [md](analysis/CASE-010-P3.ai-export.md) |
| P4 network type mismatch | [PDF](analysis/CASE-010-P4.pdf) · [HTML](analysis/CASE-010-P4.html) | [md](analysis/CASE-010-P4.ai-export.md) |
| P5 network type fixed | [PDF](analysis/CASE-010-P5.pdf) · [HTML](analysis/CASE-010-P5.html) | [md](analysis/CASE-010-P5.ai-export.md) |
| P6 area range | [PDF](analysis/CASE-010-P6.pdf) · [HTML](analysis/CASE-010-P6.html) | [md](analysis/CASE-010-P6.ai-export.md) |
| P7 filter-list | [PDF](analysis/CASE-010-P7.pdf) · [HTML](analysis/CASE-010-P7.html) | [md](analysis/CASE-010-P7.ai-export.md) |
| P8 dead timer | [PDF](analysis/CASE-010-P8.pdf) · [HTML](analysis/CASE-010-P8.html) | [md](analysis/CASE-010-P8.ai-export.md) |

The AI exports are sanitized (addresses replaced, area IDs and masks kept) and ready to paste into an AI with [templates/ai-check.md](../../templates/ai-check.md).
