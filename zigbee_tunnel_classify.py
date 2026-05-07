#!/usr/bin/env python3
"""
zigbee_tunnel_classify.py
=========================
Classifies ZigBee Tunneling (SE Cluster 0x0704) packets from a Simplicity Studio
YAML capture and writes a CSV alongside the input file.

Works with both:
  - Full-key traces (NWK + APS key applied) — uses 'summary' field directly
  - NWK-key-only traces (APS encrypted) — infers type from direction + length

Usage:
    python3 zigbee_tunnel_classify.py <path/to/capture.yaml>

Output:
    <path/to/capture>_classified.csv  (same folder as input)

Topology assumptions (derived from NWK addresses):
    NWK addr 0        = CommsHub (ZigBee coordinator)
    NWK addr <other>  = GSME or Router

Direction conventions:
    C2S  = Client-to-Server = GSME → CommsHub  (NWK src != 0)
    S2C  = Server-to-Client = CommsHub → GSME  (NWK src == 0)

APS type field:
    0 = Data frame  (may carry ZCL payload)
    2 = ACK frame   (no ZCL payload)

Classification logic for APS-encrypted (NWK-key-only) frames
-------------------------------------------------------------
The ZCL payload is ciphertext, so Command Id / Direction fields from
the zclPayload block are UNRELIABLE.  Classification relies on:

  1. APS type  (ACK vs Data)
  2. NWK src/dst  (true packet direction)
  3. Packet length  (calibrated against the known-key reference trace)

Sub-GHz length reference (from Zigbee_logs_Sub_Ghz_CH_00_38_22nd_May_10-01.yaml):
  C2S data:  59 (tiny/DefaultResponse), 68 (small TD), 71 (RequestTunnel),
             104 (large fragment), 127 (max fragment — GBCS SR Resp/Alert)
  S2C data:  59 (small TD), 63 (DefaultResponse), 69/73/74/78 (medium TD),
             123/127 (large fragment — GBCS Service Request)
  ACK:       54, 58, 62, 65, 66, 69  (APS type=2)

Retransmit detection:
  Packets sharing the same (NWK Source, APS Counter, NWK Sequence) tuple
  as a previously seen data frame are flagged as retransmits.
  A run of 3+ consecutive identical S2C data frames is flagged as a
  retransmit storm (typically indicates GSME has stopped ACKing).
"""

import sys
import os
import csv
import yaml
from collections import defaultdict


# ---------------------------------------------------------------------------
# Classification helpers
# ---------------------------------------------------------------------------

COORDINATOR = 0  # NWK address of CommsHub

# Packet length thresholds calibrated to sub-GHz sub-1GHz PHY overhead.
# Adjust if using a 2.4 GHz capture (which uses packetLength2Bytes and
# has ~40-60 bytes more overhead per packet at the PHY level).
C2S_LENGTHS = {
    71:  "RequestTunnel",
    59:  "Transfer Data C2S [small]",
    68:  "Transfer Data C2S [small]",
    104: "Transfer Data C2S [GBCS SR Resp/Alert fragment]",
    127: "Transfer Data C2S [GBCS SR Resp/Alert fragment — max len]",
}
S2C_LENGTHS = {
    63:  "DefaultResponse (S2C)",
    59:  "Transfer Data S2C [small]",
    66:  "Transfer Data S2C [small]",
    69:  "Transfer Data S2C [medium]",
    73:  "Transfer Data S2C [medium]",
    74:  "Transfer Data S2C [medium]",
    78:  "Transfer Data S2C [medium]",
    98:  "RequestTunnelResponse",       # 2.4 GHz reference
    123: "Transfer Data S2C [GBCS Service Request fragment]",
    127: "Transfer Data S2C [GBCS Service Request fragment — max len]",
}

STORM_THRESHOLD = 3  # consecutive identical packets = storm


def get_length(packet):
    """Return packet length regardless of 1-byte vs 2-byte PHY header."""
    mac = packet.get("802.15.4", {})
    return mac.get("packetLength1Byte") or mac.get("packetLength2Bytes")


def classify_known(packet):
    """
    For fully-decoded traces (APS + NWK key applied), read the summary
    and zclPayload fields directly.
    """
    summary = packet.get("summary", "")
    zcl = packet.get("zclPayload", {}) or {}
    cmd = zcl.get("Command Id", "")

    if "APS Ack" in summary or "APS ACK" in summary:
        return "APS ACK", ""
    if "RequestTunnelResponse" in summary:
        return "RequestTunnelResponse (S2C)", ""
    if "RequestTunnel" in summary:
        return "RequestTunnel (C2S)", ""
    if "DefaultResponse" in summary:
        nwk = packet.get("Network", {}) or {}
        direction = "C2S" if nwk.get("Source") != COORDINATOR else "S2C"
        return f"DefaultResponse ({direction})", ""
    if "TransferDataClientToServer" in summary:
        length = get_length(packet)
        gbcs = " [GBCS SR Resp/Alert]" if (length and length >= 200) else ""
        return f"Transfer Data C2S{gbcs}", ""
    if "TransferDataServerToClient" in summary:
        length = get_length(packet)
        gbcs = " [GBCS Service Request]" if (length and length >= 150) else ""
        return f"Transfer Data S2C{gbcs}", ""

    return summary or "Unknown", ""


def classify_encrypted(packet, nwk_src, nwk_dst, aps_type, length):
    """
    For NWK-key-only traces where APS payload is ciphertext.
    Returns (packet_type, note).
    """
    if aps_type == 2:
        direction = "C2S" if nwk_src != COORDINATOR else "S2C"
        return f"APS ACK ({direction})", ""

    if aps_type == 0:
        if nwk_src == COORDINATOR:          # S2C
            label = S2C_LENGTHS.get(length)
            if label:
                return label, ""
            if length and length > 100:
                return f"Transfer Data S2C [large, len={length}]", "Likely GBCS Service Request"
            return f"Transfer Data S2C [len={length}]", ""
        else:                               # C2S
            label = C2S_LENGTHS.get(length)
            if label:
                return label, ""
            if length and length > 100:
                return f"Transfer Data C2S [large, len={length}]", "Likely GBCS SR Response or Alert"
            return f"Transfer Data C2S [len={length}]", ""

    return f"Unknown (APS type={aps_type})", ""


def is_full_decode(packet):
    """
    Heuristic: a packet is considered fully decoded if its summary
    contains a recognisable ZCL command name (not just a cluster ID).

    APS-encrypted packets are labelled by Simplicity Studio with patterns like:
      'ZCL: clustId 1796 ...'
      'ZCL: mfgId 0x... clustId ...'
      'ZCL: global clustId ...'
      'ZCL: Subsequent fragment'   <- APS fragmentation, no ZCL header
    All of these indicate the APS payload was NOT decrypted.
    """
    summary = packet.get("summary", "")
    if not summary or summary in ("APS Ack",):
        return False
    # Patterns Simplicity Studio uses for opaque/encrypted APS payloads
    if "clustId" in summary:
        return False
    if "Subsequent fragment" in summary:
        return False
    return True


# ---------------------------------------------------------------------------
# Retransmit detection
# ---------------------------------------------------------------------------

def is_small_s2c_data(row):
    """True if this is a small S2C data frame (candidate for RTR)."""
    return (row["aps_type"] == 0
            and row["direction"] == "S2C"
            and row["packet_type"] not in ("RequestTunnelResponse (S2C)",)
            and "GBCS" not in row["packet_type"]
            and "large" not in row["packet_type"]
            and "fragment" not in row["packet_type"].lower()
            and "DefaultResponse" not in row["packet_type"])

def is_large_s2c_data(row):
    """True if this looks like a GBCS Service Request (large S2C data)."""
    return (row["aps_type"] == 0
            and row["direction"] == "S2C"
            and ("GBCS" in row["packet_type"] or "fragment" in row["packet_type"].lower()
                 or "large" in row["packet_type"]))

def is_request_tunnel(row):
    return row["aps_type"] == 0 and "RequestTunnel" in row["packet_type"] and "Response" not in row["packet_type"]

def is_small_c2s_data(row):
    """True if this is a small C2S data frame (candidate for DR or first GET after RTR)."""
    return (row["aps_type"] == 0
            and row["direction"] == "C2S"
            and "RequestTunnel" not in row["packet_type"]
            and "GBCS" not in row["packet_type"]
            and "fragment" not in row["packet_type"].lower()
            and "large" not in row["packet_type"])

def next_data_frames(rows, start_idx, limit=30):
    """Yield (i, row) for data frames (aps_type=0) after start_idx, up to limit rows ahead."""
    for i in range(start_idx + 1, min(len(rows), start_idx + limit)):
        if rows[i]["aps_type"] == 0:
            yield i, rows[i]

def reclassify_key(rows, aps_ctr, nwk_seq, direction, new_type, new_note):
    """Apply a reclassification to all rows matching (aps_ctr, nwk_seq, direction)."""
    for row in rows:
        if (row["aps_type"] == 0
                and row["direction"] == direction
                and row["aps_counter"] == aps_ctr
                and row["nwk_seq"] == nwk_seq):
            row["packet_type"] = new_type
            existing = row.get("notes", "")
            row["notes"] = (existing + "; " if existing else "") + new_note

def infer_tunnel_responses(rows):
    """
    Contextual post-processing pass to reclassify packets around RequestTunnel events.

    FULL CAPTURE (RTR visible):
      RT C2S ctr=N → ACK S2C → RTR S2C ctr=M → ACK C2S → DR C2S ctr=N+1 → GET C2S ctr=N+2

    PARTIAL CAPTURE (RTR missing from capture):
      RT C2S ctr=N → ACK S2C → [RTR absent] → DR C2S ctr=N+1 → GET C2S ctr=N+2

    FAILURE (tunnel refused):
      RT C2S ctr=N → ACK S2C → RTR S2C [Failure] → RT C2S ctr=N+k (retry)
    """
    rt_events = []
    seen_rt_ctr = set()
    for i, row in enumerate(rows):
        if is_request_tunnel(row):
            ctr = row["aps_counter"]
            if ctr not in seen_rt_ctr:
                seen_rt_ctr.add(ctr)
                rt_events.append((i, ctr))

    any_large_s2c = any(is_large_s2c_data(r) for r in rows)

    for ei, (rt_idx, rt_ctr) in enumerate(rt_events):
        next_rt_idx = rt_events[ei + 1][0] if (ei + 1) < len(rt_events) else None

        # Find first S2C data frame after this RT
        first_s2c = None
        first_s2c_idx = None
        for i, row in next_data_frames(rows, rt_idx):
            if row["direction"] == "S2C":
                first_s2c = row
                first_s2c_idx = i
                break

        # CASE A: small S2C present - infer RTR Success or Failure
        if first_s2c is not None and is_small_s2c_data(first_s2c):
            found_large_after = False
            found_rt_before_large = False
            for i in range(first_s2c_idx + 1, len(rows)):
                r = rows[i]
                if r["aps_type"] != 0: continue
                if is_large_s2c_data(r): found_large_after = True; break
                if is_request_tunnel(r): found_rt_before_large = True; break
            if not found_large_after and any_large_s2c:
                found_large_after = True

            if found_rt_before_large or (next_rt_idx and not found_large_after):
                new_type = "RequestTunnelResponse (S2C) [Failure]"
                new_note = "Inferred: small S2C before retry RT - tunnel refused or status non-zero"
            else:
                new_type = "RequestTunnelResponse (S2C) [Success]"
                new_note = "Inferred: small S2C after RT, followed by GBCS data"

            reclassify_key(rows, first_s2c["aps_counter"], first_s2c["nwk_seq"],
                           "S2C", new_type, new_note)
            continue

        # CASE B: RTR absent - classify first two small C2S frames after RT
        c2s_after = []
        seen_c2s_ctr = set()
        for i, row in next_data_frames(rows, rt_idx):
            if row["direction"] != "C2S": continue
            # Break on a new RT attempt (different APS counter) — skip retransmits of THIS RT
            if is_request_tunnel(row) and row["aps_counter"] != rt_ctr: break
            if is_request_tunnel(row) and row["aps_counter"] == rt_ctr: continue
            if next_rt_idx and i >= next_rt_idx: break
            if not is_small_c2s_data(row): continue
            ctr = row["aps_counter"]
            if ctr not in seen_c2s_ctr:
                seen_c2s_ctr.add(ctr)
                c2s_after.append((i, row))
            if len(c2s_after) >= 2: break

        if not c2s_after:
            continue

        first_c2s_idx, first_c2s = c2s_after[0]
        ctr_diff = (first_c2s["aps_counter"] - rt_ctr) % 256
        if ctr_diff in (1, 2):
            reclassify_key(rows, first_c2s["aps_counter"], first_c2s["nwk_seq"],
                           "C2S",
                           "DefaultResponse (C2S)",
                           "Inferred: C2S after RT with ctr=RT+1 - GSME ACKing RTR absent from capture")

        if len(c2s_after) >= 2:
            second_c2s_idx, second_c2s = c2s_after[1]
            ctr_diff2 = (second_c2s["aps_counter"] - rt_ctr) % 256
            if ctr_diff2 in (2, 3):
                reclassify_key(rows, second_c2s["aps_counter"], second_c2s["nwk_seq"],
                               "C2S",
                               "Transfer Data C2S [DLMS GET]",
                               "Inferred: second C2S after RT with ctr=RT+2 - first DLMS GET request")



def detect_retransmits(rows):
    """
    Mark rows as retransmits when a data frame (APS type=0) shares the same
    (nwk_src, aps_counter, nwk_seq) as a previous data frame.
    Additionally flag retransmit storms (STORM_THRESHOLD+ consecutive identical
    S2C data frames).
    Modifies rows in-place.
    """
    seen = {}          # (nwk_src, aps_counter, nwk_seq) -> first row index
    storm_key = None
    storm_count = 0
    storm_start = None

    for row in rows:
        if row["aps_type"] != 0:
            storm_key = None
            storm_count = 0
            continue

        key = (row["nwk_src"], row["aps_counter"], row["nwk_seq"])

        if key in seen:
            row["retransmit"] = True
            # Storm detection
            if key == storm_key:
                storm_count += 1
                if storm_count >= STORM_THRESHOLD:
                    row["storm"] = True
                    if storm_start is not None:
                        rows[storm_start]["storm"] = True
            else:
                storm_key = key
                storm_count = 1
                storm_start = rows.index(row)
        else:
            seen[key] = row
            storm_key = None
            storm_count = 0


# ---------------------------------------------------------------------------
# Main processing
# ---------------------------------------------------------------------------

def process_yaml(yaml_path):
    print(f"Reading: {yaml_path}")
    with open(yaml_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if not isinstance(data, list):
        print("ERROR: Expected a YAML list at the top level.")
        sys.exit(1)

    packets = [p for p in data if isinstance(p, dict) and p.get("type") == "Packet"]
    print(f"Found {len(packets)} Packet records.")

    rows = []
    t0 = None  # first packet startTime (hardware tick counter)
    for idx, pkt in enumerate(packets):
        mac  = pkt.get("802.15.4", {}) or {}
        nwk  = pkt.get("Network", {})  or {}
        aps  = pkt.get("ZigBee APS", {}) or {}
        netsec = pkt.get("NetworkSecurity", {}) or {}

        length     = get_length(pkt)
        nwk_src    = nwk.get("Source")
        nwk_dst    = nwk.get("Dest")
        nwk_seq    = nwk.get("Sequence")
        aps_type   = aps.get("Type")
        aps_ctr    = aps.get("APS Counter")
        cluster_id = aps.get("Cluster ID")
        start_time = pkt.get("startTime")
        end_time   = pkt.get("endTime")
        if t0 is None and start_time is not None:
            t0 = start_time
        if start_time is not None and t0 is not None:
            rel_us = start_time - t0
            timestamp_rel = f"+{rel_us / 1_000_000:.6f}s"
        else:
            timestamp_rel = ""
        timestamp_raw = start_time if start_time is not None else ""
        mac_src    = mac.get("Short Source")
        mac_dst    = mac.get("Short Dest")
        corrupt    = pkt.get("corrupt", "")
        nwk_ctr    = netsec.get("Counter")

        direction = ""
        if nwk_src is not None:
            direction = "C2S" if nwk_src != COORDINATOR else "S2C"

        # Choose classification strategy
        if is_full_decode(pkt):
            pkt_type, note = classify_known(pkt)
        else:
            pkt_type, note = classify_encrypted(pkt, nwk_src, nwk_dst, aps_type, length)

        if corrupt:
            note = (note + "; " if note else "") + f"corrupt: {corrupt}"

        rows.append({
            "index":         idx,
            "timestamp_raw": timestamp_raw,
            "timestamp_rel": timestamp_rel,
            "start_time":    start_time,
            "end_time":      end_time,
            "length":     length,
            "mac_src":    mac_src,
            "mac_dst":    mac_dst,
            "nwk_src":    nwk_src,
            "nwk_dst":    nwk_dst,
            "direction":  direction,
            "aps_type":   aps_type,
            "aps_counter":aps_ctr,
            "nwk_seq":    nwk_seq,
            "nwk_frame_counter": nwk_ctr,
            "cluster_id": cluster_id,
            "packet_type":pkt_type,
            "retransmit": False,
            "storm":      False,
            "notes":      note,
        })

    detect_retransmits(rows)
    infer_tunnel_responses(rows)

    # Tidy up booleans for CSV
    for row in rows:
        row["retransmit"] = "Yes" if row["retransmit"] else ""
        row["storm"]      = "Yes" if row["storm"]      else ""

    return rows


CSV_FIELDS = [
    "index",
    "timestamp_raw",
    "timestamp_rel",
    "start_time",
    "end_time",
    "length",
    "mac_src",
    "mac_dst",
    "nwk_src",
    "nwk_dst",
    "direction",
    "aps_type",
    "aps_counter",
    "nwk_seq",
    "nwk_frame_counter",
    "cluster_id",
    "packet_type",
    "retransmit",
    "storm",
    "notes",
]


def write_csv(rows, out_path):
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Written:  {out_path}")
    print(f"Rows:     {len(rows)}")


def summarise(rows):
    counts = defaultdict(int)
    for r in rows:
        counts[r["packet_type"]] += 1
    print("\n--- Summary ---")
    for ptype, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {n:4d}  {ptype}")
    retx  = sum(1 for r in rows if r["retransmit"] == "Yes")
    storm = sum(1 for r in rows if r["storm"] == "Yes")
    print(f"\n  {retx:4d}  retransmits (flagged)")
    print(f"  {storm:4d}  retransmit storm packets")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 zigbee_tunnel_classify.py <capture.yaml>")
        sys.exit(1)

    yaml_path = sys.argv[1]
    if not os.path.isfile(yaml_path):
        print(f"ERROR: File not found: {yaml_path}")
        sys.exit(1)

    base, _ = os.path.splitext(yaml_path)
    out_path = base + "_classified.csv"

    rows = process_yaml(yaml_path)
    write_csv(rows, out_path)
    summarise(rows)


if __name__ == "__main__":
    main()
