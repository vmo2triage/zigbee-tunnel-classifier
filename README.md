# ZigBee Tunnel Classifier

A browser-based tool for classifying ZigBee SE Cluster 0x0704 (Tunneling) packet captures exported from Simplicity Studio. Runs entirely client-side via **Python + WASM** (Pyodide) — no server, no uploads.

## Live Tool

**[Open the classifier →](https://your-username.github.io/zigbee-tunnel-classifier/)**

## What it does

Accepts `.yaml` trace files exported from Simplicity Studio and classifies each ZigBee Tunneling packet into:

| Type | Description |
|---|---|
| `RequestTunnel` | GSME initiating tunnel session |
| `RequestTunnelResponse` | CommsHub acknowledging tunnel |
| `DefaultResponse` | ZCL default response (C2S or S2C) |
| `Transfer Data C2S` | GSME → CommsHub data (small / large / max-len fragment) |
| `Transfer Data S2C` | CommsHub → GSME data (small / medium / GBCS Service Request) |
| `APS ACK` | APS-layer acknowledgement |

Large S2C frames (`≥ 123 bytes`) are flagged as **GBCS Service Requests**.  
Large C2S frames (`≥ 104 bytes`) are flagged as **GBCS SR Responses or Alerts**.

Retransmits and retransmit storms are automatically detected from `(NWK src, APS Counter, NWK Sequence)` tuples.

## Works with both trace types

| Trace type | How classification works |
|---|---|
| **NWK + APS key applied** | Uses decoded `summary` field directly |
| **NWK key only** (production capture) | Infers from packet direction + length |

Production ZigBee captures typically only have the NWK key (derived via AES-MMO hash of the Install Code). The APS Link Key is not available, so the ZCL payload is encrypted. This tool infers the packet type from the NWK direction and packet length, calibrated against a known-key reference trace.

## Output CSV columns

| Column | Description |
|---|---|
| `index` | Packet index (0-based) |
| `start_time` / `end_time` | Timestamps from capture |
| `length` | PHY packet length (bytes) |
| `mac_src` / `mac_dst` | 802.15.4 short addresses |
| `nwk_src` / `nwk_dst` | NWK layer addresses (0 = CommsHub) |
| `direction` | `C2S` or `S2C` |
| `aps_type` | `0` = Data, `2` = ACK |
| `aps_counter` | APS sequence number |
| `nwk_seq` | NWK sequence number |
| `nwk_frame_counter` | NWK security frame counter |
| `cluster_id` | ZigBee cluster ID (1796 = 0x0704) |
| `packet_type` | Inferred or decoded packet type |
| `retransmit` | `Yes` if this is a retransmit of a previous frame |
| `storm` | `Yes` if part of a retransmit storm (3+ consecutive identical) |
| `notes` | Additional notes (corrupt flag, GBCS hints) |

## Deploying to GitHub Pages

```bash
# 1. Fork / create a new repo
git init zigbee-tunnel-classifier
cd zigbee-tunnel-classifier

# 2. Copy index.html into the root
cp /path/to/index.html .

# 3. Push to GitHub
git add index.html README.md
git commit -m "Initial commit"
git remote add origin https://github.com/YOUR_USERNAME/zigbee-tunnel-classifier.git
git push -u origin main

# 4. Enable GitHub Pages
# Settings → Pages → Source: Deploy from branch → main / (root)
```

The tool will be live at `https://YOUR_USERNAME.github.io/zigbee-tunnel-classifier/` within a minute.

## Running locally (offline)

Open `index.html` directly in a browser — Pyodide loads from the jsDelivr CDN. Requires an internet connection for the first load; subsequent loads may use the browser cache.

Alternatively, use the standalone Python script for fully offline use:

```bash
python3 zigbee_tunnel_classify.py your_capture.yaml
# writes your_capture_classified.csv alongside the input
```

## Length calibration

Sub-GHz (868/915 MHz) and 2.4 GHz captures have different PHY overheads. The length thresholds in this tool are calibrated to **sub-GHz** captures. If you are using 2.4 GHz traces, the `C2S_LENGTHS` and `S2C_LENGTHS` dictionaries in `zigbee_tunnel_classify.py` (and the equivalent block in `index.html`) will need updating.

## Files

```
index.html               ← single-file WASM web app (deploy this to GitHub Pages)
zigbee_tunnel_classify.py ← standalone CLI script (same logic, no browser needed)
README.md
```
