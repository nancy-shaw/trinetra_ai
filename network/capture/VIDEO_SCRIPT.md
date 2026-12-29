# 2-Minute Demo Video Script (Backup & Live Presentation)

**Goal:** Show judges that our Network and Data module discovers devices, monitors live traffic without reading message contents, detects both **Port Scanning** (`T1046`) and **ARP Spoofing** (`T1557.002`), and sends structured JSON to the dashboard — with zero false alarms during normal browsing.

---

### Preparation (before hitting Record)
- Terminal 1: `python3 -m capture mock-api --port 8000` (or your teammate's backend dashboard open in a browser).
- Terminal 2: Ready to run either live mode (`sudo ./capture/run_live.sh`) or replay backup (`./capture/run_replay.sh capture/recordings/demo_backup.pcap`).
- Screen layout: Dashboard / mock API alerts visible on one half, terminal logs on the other half.

---

### Script (2:00 total)

**[0:00 – 0:20] Intro & Setup**
> "Hi everyone! I'm Tushita, and I built the **Network and Data** layer for our intrusion detection system. All test traffic runs on our own isolated hotspot with our own devices — we never scan external networks. Importantly, we capture only packet metadata in 5-second summaries, never message contents."

**[0:20 – 0:40] Device Discovery & Normal Traffic (No False Alarms)**
- *Show:* Discovered devices appearing in `/devices` (MAC, IP, vendor, `first_seen`, `last_seen`).
- *Show:* Normal browsing/HTTPS download packets flowing through `/traffic` with **0 alerts**.
> "First, ARP discovery maps every connected device with its IP, MAC, and vendor. While a phone browses HTTPS sites and downloads files, our pipeline logs 5-second traffic summaries and raises **zero false alarms**, because it distinguishes normal server replies from actual scan probes."

**[0:40 – 1:10] Attack 1 — Port Scan (`T1046`)**
- *Show:* Run the safe Nmap scan on your own device (or replay `demo_backup.pcap`).
- *Show:* The `port_scan` alert appearing (`severity: medium`, `mitre_id: T1046`).
> "Next, we simulate reconnaissance with a safe port scan against our own laptop. When one device tries 20 or more distinct ports on the same target within 10 seconds, our rule raises a **medium-severity `port_scan` alert** tagged MITRE **T1046**, with plain-English evidence showing the exact MAC, target IP, and port count. A 10-second cooldown prevents alert spam."

**[1:10 – 1:40] Attack 2 — ARP Spoofing (`T1557.002`)**
- *Show:* The fake ARP reply claiming the gateway IP (or phone IP).
- *Show:* The `arp_spoofing` alert appearing (`severity: high`, `mitre_id: T1557.002`).
> "Now we replay synthetic fake ARP replies claiming to be the gateway router. Even if a device is listed as trusted, spoofing checks are never disabled. Our rule immediately detects the MAC mismatch and sends a **high-severity `arp_spoofing` alert** tagged MITRE **T1557.002**, naming both the offending MAC and the claimed IP."

**[1:40 – 2:00] Backup Replay & Wrap-up**
- *Show:* Running `./capture/run_replay.sh capture/recordings/demo_backup.pcap` once without live devices.
> "If live Wi-Fi ever acts up on stage, our entire pipeline supports offline `.pcap` replay — it runs the exact same detection rules on recorded packet times and sends fresh UTC timestamps to the backend API. Thank you!"
