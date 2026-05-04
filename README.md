# ASA - AoIP Stream Analyzer

**ASA** is a professional-grade, multi-channel diagnostic tool designed for broadcast engineers to monitor the health and stability of Audio over IP (AoIP) streams. It provides real-time packet analysis, sequence error tracking, and long-term trend graphing for protocols like AES67, Dante, Livewire, and ST2110.



## 🚀 Key Features
* **Multi-Stream Monitoring:** Monitor up to 32 multicast streams simultaneously.
* **Auto-Profile Detection:** Automatically identifies stream types (AES67, Dante, Livewire, ST2110) based on Packet Per Second (PPS) rates.
* **Jitter Analysis:** Tracks "Overruns" and "Underruns" to identify network timing and buffer issues.
* **Trend Analytics:** Visualizes error history over 60 seconds (high-resolution) or 48 hours (long-term history).
* **Self-Contained Branding:** Integrated Base64 icon and custom UI for a professional standalone experience.

---

## 📈 Interpreting Health Metrics

The **Avg (5/30/60s)** column is your primary tool for forensic analysis. It calculates the *rate of change* for errors over three distinct windows:

* **5s (Short-term):** High sensitivity. If this number spikes, an error event is happening **right now**.
* **30s (Medium-term):** Useful for catching "bursty" interference or intermittent microwave link fades.
* **60s (Long-term):** Provides a baseline. If this remains above 0.0, you have a chronic packet loss issue.

### Trend Graphing
Clicking **📊 TRENDS** generates a visual history of these errors.
* **X-Axis:** Time (Seconds for live view, Minutes for 48h history).
* **Y-Axis:** Cumulative Errors. A "stair-step" pattern indicates periodic interference (e.g., a backup job starting), while a "spike" indicates a momentary network hit.

---

## 🛡️ Windows Firewall & Security
Because ASA relies on joining **UDP Multicast Groups**, Windows Firewall may treat the incoming data as unauthorized. If you see **0 PPS** on a known active stream, check the following:

### 1. The "First Launch" Prompt
When you first run the EXE, Windows will ask for permission to communicate on **Private** and **Public** networks. 
* **Action:** Check **both** boxes. If you only check "Private," ASA may be blocked if your broadcast network is identified as an "Unidentified" or "Public" network.

### 2. Manual Inbound Rules
If the stream is still blocked:
* Go to `Windows Defender Firewall` > `Allow an app through firewall`.
* Click `Change Settings` > `Allow another app`.
* Browse to your `ASA_Analyzer.exe` and add it.
* Ensure the checkbox for your current network type (Domain/Private/Public) is checked.

---

## 🛠️ Troubleshooting Guide

### 🛰️ IGMP Version Mismatch
ASA sends **IGMP v2** join requests by default. 



* **The Issue:** If your network switch is configured strictly for **IGMP v3** (common in ST2110 or modern Arista environments), the switch may ignore ASA's request to "Join" the stream.
* **The Symptom:** Other hardware devices see the audio, but ASA shows 0 PPS.
* **The Fix:** Ensure your Querier/Switch supports IGMP v2 backward compatibility.

### 🔌 Wrong NIC Selected
AoIP networks are usually isolated.
* Ensure the **NIC** dropdown in ASA matches the specific IP address of your AoIP network card.
* **Note:** ASA cannot "see" traffic on other network adapters unless you switch the NIC selection and restart the stream monitors.

---

## 📖 Quick Usage
1. **Select NIC:** Choose the network adapter connected to your AoIP network.
2. **Enter IP/Port:** Input the Multicast address (e.g., `239.192.0.1`) and Port (Default `5004`).
3. **Start:** Click the `▶` button. The status dot will turn green when data is detected.
4. **Graph:** Click `📊 TRENDS` to see historical stability and error spikes.

---

## 🏗️ Building from Source
If you wish to compile the executable yourself:
1. Install requirements: `pip install psutil matplotlib`
2. Run PyInstaller:
   ```bash
   pyinstaller --noconsole --onefile --name "ASA_Analyzer" your_script_name.py

---

***Developed By Alex Hartman*** [goobe.net]
