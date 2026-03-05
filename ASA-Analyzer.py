import socket
import struct
import threading
import time
import json
import os
import psutil
import random
import csv
import base64
from collections import deque
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk, filedialog
from datetime import datetime

# Matplotlib for Graphing
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# Known Standards for Auto-Detection
S_PROFILES = {
    "AES67/Dante (1ms)": 1000,
    "Livewire Std (5ms)": 200,
    "Livewire Live (0.25ms)": 4000,
    "ST2110 (125us)": 8000
}

# Base64 encoded small blue 'A' icon for ASA
ASA_ICON = (
    "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAABGdBTUEAALGPC/xhBQAAACBjSFJN"
    "AAB6JgAAgIQAAPoAAACA6AAAdTAAAOpgAAA6mAAAF3CculE8AAAACXBIWXMAAA7DAAAOwwHHb6hk"
    "AAAAGXRFWHRTb2Z0d2FyZQBwYWludC5uZXQgNC4wLjIx8m9WpAAAAWhJREFUWEftV8ENwjAM7MoE"
    "jMAIDMAIjMBIDMAMjMBIDMAIjMAIDMBIDMCvT6ooVpS2SpsmXvKkqX06+7Id27Isi/mXGvAGvAEv"
    "IKv69fB8fT6vN7mO++M9uA88P9+Xp/n7rX9v4P0H8PAnwPP7/Hq7mO8K8D663hvgfXm/PsWvUoCH"
    "8A+vBvDwp8D68XzK/S4D69f7KferDPDxvP/k/pUBPn/2P7m/9AnweAn85P7SJ8DnS+An9yv9CH7m"
    "H8HP/CP4mX8EP/OP4Gf+EfzMP4Kf+UfwM/8IfuYfwc/8I/iZfwQ/84/gZ/4R/Mw/gp/5R/Az/wh+"
    "5h/Bz/wj+Jl/BD/zj+Bn/hH8zD+Cn/lH8DP/CH7mH8HP/CP4mX8EP/OP4Gf+EfzMP4Kf+UfwM/8I"
    "fuYfwc/8I/iZfwQ/84/gZ/4R/Mw/gp/5R/Az/wh+5h/Bz/wj+Jl/BD/zj+Bn/hH8zD+Cn/lH8DP/"
    "CH7mH8HP/KPeG1guF+0f4+XvV80PfwH8BfAXwN8P/xH8AnwAsC+9EaT2vT0AAAAASUVORK5CYII="
)

class ToolTip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip_window = None
        self.widget.bind("<Enter>", self.show_tip)
        self.widget.bind("<Leave>", self.hide_tip)

    def show_tip(self, event=None):
        if self.tip_window or not self.text: return
        x, y, _, _ = self.widget.bbox("insert")
        x += self.widget.winfo_rootx() + 25
        y += self.widget.winfo_rooty() + 20
        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        tk.Label(tw, text=self.text, justify='left', background="#ffffe0", relief='solid', borderwidth=1, font=("tahoma", "8"), padx=5, pady=2).pack()

    def hide_tip(self, event=None):
        if self.tip_window: self.tip_window.destroy(); self.tip_window = None

class ChannelMonitor:
    def __init__(self, channel_id):
        self.id = channel_id
        self.ip, self.port, self.running = "", 0, False
        self.packet_count, self.error_count, self.overruns, self.underruns = 0, 0, 0, 0
        self.last_sequence, self.last_packet_time = 0, 0
        self.error_history = deque(maxlen=60)
        self.history_48h = deque(maxlen=2880)
        self.errors_this_minute, self.minute_timer = 0, time.time()
        self.detected_profile, self.nominal_pps, self.sync_counter = "Offline", 0, 0 
        self.pps_label, self.err_label, self.run_label, self.avg_label, self.profile_label, self.status_dot, self.btn_start = [None]*7

class MultiAoIPMonitor:
    def __init__(self, root):
        self.root = root
        self.root.title("ASA - AoIP Stream Analyzer v4.6")
        self.root.geometry("1650x950")
        
        # Icon Loading
        try:
            icodata = base64.b64decode(ASA_ICON)
            self.icon = tk.PhotoImage(data=icodata)
            self.root.tk.call('wm', 'iconphoto', self.root._w, self.icon)
        except: pass

        self.max_channels, self.active_count = 32, tk.IntVar(value=8)
        self.channels = [ChannelMonitor(i) for i in range(self.max_channels)]
        self.dark_mode, self.sim_mode = tk.BooleanVar(value=False), tk.BooleanVar(value=False)
        self.config_file = "asa_config.json"
        self.setup_ui(); self.load_config(); self.apply_theme()
        self.root.after(1000, self.update_all_stats)

    def get_interfaces(self):
        interfaces = ["0.0.0.0: Loopback/Internal"]
        try:
            for interface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET: interfaces.append(f"{interface}: {addr.address}")
        except: pass
        return interfaces

    def setup_ui(self):
        self.top_frame = tk.Frame(self.root, pady=10); self.top_frame.pack(fill="x")
        tk.Label(self.top_frame, text="NIC:", font=("Arial", 9, "bold")).pack(side="left", padx=10)
        self.iface_var = tk.StringVar()
        self.iface_cb = ttk.Combobox(self.top_frame, textvariable=self.iface_var, values=self.get_interfaces(), width=35, state="readonly")
        self.iface_cb.pack(side="left")
        tk.Label(self.top_frame, text="Channels:", font=("Arial", 9, "bold")).pack(side="left", padx=10)
        self.chan_count_cb = ttk.Combobox(self.top_frame, textvariable=self.active_count, values=[1, 4, 8, 16, 24, 32], width=5, state="readonly")
        self.chan_count_cb.pack(side="left"); self.chan_count_cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_channel_grid())
        tk.Checkbutton(self.top_frame, text="Simulation Mode", variable=self.sim_mode, command=self.toggle_simulation, font=("Arial", 9, "italic"), fg="#d35400").pack(side="right", padx=10)
        tk.Checkbutton(self.top_frame, text="Dark Mode", variable=self.dark_mode, command=self.apply_theme, font=("Arial", 9, "bold")).pack(side="right", padx=10)

        self.btn_frame = tk.Frame(self.root, pady=5); self.btn_frame.pack(fill="x")
        tk.Button(self.btn_frame, text="▶ START ALL", bg="#27ae60", fg="white", command=self.start_all, width=12, font=("Arial", 9, "bold")).pack(side="left", padx=10)
        tk.Button(self.btn_frame, text="■ STOP ALL", bg="#c0392b", fg="white", command=self.stop_all, width=12, font=("Arial", 9, "bold")).pack(side="left")
        tk.Button(self.btn_frame, text="🔄 GLOBAL RESET", bg="#f39c12", fg="white", command=self.global_reset, width=15, font=("Arial", 9, "bold")).pack(side="left", padx=10)
        tk.Button(self.btn_frame, text="📊 TRENDS", bg="#2980b9", fg="white", command=self.open_graph_window, width=12).pack(side="left")
        tk.Button(self.btn_frame, text="📤 EXPORT CSV", bg="#8e44ad", fg="white", command=self.export_csv, width=15).pack(side="left", padx=10)
        tk.Button(self.btn_frame, text="💾 SAVE CONFIG", bg="#7f8c8d", fg="white", command=self.save_config, width=15).pack(side="left")

        self.container = tk.Frame(self.root); self.container.pack(fill="both", expand=True, padx=10, pady=5)
        self.canvas = tk.Canvas(self.container, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self.container, orient="vertical", command=self.canvas.yview)
        self.scrollable_frame = tk.Frame(self.canvas)
        self.scrollable_frame.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.create_window((0, 0), window=self.scrollable_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set); self.canvas.pack(side="left", fill="both", expand=True); self.scrollbar.pack(side="right", fill="y")
        self.log_area = scrolledtext.ScrolledText(self.root, height=6, state='disabled', font=("Consolas", 9)); self.log_area.pack(padx=10, pady=5, fill="x")
        self.rows = []; self.refresh_channel_grid()

    def refresh_channel_grid(self):
        for widget in self.scrollable_frame.winfo_children(): widget.destroy()
        self.rows = []
        headers = ["CH", "LW CH", "Multicast IP", "Port", "Profile", "Stat", "PPS", "Seq Errs", "Over/Under", "Avg (5/30/60s)", "Controls"]
        for i, h in enumerate(headers): tk.Label(self.scrollable_frame, text=h, font=("Arial", 9, "bold")).grid(row=0, column=i, padx=5, pady=5, sticky="w")
        for i in range(self.active_count.get()):
            ch = self.channels[i]; row_widgets = {}
            tk.Label(self.scrollable_frame, text=f"{i+1}").grid(row=i+1, column=0)
            row_widgets['lw_ch'] = tk.Entry(self.scrollable_frame, width=7); row_widgets['lw_ch'].grid(row=i+1, column=1, pady=2)
            row_widgets['lw_ch'].bind("<KeyRelease>", lambda e, idx=i: self.lw_to_ip(e, idx))
            row_widgets['ip'] = tk.Entry(self.scrollable_frame, width=18); row_widgets['ip'].grid(row=i+1, column=2, padx=5)
            row_widgets['port'] = tk.Entry(self.scrollable_frame, width=6); row_widgets['port'].insert(0, "5004"); row_widgets['port'].grid(row=i+1, column=3)
            ch.profile_label = tk.Label(self.scrollable_frame, text="Offline", width=18, font=("Arial", 9, "italic")); ch.profile_label.grid(row=i+1, column=4)
            ch.status_dot = tk.Label(self.scrollable_frame, text="●", fg="grey", font=("Arial", 14)); ch.status_dot.grid(row=i+1, column=5)
            ch.pps_label = tk.Label(self.scrollable_frame, text="0", width=8, font=("Consolas", 10)); ch.pps_label.grid(row=i+1, column=6)
            ch.err_label = tk.Label(self.scrollable_frame, text="0", width=8, font=("Consolas", 10)); ch.err_label.grid(row=i+1, column=7)
            ch.run_label = tk.Label(self.scrollable_frame, text="0 / 0", width=12, font=("Consolas", 10), fg="#607d8b"); ch.run_label.grid(row=i+1, column=8)
            ch.avg_label = tk.Label(self.scrollable_frame, text="0/0/0", width=18, font=("Consolas", 9)); ch.avg_label.grid(row=i+1, column=9)
            ctrl_frame = tk.Frame(self.scrollable_frame); ctrl_frame.grid(row=i+1, column=10, padx=5)
            ch.btn_start = tk.Button(ctrl_frame, text="▶", command=lambda idx=i: self.start_channel(idx), width=2); ch.btn_start.pack(side="left", padx=1)
            tk.Button(ctrl_frame, text="■", command=lambda idx=i: self.stop_channel(idx), width=2).pack(side="left", padx=1)
            tk.Button(ctrl_frame, text="🔄", command=lambda idx=i: self.reset_channel_counters(idx), width=2).pack(side="left", padx=1)
            self.rows.append(row_widgets)
        self.apply_theme()

    def reset_channel_counters(self, index):
        ch = self.channels[index]
        ch.error_count, ch.overruns, ch.underruns, ch.errors_this_minute = 0, 0, 0, 0
        ch.error_history.clear(); self.log_message(f"CH{index+1} counters reset.")

    def toggle_simulation(self):
        if self.sim_mode.get():
            for i in range(self.active_count.get()):
                if not self.rows[i]['ip'].get(): self.rows[i]['ip'].insert(0, f"239.10.10.{i+1}")

    def lw_to_ip(self, event, index):
        try:
            val = self.rows[index]['lw_ch'].get()
            if val.isdigit():
                ch_num = int(val); lw_ip = f"239.192.{ch_num // 256}.{ch_num % 256}"
                self.rows[index]['ip'].delete(0, tk.END); self.rows[index]['ip'].insert(0, lw_ip)
        except: pass

    def start_channel(self, index):
        ch = self.channels[index]
        if ch.running: return
        ch.overruns, ch.underruns, ch.packet_count, ch.last_packet_time = 0, 0, 0, 0
        try:
            ip_val, port_val = self.rows[index]['ip'].get().strip(), self.rows[index]['port'].get().strip()
            if not ip_val or not port_val: return
            ch.running = True; ch.btn_start.config(state="disabled")
            if self.sim_mode.get(): threading.Thread(target=self.simulator_loop, args=(ch,), daemon=True).start()
            else:
                bind_ip = self.iface_var.get().split(": ")[1]
                ch.ip, ch.port = ip_val, int(port_val)
                threading.Thread(target=self.receiver_loop, args=(ch, bind_ip), daemon=True).start()
        except Exception as e: self.log_message(f"CH{index+1} Error: {e}"); ch.running = False

    def simulator_loop(self, ch):
        targets = [200, 1000, 4000, 8000]
        base_pps = targets[ch.id % 4]
        start_time = time.perf_counter()
        packets_sent = 0
        while ch.running:
            target_sent = int((time.perf_counter() - start_time) * base_pps)
            to_send = target_sent - packets_sent
            for _ in range(to_send):
                if not ch.running: break
                curr_time = time.perf_counter()
                if ch.nominal_pps > 0 and ch.last_packet_time > 0:
                    jitter_factor = random.uniform(0.3, 1.8) 
                    if jitter_factor < 0.5: ch.overruns += 1
                    elif jitter_factor > 1.5: ch.underruns += 1
                if random.random() > 0.0001: ch.packet_count += 1
                else: ch.error_count += 1; ch.errors_this_minute += 1
                ch.last_packet_time = curr_time
                packets_sent += 1
            time.sleep(0.01)

    def receiver_loop(self, ch, bind_ip):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_ip, ch.port))
            mreq = struct.pack("4s4s", socket.inet_aton(ch.ip), socket.inet_aton(bind_ip))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.settimeout(0.5)
            while ch.running:
                try:
                    data, _ = sock.recvfrom(2048); curr_time = time.perf_counter(); ch.packet_count += 1
                    if ch.nominal_pps > 0 and ch.last_packet_time > 0:
                        expected, actual = 1.0 / ch.nominal_pps, curr_time - ch.last_packet_time
                        if actual < (expected * 0.5): ch.overruns += 1
                        elif actual > (expected * 1.5): ch.underruns += 1
                    ch.last_packet_time = curr_time
                    if len(data) >= 12:
                        seq = struct.unpack('!H', data[2:4])[0]
                        if ch.nominal_pps > 0 and seq != (ch.last_sequence + 1) % 65536:
                            ch.error_count += 1; ch.errors_this_minute += 1
                        ch.last_sequence = seq
                except socket.timeout: continue
        finally: sock.close()

    def update_all_stats(self):
        now = time.time()
        for i in range(min(len(self.rows), self.active_count.get())):
            ch = self.channels[i]
            if ch.running:
                pps = ch.packet_count; ch.packet_count = 0
                if ch.nominal_pps == 0 and pps > 0:
                    for name, s_pps in S_PROFILES.items():
                        if s_pps * 0.95 <= pps <= s_pps * 1.05:
                            ch.sync_counter += 1
                            if ch.sync_counter >= 3: ch.nominal_pps, ch.detected_profile = s_pps, name
                            break
                diff = abs(pps - ch.nominal_pps) if ch.nominal_pps > 0 else 99
                color = "red" if pps == 0 else ("#2ecc71" if diff <= 4 else ("orange" if diff <= 10 else "red"))
                ch.status_dot.config(fg=color); ch.profile_label.config(text=ch.detected_profile)
                ch.pps_label.config(text=str(pps)); ch.err_label.config(text=str(ch.error_count))
                ch.run_label.config(text=f"{ch.overruns} / {ch.underruns}"); ch.error_history.append(ch.error_count)
                if now - ch.minute_timer >= 60:
                    ch.history_48h.append(ch.errors_this_minute); ch.errors_this_minute, ch.minute_timer = 0, now
                def get_avg(sec):
                    if len(ch.error_history) < sec: return 0.0
                    return (ch.error_history[-1] - ch.error_history[-sec]) / sec if len(ch.error_history) >= sec else 0.0
                ch.avg_label.config(text=f"{get_avg(5):.1f} | {get_avg(30):.1f} | {get_avg(60):.1f}")
            else: 
                if ch.status_dot: ch.status_dot.config(fg="grey")
        self.root.after(1000, self.update_all_stats)

    def stop_channel(self, index):
        ch = self.channels[index]
        ch.running = False
        if ch.btn_start: ch.btn_start.config(state="normal")

    def start_all(self):
        for i in range(self.active_count.get()): self.start_channel(i)

    def stop_all(self):
        for i in range(self.active_count.get()): self.stop_channel(i)

    def global_reset(self):
        for i in range(self.active_count.get()): self.reset_channel_counters(i)
        self.log_message("Global counter reset complete.")

    def open_graph_window(self):
        win = tk.Toplevel(self.root); win.title("ASA - Trend Analytics"); win.geometry("900x550")
        is_dark = self.dark_mode.get(); fig, ax = plt.subplots(figsize=(9, 5), dpi=100)
        if is_dark:
            fig.patch.set_facecolor('#1e1e1e'); ax.set_facecolor('#2d2d2d')
            ax.xaxis.label.set_color('white'); ax.yaxis.label.set_color('white'); ax.tick_params(colors='white'); ax.title.set_color('white')
            for spine in ax.spines.values(): spine.set_color('#444444')
        plot_occurred, time_unit = False, "Seconds"
        for i in range(self.active_count.get()):
            ch = self.channels[i]; data = list(ch.history_48h) if len(ch.history_48h) > 0 else list(ch.error_history)
            if len(ch.history_48h) > 0: time_unit = "Minutes"
            else: time_unit = "Seconds (Live)"
            if data: ax.plot(data, label=f"CH {i+1}", linewidth=1.8, alpha=0.8); plot_occurred = True
        if not plot_occurred: ax.text(0.5, 0.5, "No Stream Data to Display", ha='center', va='center', color='gray', fontsize=12)
        else:
            ax.set_title("ASA Stream Health Trends", fontsize=14, fontweight='bold', pad=15)
            ax.set_xlabel(f"Elapsed Time ({time_unit})", fontsize=10); ax.set_ylabel("Error Count", fontsize=10)
            ax.legend(loc='upper right', fontsize='x-small', ncol=2, framealpha=0.5); ax.grid(True, linestyle='--', alpha=0.3)
        canvas = FigureCanvasTkAgg(fig, master=win); canvas.draw(); canvas.get_tk_widget().pack(fill="both", expand=True, padx=10, pady=10)

    def export_csv(self):
        fp = filedialog.asksaveasfilename(defaultextension=".csv")
        if not fp: return
        with open(fp, mode='w', newline='') as f:
            writer = csv.writer(f); writer.writerow(["Min", "CH", "IP", "Errors"])
            for ch in self.channels:
                for idx, errs in enumerate(ch.history_48h): writer.writerow([idx, ch.id+1, ch.ip, errs])
        self.log_message(f"ASA Data Exported to {fp}")

    def save_config(self):
        data = {"count": self.active_count.get(), "dark": self.dark_mode.get(), "streams": []}
        for i in range(self.max_channels):
            ip = self.rows[i]['ip'].get() if i < len(self.rows) else ""
            port = self.rows[i]['port'].get() if i < len(self.rows) else "5004"
            lw = self.rows[i]['lw_ch'].get() if i < len(self.rows) else ""
            data["streams"].append({"ip": ip, "port": port, "lw": lw})
        with open(self.config_file, 'w') as f: json.dump(data, f); self.log_message("ASA Config saved.")

    def load_config(self):
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    data = json.load(f); self.active_count.set(data.get("count", 8)); self.dark_mode.set(data.get("dark", False)); self.refresh_channel_grid()
                    for i, s in enumerate(data.get("streams", [])):
                        if i < len(self.rows):
                            self.rows[i]['ip'].delete(0, tk.END); self.rows[i]['ip'].insert(0, s['ip'])
                            self.rows[i]['port'].delete(0, tk.END); self.rows[i]['port'].insert(0, s['port'])
                            self.rows[i]['lw_ch'].delete(0, tk.END); self.rows[i]['lw_ch'].insert(0, s['lw'])
            except: pass

    def apply_theme(self):
        is_dark = self.dark_mode.get(); bg, fg = ("#1e1e1e", "#ffffff") if is_dark else ("#f0f0f0", "#000000")
        self.root.configure(bg=bg); self.log_area.configure(bg="#000000" if is_dark else "#1c1c1c", fg="#00ff00")

    def log_message(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_area.config(state='normal'); self.log_area.insert(tk.END, f"[{ts}] {msg}\n"); self.log_area.see(tk.END); self.log_area.config(state='disabled')

if __name__ == "__main__":
    root = tk.Tk(); app = MultiAoIPMonitor(root); root.mainloop()