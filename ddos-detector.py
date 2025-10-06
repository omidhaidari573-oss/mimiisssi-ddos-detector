# Project: Mimiisssi DDoS Detector (Thonny-ready)

This repository contains a ready-to-run, Thonny-compatible, safe log-based DDoS detector GUI. It does not attempt to deanonymize users or bypass VPNs - it only analyzes server access logs for suspicious patterns.

---

## Files included in this textdoc

1. `ddos_detector_gui.py` — Main PyQt5 GUI application (auto-starts after selecting a log or if a default path is set).
2. `run_ddos_detector.py` — Thonny-friendly launcher that starts the GUI in a separate process.
3. `requirements.txt` — Python dependencies.
4. `README.md` — Quick start and usage instructions.
5. `.gitignore` — Files to ignore (logs, venv, caches).
6. `LICENSE` — MIT license template.

---

### ddos_detector_gui.py

(Updated to avoid non-ASCII punctuation that can cause SyntaxError in some environments.)

```python
# -*- coding: utf-8 -*-
"""
Mimiisssi Safe DDoS Detector GUI
- Defensive log monitoring only (does NOT deanonymize or bypass VPNs)
- Auto-starts after you pick a log file (or if DEFAULT_LOG_PATH is set)
- Designed to be launched from Thonny using the launcher script

Install dependencies:
    pip install -r requirements.txt

Run (from Thonny): open and run run_ddos_detector.py
Or run directly in a terminal: python ddos_detector_gui.py
"""

import sys
import re
import time
import threading
from collections import deque, Counter
from datetime import datetime, timedelta
from queue import Queue

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QLineEdit, QTableWidget, QTableWidgetItem, QTextEdit,
    QProgressBar, QMessageBox, QGroupBox, QFormLayout, QSpinBox
)

# ---------------------------
# Configuration
# ---------------------------
DEFAULT_WINDOW = 60
DEFAULT_IP_THRESHOLD = 100
DEFAULT_ENDPOINT_THRESHOLD = 200
POLL_INTERVAL_MS = 200
# Parse common access log lines like:
# 203.0.113.45 - - [12/Oct/2025:14:23:01 +0000] "GET /index.html HTTP/1.1" 200 1024
LOG_REGEX = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d{3}) (\S+)')
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S"
DEFAULT_LOG_PATH = ""  # Set to a real log path for auto-start if you want

# ---------------------------
# Worker: tails the log file
# ---------------------------
class LogTailWorker(threading.Thread):
    def __init__(self, path, out_queue, stop_event):
        super().__init__(daemon=True)
        self.path = path
        self.out_queue = out_queue
        self.stop_event = stop_event

    def parse_time(self, timestr):
        timestr = timestr.split()[0]
        return datetime.strptime(timestr, TIME_FORMAT)

    def run(self):
        try:
            with open(self.path, 'r', encoding='utf-8', errors='replace') as fh:
                fh.seek(0, 2)
                while not self.stop_event.is_set():
                    line = fh.readline()
                    if not line:
                        time.sleep(0.1)
                        continue
                    m = LOG_REGEX.match(line.strip())
                    if not m:
                        continue
                    ip, timestr, method, path, status, size = m.groups()
                    try:
                        ts = self.parse_time(timestr)
                    except Exception:
                        ts = datetime.utcnow()
                    self.out_queue.put((ts, ip, path))
        except FileNotFoundError:
            self.out_queue.put(('__ERROR__', f'Log file not found: {self.path}'))
        except Exception as e:
            self.out_queue.put(('__ERROR__', f'Log tailing error: {e}'))

# ---------------------------
# Main GUI
# ---------------------------
class DetectorApp(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Mimiisssi DDoS Detector (Safe GUI)')
        self.resize(980, 720)

        # internal state
        self.log_path = DEFAULT_LOG_PATH
        self.queue = Queue()
        self.stop_event = threading.Event()
        self.worker = None

        self.sliding = deque()
        self.ip_counter = Counter()
        self.endpoint_counter = Counter()

        # build UI
        self._build_ui()

        # timer to poll queue
        self.timer = QTimer()
        self.timer.setInterval(POLL_INTERVAL_MS)
        self.timer.timeout.connect(self._poll)
        self.timer.start()

        # Auto-start monitoring if default path exists
        if self.log_path:
            self.path_input.setText(self.log_path)
            QTimer.singleShot(500, self._start_stop)

    def _build_ui(self):
        main = QVBoxLayout()
        header = QHBoxLayout()
        title = QLabel('Mimiisssi DDoS Detector - Safe Monitoring')
        title.setFont(QFont('Arial', 16))
        header.addWidget(title)
        header.addStretch()
        main.addLayout(header)
        main.addSpacing(8)

        # Controls
        controls = QGroupBox('Controls')
        cl = QHBoxLayout()
        self.path_input = QLineEdit()
        self.path_input.setReadOnly(True)
        cl.addWidget(self.path_input)
        browse_btn = QPushButton('Browse')
        browse_btn.clicked.connect(self._browse)
        cl.addWidget(browse_btn)
        self.start_btn = QPushButton('Start Monitoring')
        self.start_btn.clicked.connect(self._start_stop)
        cl.addWidget(self.start_btn)
        controls.setLayout(cl)
        main.addWidget(controls)

        # Settings
        settings = QGroupBox('Detection Settings')
        form = QFormLayout()
        self.window_spin = QSpinBox(); self.window_spin.setRange(5, 3600); self.window_spin.setValue(DEFAULT_WINDOW)
        form.addRow('Sliding window (s):', self.window_spin)
        self.ip_thresh_spin = QSpinBox(); self.ip_thresh_spin.setRange(1, 100000); self.ip_thresh_spin.setValue(DEFAULT_IP_THRESHOLD)
        form.addRow('IP threshold:', self.ip_thresh_spin)
        self.ep_thresh_spin = QSpinBox(); self.ep_thresh_spin.setRange(1, 100000); self.ep_thresh_spin.setValue(DEFAULT_ENDPOINT_THRESHOLD)
        form.addRow('Endpoint threshold:', self.ep_thresh_spin)
        settings.setLayout(form)
        main.addWidget(settings)

        # Stats and tables
        mid = QHBoxLayout()
        left_box = QGroupBox('Live Summary')
        left_layout = QVBoxLayout()
        self.big_alert_label = QLabel('Status: Idle'); self.big_alert_label.setFont(QFont('Arial', 14))
        left_layout.addWidget(self.big_alert_label)
        self.progress = QProgressBar(); self.progress.setRange(0,100); self.progress.setValue(0)
        left_layout.addWidget(self.progress)
        self.summary_text = QTextEdit(); self.summary_text.setReadOnly(True); self.summary_text.setFixedHeight(140)
        left_layout.addWidget(self.summary_text)
        left_box.setLayout(left_layout)
        mid.addWidget(left_box,1)

        right_box = QGroupBox('Top Offenders')
        right_layout = QVBoxLayout()
        self.ip_table = QTableWidget(0,2); self.ip_table.setHorizontalHeaderLabels(['IP','Requests'])
        self.ep_table = QTableWidget(0,2); self.ep_table.setHorizontalHeaderLabels(['Endpoint','Requests'])
        right_layout.addWidget(QLabel('Top IPs')); right_layout.addWidget(self.ip_table)
        right_layout.addWidget(QLabel('Top Endpoints')); right_layout.addWidget(self.ep_table)
        right_box.setLayout(right_layout)
        mid.addWidget(right_box,2)
        main.addLayout(mid)

        # Event log
        bottom = QHBoxLayout()
        self.event_log = QTextEdit(); self.event_log.setReadOnly(True)
        bottom.addWidget(self.event_log,3)
        actions = QVBoxLayout()
        save_btn = QPushButton('Save Snapshot'); save_btn.clicked.connect(self._save_snapshot); actions.addWidget(save_btn)
        clear_btn = QPushButton('Clear Alerts'); clear_btn.clicked.connect(self._clear_alerts); actions.addWidget(clear_btn)
        stop_btn = QPushButton('Force Stop'); stop_btn.clicked.connect(self._force_stop); actions.addWidget(stop_btn)
        actions.addStretch(); bottom.addLayout(actions,1)
        main.addLayout(bottom)

        footer = QLabel('Defensive monitoring only - does NOT deanonymize users or bypass VPNs.')
        footer.setAlignment(Qt.AlignCenter)
        main.addWidget(footer)
        self.setLayout(main)

    # ---------------------------
    # Actions
    # ---------------------------
    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Select Access Log','','Log files (*.log *.txt);;All files (*)')
        if path:
            self.log_path = path
            self.path_input.setText(path)
            # auto-start after picking a file
            QTimer.singleShot(200, self._start_stop)

    def _start_stop(self):
        if self.worker and self.worker.is_alive():
            self._stop_worker()
            self.start_btn.setText('Start Monitoring')
            self.big_alert_label.setText('Status: Idle')
        else:
            if not self.log_path:
                QMessageBox.warning(self,'No file','Please select a log file first.')
                return
            # reset counters
            self.sliding.clear(); self.ip_counter.clear(); self.endpoint_counter.clear()
            self.event_log.clear(); self.summary_text.clear()
            self.stop_event.clear()
            self.worker = LogTailWorker(self.log_path,self.queue,self.stop_event)
            self.worker.start()
            self.start_btn.setText('Stop Monitoring')
            self.big_alert_label.setText('Status: Monitoring...')

    def _stop_worker(self):
        if self.worker:
            self.stop_event.set()
            self.worker.join(timeout=1.0)
            self.worker = None

    def _force_stop(self):
        self._stop_worker(); self.start_btn.setText('Start Monitoring'); self.big_alert_label.setText('Status: Stopped (forced)')

    def _save_snapshot(self):
        path,_ = QFileDialog.getSaveFileName(self,'Save snapshot','snapshot.txt','Text files (*.txt)')
        if path:
            with open(path,'w',encoding='utf-8') as fh:
                fh.write('--- Snapshot ' + datetime.utcnow().isoformat() + '\n')
                fh.write('Top IPs:\n')
                for ip,cnt in self.ip_counter.most_common(50): fh.write(f'{ip}: {cnt}\n')
                fh.write('\nTop endpoints:\n')
                for ep,cnt in self.endpoint_counter.most_common(50): fh.write(f'{ep}: {cnt}\n')
            QMessageBox.information(self,'Saved',f'Snapshot saved to {path}')

    def _clear_alerts(self):
        self.event_log.clear()

    def _poll(self):
        while not self.queue.empty():
            item = self.queue.get()
            if isinstance(item,tuple) and item and item[0]=='__ERROR__':
                self.event_log.append(f'ERROR: {item[1]}')
                self._stop_worker(); self.start_btn.setText('Start Monitoring'); self.big_alert_label.setText('Status: Error'); return
            ts,ip,path = item; self.sliding.append((ts,ip,path)); self.ip_counter[ip]+=1; self.endpoint_counter[path]+=1
        self._expire_events(); self._update_tables(); self._update_summary(); self._check_thresholds()

    def _expire_events(self):
        window=int(self.window_spin.value())
        cutoff=datetime.utcnow()-timedelta(seconds=window)
        while self.sliding and self.sliding[0][0]<cutoff:
            old_ts,old_ip,old_path=self.sliding.popleft()
            self.ip_counter[old_ip]-=1
            if self.ip_counter[old_ip]<=0: del self.ip_counter[old_ip]
            self.endpoint_counter[old_path]-=1
            if self.endpoint_counter[old_path]<=0: del self.endpoint_counter[old_path]

    def _update_tables(self):
        top_ips=self.ip_counter.most_common(10); self.ip_table.setRowCount(len(top_ips))
        for r,(ip,cnt) in enumerate(top_ips): self.ip_table.setItem(r,0,QTableWidgetItem(ip)); self.ip_table.setItem(r,1,QTableWidgetItem(str(cnt)))
        top_eps=self.endpoint_counter.most_common(10); self.ep_table.setRowCount(len(top_eps))
        for r,(ep,cnt) in enumerate(top_eps): self.ep_table.setItem(r,0,QTableWidgetItem(ep)); self.ep_table.setItem(r,1,QTableWidgetItem(str(cnt)))

    def _update_summary(self):
        total_events=sum(self.ip_counter.values())
        self.summary_text.setPlainText(f'Total requests: {total_events}\nUnique IPs: {len(self.ip_counter)}\nUnique endpoints: {len(self.endpoint_counter)}')
        ip_thresh=int(self.ip_thresh_spin.value()); top_ip_count=self.ip_counter.most_common(1)[0][1] if self.ip_counter else 0
        self.progress.setValue(min(100,int((top_ip_count/max(1,ip_thresh))*100)))

    def _check_thresholds(self):
        ip_thresh=int(self.ip_thresh_spin.value()); ep_thresh=int(self.ep_thresh_spin.value())
        if self.ip_counter:
            ip,cnt=self.ip_counter.most_common(1)[0]
            if cnt>=ip_thresh: self._raise_alert(f'ALERT: {cnt} reqs from IP {ip} in last {self.window_spin.value()}s')
        if self.endpoint_counter:
            ep,cnt=self.endpoint_counter.most_common(1)[0]
            if cnt>=ep_thresh: self._raise_alert(f'ALERT: {cnt} reqs to endpoint {ep} in last {self.window_spin.value()}s')

    def _raise_alert(self,msg):
        self.event_log.append(f'[{datetime.utcnow().isoformat()}] {msg}')
        self.big_alert_label.setText('! ALERT!')
        QMessageBox.warning(self,'Alert',msg)

    def _show_help(self):
        QMessageBox.information(self,'Help','Browse to select access.log, then monitoring starts automatically.\nDefensive monitoring only.')

# ---------------------------
# Main entry
# ---------------------------
if __name__ == '__main__':
    app = QApplication(sys.argv)
    w = DetectorApp()
    w.show()
    sys.exit(app.exec_())
```

---

### run_ddos_detector.py

```python
"""
Launcher for Thonny: starts the GUI in a separate process so PyQt5's event loop doesn't conflict with Thonny's shell.
Run this file inside Thonny.
"""
import subprocess
import sys
import os

script_path = os.path.join(os.path.dirname(__file__), 'ddos_detector_gui.py')

try:
    subprocess.Popen([sys.executable, script_path])
except Exception as e:
    print('Failed to launch GUI:', e)
    input('Press Enter to exit...')
```

---

### requirements.txt

```
PyQt5>=5.15
```

---

### README.md

```markdown
# Mimiisssi DDoS Detector (Safe GUI)

Safe, log-based DDoS detector GUI built with PyQt5.

## Quick start (Thonny)
1. Put `ddos_detector_gui.py` and `run_ddos_detector.py` in the same folder.
2. Install PyQt5 if needed: `pip install -r requirements.txt`.
3. Open `run_ddos_detector.py` in Thonny and press Run. The GUI will open in a new window.
4. Click Browse and pick your active access log (e.g. `/var/log/nginx/access.log`). The app will auto-start monitoring.

**Do not upload real server logs to public repos.**

## Quick start (Terminal)

```bash
pip install -r requirements.txt
python ddos_detector_gui.py
```

## Packaging (optional)
Use PyInstaller to create a single executable:

```bash
pip install pyinstaller
pyinstaller --onefile --windowed ddos_detector_gui.py
```

## License
MIT
```

---

### .gitignore

```
__pycache__/
*.pyc
venv/
.env
*.log
.DS_Store
dist/
build/
*.spec
```

---

### LICENSE (MIT)

```
MIT License

Copyright (c) 2025 <Your Name>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

[Full MIT text omitted here — use the standard MIT license text when publishing]
```

---

## Notes on the error you saw
The `SyntaxError: invalid character '\u2014'` happens when a non-ASCII punctuation (an em dash) sneaks into the source file. Some editors (or copying from web pages) replace plain hyphens with em dashes or turn straight quotes into curly quotes. Python can parse Unicode, but that character can sometimes appear outside of strings or in contexts that trigger a syntax error depending on environment or file encoding.

If you still see a similar error:
- Open the file in a plain text editor (Thonny's editor, VS Code, Notepad++).
- Replace any fancy quotes “ ” with straight quotes " and any em dashes — with simple hyphens -.
- Save the file as UTF-8.

If you want, I can update the canvas file again or generate a ZIP of the cleaned files for you to copy.
