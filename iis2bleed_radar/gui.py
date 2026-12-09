"""IIS2Bleed Radar desktop UI, modeled on the earlier Radar applications."""

import csv
from datetime import datetime
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from urllib.parse import urlsplit
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from threading import Event

from PySide6.QtCore import QEasingCurve, QStandardPaths, Qt, QThread, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import QColor, QIcon
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QDialogButtonBox, QDoubleSpinBox,
    QFileDialog, QFormLayout, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QSpinBox, QTableWidget, QTableWidgetItem,
    QToolButton, QVBoxLayout, QWidget,
)

from .collector import RequestPacer, collect_site
from .detection import assess_response
from .discovery import COMMON_NAMES, discover_endpoints, parse_inputs, wildcard_page_match
from .network import Stopped
from .site_identity import group_site_results


STYLE = """
QWidget { background: #f8f9fc; color: #29313e; font-family: 'Segoe UI', sans-serif; font-size: 13px; }
QMainWindow { background: #f8f9fc; }
QLabel#title { font-size: 24px; font-weight: 700; color: #272b36; }
QLabel#metric { color: #58677a; font-size: 15px; font-weight: 550; }
QLabel#status { color: #5b6878; }
QGroupBox { background: #ffffff; border: 1px solid #e0e5ee; border-radius: 12px;
            margin-top: 12px; padding: 15px 12px 10px; font-weight: 650; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; color: #3b4355; }
QPlainTextEdit, QLineEdit, QSpinBox, QDoubleSpinBox, QListWidget {
    background: #ffffff; border: 1px solid #d5ddea; border-radius: 7px; padding: 6px;
    selection-background-color: #e7e0f3; }
QPlainTextEdit:focus, QLineEdit:focus { border-color: #a48abf; }
QPushButton { background: #ebeefa; color: #3e4b67; border: 1px solid #d9e0ef;
              padding: 7px 12px; border-radius: 7px; font-weight: 600; }
QPushButton:hover { background: #e0e6f5; }
QPushButton:disabled { color: #a5aebb; background: #f0f3f6; border-color: #e4e9ee; }
QPushButton#primary { background: #8d254d; color: #ffffff; border: none; font-weight: 700; }
QPushButton#primary:hover { background: #76203f; }
QPushButton#pauseButton:checked { background: #fff0cf; color: #7d5a19; border-color: #e7ce85; }
QPushButton#stopButton { background: #fae8e7; color: #9c3d3b; border-color: #edccca; }
QPushButton#drawerButton { background: #f1f5fb; border-color: #dce5ef; }
QCheckBox { spacing: 7px; }
QCheckBox::indicator { width: 16px; height: 16px; }
QTableWidget { background: #ffffff; alternate-background-color: #fafbfe; border: 1px solid #e0e5ee;
               gridline-color: #edf0f5; selection-background-color: #ece5f6; selection-color: #29313e; }
QHeaderView::section { background: #edf1f8; color: #536176; border: none; padding: 8px; font-weight: 650; }
QProgressBar { background: #e8ecf3; border: none; border-radius: 3px; min-height: 6px; max-height: 6px; }
QProgressBar::chunk { background: #8d254d; border-radius: 3px; }
QToolButton#helpButton { background: #e9f2ff; color: #456b96; border: 1px solid #cfdef2;
                         border-radius: 11px; font-size: 12px; font-weight: 800; }
"""

TIER_COLORS = {
    4: ("#f9e3e9", "#8d2544"),
    3: ("#fff0e3", "#965328"),
    2: ("#fff4d8", "#8b681e"),
    1: ("#ece9f6", "#5c4c7e"),
    0: ("#f2f3f6", "#6e7683"),
}

NEMESIIS_COLORS = {
    3: ("#f9e3e9", "#8d2544"),
    2: ("#fff0e3", "#965328"),
    1: ("#fff4d8", "#8b681e"),
    0: ("#f2f3f6", "#6e7683"),
}

TABLE_COLUMNS_CLOSED = {1: 65, 2: 85, 3: 150, 4: 180, 5: 170, 6: 215}
TABLE_COLUMNS_DRAWER = {1: 55, 2: 65, 3: 100, 4: 115, 5: 110, 6: 150}


class ScanThread(QThread):
    result_ready = Signal(dict)
    journal_line = Signal(str)
    phase = Signal(str)
    progress = Signal(int, int)
    completed = Signal(str)

    def __init__(self, inputs: list[str], *, use_public: bool, use_common: bool,
                 common_names: tuple[str, ...], use_tls_names: bool,
                 extra_ports: tuple[int, ...], recursive_dns: bool,
                 all_addresses: bool,
                 workers: int, timeout: float, interval: float,
                 verify_tls: bool, check_h2: bool, check_h3: bool,
                 read_page: bool,
                 crawl: bool,
                 parent: QWidget) -> None:
        super().__init__(parent)
        self.inputs = inputs
        self.use_public = use_public
        self.use_common = use_common
        self.common_names = common_names
        self.use_tls_names = use_tls_names
        self.extra_ports = extra_ports
        self.recursive_dns = recursive_dns
        self.all_addresses = all_addresses
        self.workers = workers
        self.timeout = timeout
        self.interval = interval
        self.verify_tls = verify_tls
        self.check_h2 = check_h2
        self.check_h3 = check_h3
        self.read_page = read_page
        self.crawl = crawl
        self.pause_event = Event()
        self.pause_event.set()
        self.stop_event = Event()

    def run(self) -> None:
        try:
            def proceed() -> bool:
                while not self.pause_event.is_set() and not self.stop_event.is_set():
                    time.sleep(0.1)
                return not self.stop_event.is_set()

            self.phase.emit("Discovering sites…")
            endpoints = discover_endpoints(
                self.inputs, use_public=self.use_public, use_common=self.use_common,
                common_names=self.common_names, use_tls_names=self.use_tls_names,
                extra_ports=self.extra_ports, recursive_dns=self.recursive_dns,
                all_addresses=self.all_addresses,
                workers=self.workers, timeout=self.timeout, interval=self.interval,
                verify_tls=self.verify_tls, proceed=proceed,
                log=self.journal_line.emit,
            )
            self.journal_line.emit(f"{len(endpoints)} candidate addresses from {len(self.inputs)} inputs.")
            pacer = RequestPacer(self.interval)
            wildcard_baselines = {}
            for root, probe in sorted({(item.wildcard_root, item.wildcard_probe)
                                       for item in endpoints if item.wildcard_probe}):
                if not proceed():
                    raise Stopped()
                for scheme in ("https", "http"):
                    baseline = collect_site(f"{scheme}://{probe}/", timeout=self.timeout,
                                            verify_tls=self.verify_tls,
                                            scope_roots=(probe,), check_h2=self.check_h2,
                                            check_h3=self.check_h3,
                                            read_page=self.read_page, pacer=pacer)
                    wildcard_baselines[(root, scheme)] = baseline
            wildcard_ports = set()
            for endpoint in endpoints:
                if endpoint.wildcard_ambiguous:
                    parsed = urlsplit(endpoint.url)
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    wildcard_ports.update((ip, port) for ip in endpoint.ips)
            reachable = {}
            for address, port in sorted(wildcard_ports):
                if not proceed():
                    raise Stopped()
                try:
                    with socket.create_connection((address, port), timeout=self.timeout):
                        reachable[(address, port)] = True
                except OSError:
                    reachable[(address, port)] = False
            pending = []
            completed = 0
            for endpoint in endpoints:
                if not endpoint.ips:
                    if "input" in endpoint.source:
                        result = assess_response({"url": endpoint.url, "error": "DNS unresolved"})
                        result.update(source=list(endpoint.source), dns=endpoint.dns,
                                      scope_roots=list(endpoint.scope_roots), ips=[])
                        self.result_ready.emit(result)
                    completed += 1
                    continue
                parsed = urlsplit(endpoint.url)
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                if (endpoint.wildcard_ambiguous and endpoint.ips and
                        all(reachable.get((ip, port)) is False for ip in endpoint.ips)):
                    self.journal_line.emit(f"Wildcard DNS port unavailable: {endpoint.url}")
                    completed += 1
                    continue
                pending.append(endpoint)
            self.progress.emit(completed, len(endpoints))
            self.phase.emit("Checking ordinary pages…")
            running = {}
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                while pending or running:
                    if self.stop_event.is_set():
                        pending.clear()
                    while (pending and len(running) < self.workers and
                           self.pause_event.is_set() and not self.stop_event.is_set()):
                        endpoint = pending.pop(0)
                        future = pool.submit(collect_site, endpoint.url, timeout=self.timeout,
                                             verify_tls=self.verify_tls,
                                             scope_roots=endpoint.scope_roots,
                                             connect_ip=endpoint.connect_ip,
                                             check_h2=self.check_h2,
                                             check_h3=self.check_h3,
                                             read_page=self.read_page,
                                             crawl=self.crawl, pacer=pacer,
                                             proceed=proceed)
                        running[future] = endpoint
                    if not running:
                        if pending:
                            time.sleep(0.1)
                            continue
                        break
                    done, _ = wait(tuple(running), timeout=0.1, return_when=FIRST_COMPLETED)
                    for future in done:
                        endpoint = running.pop(future)
                        completed += 1
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = assess_response({"url": endpoint.url, "error": type(exc).__name__})
                            result["connect_ip"] = endpoint.connect_ip
                        result["source"] = list(endpoint.source)
                        result["dns"] = endpoint.dns
                        result["scope_roots"] = list(endpoint.scope_roots)
                        result["ips"] = list(endpoint.ips)
                        result["wildcard_ambiguous"] = endpoint.wildcard_ambiguous
                        if endpoint.wildcard_root and wildcard_page_match(
                                result, wildcard_baselines.get((
                                    endpoint.wildcard_root,
                                    urlsplit(endpoint.url).scheme))):
                            self.journal_line.emit(f"Wildcard page, not a separate site: {endpoint.url}")
                            self.progress.emit(completed, len(endpoints))
                            continue
                        if result["http_status"] is not None or "input" in endpoint.source:
                            self.result_ready.emit(result)
                        else:
                            self.journal_line.emit(f"No web response: {endpoint.url}")
                        self.progress.emit(completed, len(endpoints))
            self.completed.emit("Stopped" if self.stop_event.is_set() else "Done")
        except Stopped:
            self.completed.emit("Stopped")
        except Exception as exc:
            self.completed.emit(f"Failed: {type(exc).__name__}: {exc}")


class MainWindow(QMainWindow):
    def __init__(self, history_path: Path | None = None) -> None:
        super().__init__()
        self.setWindowTitle("IIS2Bleed Radar")
        self.resize(1280, 780)
        self.setMinimumSize(820, 560)
        icon = Path(__file__).with_name("app-icon.ico")
        if icon.exists():
            self.setWindowIcon(QIcon(str(icon)))
        self.thread: ScanThread | None = None
        self.close_when_done = False
        self.results: list[dict] = []
        self.row_results: dict[int, dict] = {}
        self.common_names = list(COMMON_NAMES)
        self.run_started = ""
        self.last_inputs: list[str] = []
        self.history_path = history_path or Path(
            QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation)
        ) / "sessions.json"
        self.sessions = self._read_history()
        self._build_ui()

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(8)

        top = QHBoxLayout()
        title = QLabel("IIS2Bleed Radar")
        title.setObjectName("title")
        top.addWidget(title, 1)
        more = QPushButton("More options  ↗")
        more.clicked.connect(self.open_advanced)
        top.addWidget(more)
        self.history_button = QPushButton("History")
        self.history_button.clicked.connect(self.open_history)
        top.addWidget(self.history_button)
        self.export_button = QPushButton("Export")
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self.export)
        top.addWidget(self.export_button)
        root.addLayout(top)

        config = QGridLayout()
        config.setHorizontalSpacing(10)
        target_box = QGroupBox("Domains and URLs")
        target_layout = QVBoxLayout(target_box)
        self.targets = QPlainTextEdit()
        self.targets.setPlaceholderText("One domain or URL per line\nexample.com\nhttps://app.example.com/")
        self.targets.setFixedHeight(100)
        target_layout.addWidget(self.targets)
        load = QPushButton("Load list…")
        load.clicked.connect(self.import_targets)
        target_layout.addWidget(load)
        config.addWidget(target_box, 0, 0, Qt.AlignmentFlag.AlignTop)

        discovery_box = QGroupBox("Discovery")
        discovery_layout = QVBoxLayout(discovery_box)
        self.public = self._option(discovery_layout, "Find public subdomains", True,
            "Read the same public certificate and host indexes as PHP2Shell Radar. Candidate names are validated with DNS and ordinary pages.")
        self.common = self._option(discovery_layout, f"Check {len(COMMON_NAMES)} subdomains", True,
            "Use the same editable DNS name list as PHP2Shell Radar.")
        self.extra = self._option(discovery_layout, "Check other web ports", False,
            "Check additional ports on discovered hosts. Configure the ports in More options.")
        config.addWidget(discovery_box, 0, 1, Qt.AlignmentFlag.AlignTop)

        detection_box = QGroupBox("IIS detection")
        detection_layout = QVBoxLayout(detection_box)
        detection_layout.addWidget(QLabel("✓ IIS and ASP.NET clues"))
        detection_layout.addWidget(QLabel("✓ H2 and H3 signals"))
        detection_layout.addWidget(QLabel("✓ Web Forms page markers"))
        detection_layout.addStretch()
        config.addWidget(detection_box, 0, 2, Qt.AlignmentFlag.AlignTop)
        for column in range(3):
            config.setColumnStretch(column, 1)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)
        left_layout.addLayout(config)
        left_layout.addSpacing(15)

        results = QWidget()
        result_layout = QVBoxLayout(results)
        result_layout.setContentsMargins(0, 0, 0, 0)
        result_layout.setSpacing(8)
        actions = QHBoxLayout()
        self.start_button = QPushButton("Scan")
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(self.start_scan)
        actions.addWidget(self.start_button)
        self.pause_button = QPushButton("Pause")
        self.pause_button.setObjectName("pauseButton")
        self.pause_button.setCheckable(True)
        self.pause_button.setEnabled(False)
        self.pause_button.clicked.connect(self.pause_scan)
        actions.addWidget(self.pause_button)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setObjectName("stopButton")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_scan)
        actions.addWidget(self.stop_button)
        actions.addStretch()
        self.metric_label = QLabel("IIS sites 0/0")
        self.metric_label.setObjectName("metric")
        actions.addWidget(self.metric_label)
        self.show_other = QCheckBox("Show other sites")
        self.show_other.setChecked(True)
        self.show_other.toggled.connect(self.refresh_results)
        actions.addWidget(self.show_other)
        result_layout.addLayout(actions)

        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("All discovered sites"))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search all sites…")
        self.search.textChanged.connect(self.refresh_results)
        search_row.addWidget(self.search, 1)
        result_layout.addLayout(search_row)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Address", "HTTP", "IIS", "Protocols", "ASP.NET", "IIS2Bleed", "NemesIIS"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(35)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in TABLE_COLUMNS_CLOSED.items():
            self.table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
            self.table.setColumnWidth(col, width)
        self.table.cellClicked.connect(self.copy_address)
        self.table.cellDoubleClicked.connect(self.show_details)
        result_layout.addWidget(self.table, 1)
        bottom = QHBoxLayout()
        self.status = QLabel("Ready")
        self.status.setObjectName("status")
        bottom.addWidget(self.status, 1)
        self.journal_button = QPushButton("Journal  ›")
        self.journal_button.setObjectName("drawerButton")
        self.journal_button.setCheckable(True)
        self.journal_button.setToolTip("Show or hide the detailed scan activity.")
        self.journal_button.toggled.connect(self.toggle_journal)
        bottom.addWidget(self.journal_button)
        result_layout.addLayout(bottom)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        result_layout.addWidget(self.progress)

        body = QHBoxLayout()
        body.setSpacing(8)
        left_layout.addWidget(results, 1)
        body.addWidget(left, 1)
        self.drawer = QWidget()
        self.drawer.setFixedWidth(0)
        drawer_layout = QVBoxLayout(self.drawer)
        drawer_layout.setContentsMargins(12, 10, 4, 0)
        drawer_layout.addWidget(QLabel("Activity journal"))
        self.journal = QPlainTextEdit()
        self.journal.setReadOnly(True)
        self.journal.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.journal.setMaximumBlockCount(1500)
        drawer_layout.addWidget(self.journal)
        body.addWidget(self.drawer)
        root.addLayout(body, 1)
        self.animation = QVariantAnimation(self)
        self.animation.valueChanged.connect(lambda width: self.drawer.setFixedWidth(int(width)))
        self.animation.setDuration(220)
        self.animation.setEasingCurve(QEasingCurve.Type.OutCubic)

        self.advanced = QDialog(self)
        self.advanced.setWindowTitle("More options")
        advanced_layout = QVBoxLayout(self.advanced)
        extras = QGroupBox("Discovery extras")
        extras_layout = QVBoxLayout(extras)
        edit_names = QPushButton("Edit DNS names…")
        edit_names.clicked.connect(self.edit_names)
        extras_layout.addWidget(edit_names)
        self.tls_names = QCheckBox("Read names from TLS certificates")
        self.tls_names.setChecked(True)
        extras_layout.addWidget(self.tls_names)
        self.recursive_dns = QCheckBox("Check deeper subdomains")
        self.recursive_dns.setToolTip("One extra DNS level, up to 20 parents and 50 names per parent.")
        extras_layout.addWidget(self.recursive_dns)
        self.all_addresses = QCheckBox("Check every IP address")
        self.all_addresses.setToolTip("Check each DNS address with the original Host and TLS SNI name.")
        extras_layout.addWidget(self.all_addresses)
        self.crawl = QCheckBox("Check pages within each site")
        self.crawl.setToolTip("Follow ordinary same-site links, robots.txt and sitemap.xml, up to 12 pages. Forms are not submitted.")
        extras_layout.addWidget(self.crawl)
        extras_layout.addWidget(QLabel("Additional ports"))
        self.ports = QLineEdit("8080, 8443")
        extras_layout.addWidget(self.ports)
        behavior = QGroupBox("Scan behavior")
        behavior_layout = QFormLayout(behavior)
        self.verify_tls = QCheckBox("Verify TLS certificates")
        self.verify_tls.setChecked(True)
        behavior_layout.addRow(self.verify_tls)
        self.verify_h2 = QCheckBox("Verify HTTP/2 with TLS ALPN")
        self.verify_h2.setChecked(True)
        self.verify_h2.setToolTip("Use a standard TLS handshake to check whether the endpoint selects h2.")
        behavior_layout.addRow(self.verify_h2)
        self.verify_h3 = QCheckBox("Verify advertised HTTP/3 with QUIC")
        self.verify_h3.setChecked(True)
        self.verify_h3.setToolTip("When Alt-Svc advertises H3 on the same host, use a standard QUIC handshake to check whether it selects h3. No HTTP request is sent.")
        behavior_layout.addRow(self.verify_h3)
        self.read_page = QCheckBox("Use ASP.NET and Web Forms page markers")
        self.read_page.setChecked(True)
        self.read_page.setToolTip("Read bounded normal page HTML for rendered Web Forms markers and ASP.NET resources.")
        behavior_layout.addRow(self.read_page)
        self.read_page.toggled.connect(self.crawl.setEnabled)
        self.workers = QSpinBox()
        self.workers.setRange(1, 32)
        self.workers.setValue(8)
        behavior_layout.addRow("Concurrent checks", self.workers)
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(3, 15)
        self.timeout.setValue(7)
        self.timeout.setSuffix(" s")
        behavior_layout.addRow("Timeout", self.timeout)
        self.interval = QDoubleSpinBox()
        self.interval.setRange(0.1, 10.0)
        self.interval.setValue(0.35)
        self.interval.setSingleStep(0.1)
        self.interval.setSuffix(" s")
        self.interval.setToolTip("Minimum pause between ordinary web requests to the same host.")
        behavior_layout.addRow("Request interval", self.interval)
        columns = QHBoxLayout()
        columns.setSpacing(12)
        columns.addWidget(extras, 1)
        columns.addWidget(behavior, 1)
        advanced_layout.addLayout(columns, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.advanced.reject)
        advanced_layout.addWidget(buttons)
        self.advanced.resize(940, 470)

    def _option(self, layout: QVBoxLayout, label: str, checked: bool, help_text: str) -> QCheckBox:
        row = QWidget()
        line = QHBoxLayout(row)
        line.setContentsMargins(8, 0, 0, 0)
        checkbox = QCheckBox(label)
        checkbox.setChecked(checked)
        checkbox.setToolTip(help_text)
        line.addWidget(checkbox)
        line.addStretch()
        help_button = QToolButton()
        help_button.setObjectName("helpButton")
        help_button.setText("?")
        help_button.setFixedSize(22, 22)
        help_button.setToolTip(help_text)
        line.addWidget(help_button)
        layout.addWidget(row)
        return checkbox

    def open_advanced(self) -> None:
        self.advanced.exec()

    def import_targets(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Load domains or URLs", "", "Text lists (*.txt *.csv);;All files (*)"
        )
        if not path:
            return
        try:
            source = Path(path)
            if source.stat().st_size > 1_000_000:
                raise ValueError("The list exceeds 1 MB.")
            self.targets.setPlainText(source.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Load failed", str(exc))

    def edit_names(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Edit DNS names")
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel("One DNS name per line, as in PHP2Shell Radar."))
        editor = QPlainTextEdit("\n".join(self.common_names))
        layout.addWidget(editor)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.resize(400, 350)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            names = list(dict.fromkeys(editor.toPlainText().lower().split()))
            if not names or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", name) or ".." in name
                for name in names
            ):
                QMessageBox.warning(self, "Invalid DNS names", "Enter valid DNS names, one per line.")
                return
            self.common_names = names
            self.common.setText(f"Check {len(names)} subdomains")

    def _extra_ports(self) -> tuple[int, ...]:
        if not self.extra.isChecked():
            return ()
        values = [value for value in re.split(r"[,\s]+", self.ports.text().strip()) if value]
        if not values or any(
            not value.isdecimal() or not 1 <= int(value) <= 65535 for value in values
        ):
            raise ValueError("Enter additional ports between 1 and 65535.")
        return tuple(dict.fromkeys(int(value) for value in values))

    def start_scan(self) -> None:
        if self.thread is not None and self.thread.isRunning():
            return
        try:
            inputs = parse_inputs(self.targets.toPlainText())
            ports = self._extra_ports()
        except ValueError as exc:
            QMessageBox.warning(self, "Check inputs", str(exc))
            return
        self.results = []
        self.last_inputs = inputs
        self.run_started = datetime.now().astimezone().isoformat(timespec="seconds")
        self.journal.clear()
        self.refresh_results()
        self.progress.setValue(0)
        self.start_button.setEnabled(False)
        self.pause_button.setEnabled(True)
        self.stop_button.setEnabled(True)
        self.history_button.setEnabled(False)
        self.export_button.setEnabled(False)
        self.thread = ScanThread(
            inputs, use_public=self.public.isChecked(), use_common=self.common.isChecked(),
            common_names=tuple(self.common_names), use_tls_names=self.tls_names.isChecked(),
            extra_ports=ports, recursive_dns=self.recursive_dns.isChecked(),
            all_addresses=self.all_addresses.isChecked(),
            workers=self.workers.value(), timeout=self.timeout.value(),
            interval=self.interval.value(), verify_tls=self.verify_tls.isChecked(),
            check_h2=self.verify_h2.isChecked(), check_h3=self.verify_h3.isChecked(),
            read_page=self.read_page.isChecked(),
            crawl=self.crawl.isChecked() and self.read_page.isChecked(), parent=self,
        )
        self.thread.result_ready.connect(self.on_result)
        self.thread.journal_line.connect(self.journal.appendPlainText)
        self.thread.phase.connect(self.status.setText)
        self.thread.progress.connect(self.on_progress)
        self.thread.completed.connect(self.on_completed)
        self.thread.finished.connect(self.thread_done)
        self.thread.start()

    def pause_scan(self) -> None:
        if self.thread is None:
            return
        if self.pause_button.isChecked():
            self.thread.pause_event.clear()
            self.pause_button.setText("Resume")
            self.status.setText("Paused after current requests…")
        else:
            self.thread.pause_event.set()
            self.pause_button.setText("Pause")
            self.status.setText("Checking ordinary pages…")

    def stop_scan(self) -> None:
        if self.thread is None:
            return
        self.thread.stop_event.set()
        self.thread.pause_event.set()
        self.pause_button.setChecked(False)
        self.pause_button.setEnabled(False)
        self.stop_button.setEnabled(False)
        self.status.setText("Stopping after current requests…")

    def on_result(self, result: dict) -> None:
        self.results.append(result)
        self.refresh_results()
        self.export_button.setEnabled(True)

    def on_progress(self, current: int, total: int) -> None:
        self.progress.setMaximum(max(1, total))
        self.progress.setValue(current)
        self.status.setText(f"Checked {current}/{total} candidate addresses")

    def on_completed(self, status: str) -> None:
        self.status.setText(f"{status}. {len(group_site_results(self.results))} websites recorded.")
        self._save_history(status)

    def thread_done(self) -> None:
        old_thread = self.thread
        self.thread = None
        if old_thread:
            old_thread.deleteLater()
        self.start_button.setEnabled(True)
        self.pause_button.setEnabled(False)
        self.pause_button.setChecked(False)
        self.pause_button.setText("Pause")
        self.stop_button.setEnabled(False)
        self.history_button.setEnabled(True)
        if self.close_when_done:
            self.close()

    def refresh_results(self) -> None:
        query = self.search.text().lower().strip()
        grouped = group_site_results(self.results)
        visible = [r for r in grouped if query in r["url"].lower() or
                   query in r["label"].lower() or
                   query in r.get("nemesiis_label", "").lower() or any(
                       query in url.lower() for url in r.get("variants", ()))]
        identified = sorted((r for r in visible if r["iis"]),
                            key=lambda r: (-r["tier"], r["url"]))
        other = sorted((r for r in visible if not r["iis"]), key=lambda r: r["url"])
        self.table.setRowCount(0)
        self.row_results.clear()
        for result in identified:
            self._add_row(result)
        if other and self.show_other.isChecked():
            header_row = self.table.rowCount()
            self.table.insertRow(header_row)
            self.table.setSpan(header_row, 0, 1, 7)
            header = QTableWidgetItem("Other discovered sites · IIS not detected")
            header.setBackground(QColor("#edf1f8"))
            header.setForeground(QColor("#526176"))
            self.table.setItem(header_row, 0, header)
            for result in other:
                self._add_row(result)
        reached = sum(r.get("http_status") is not None for r in grouped)
        iis_sites = sum(r["iis"] for r in grouped)
        self.metric_label.setText(f"IIS sites {iis_sites}/{reached}")

    def _row_values(self, result: dict) -> list[str]:
        protocols = list(result["protocols_verified"])
        if result["h3_advertised"]:
            protocols.append("H3 advertised")
        if not protocols:
            version = result.get("http_version", "")
            protocols.append(f"{version} observed" if version else "—")
        generic = any(item["signal"] == "aspnet_generic" for item in
                      result.get("nemesiis_evidence", result["evidence"]))
        aspnet_version = result.get("aspnet_version", "")
        mvc_version = result.get("aspnet_mvc_version", "")
        if result["web_forms"]:
            aspnet = "Web Forms"
        elif result["aspnet_framework"] or result.get("nemesiis_classic"):
            aspnet = "Framework"
        elif generic:
            aspnet = "Possible"
        else:
            aspnet = "—"
        versions = [aspnet_version] if aspnet_version else []
        if mvc_version:
            versions.append(f"MVC {mvc_version}")
        if versions:
            aspnet += f" ({'; '.join(versions)})"
        status = result.get("http_status")
        address = result["url"] + (f" [IP {result['connect_ip']}]" if result.get("connect_ip") else "")
        return [address, str(status) if status is not None else "—",
                "Detected" if result["iis"] else "—", " · ".join(protocols),
                aspnet, result["label"], result.get("nemesiis_label", "Unconfirmed")]

    def _add_row(self, result: dict) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.row_results[row] = result
        for col, value in enumerate(self._row_values(result)):
            cell = QTableWidgetItem(value)
            cell.setToolTip(value)
            if col == 5:
                background, foreground = TIER_COLORS[result["tier"]]
            elif col == 6:
                background, foreground = NEMESIIS_COLORS[result.get("nemesiis_tier", 0)]
            else:
                background = foreground = None
            if background is not None:
                cell.setBackground(QColor(background))
                cell.setForeground(QColor(foreground))
                font = cell.font()
                font.setBold(True)
                cell.setFont(font)
            self.table.setItem(row, col, cell)

    def copy_address(self, row: int, _column: int) -> None:
        result = self.row_results.get(row)
        if result:
            QApplication.clipboard().setText(result["url"])

    def show_details(self, row: int, _column: int) -> None:
        result = self.row_results.get(row)
        if not result:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Site details")
        dialog.resize(640, 430)
        layout = QVBoxLayout(dialog)
        details = QPlainTextEdit()
        details.setReadOnly(True)
        lines = [result["url"], "IIS2Bleed: " + result["label"],
                 "NemesIIS: " + result.get("nemesiis_label", "Unconfirmed"), "", "Evidence:"]
        if (result.get("nemesiis_evidence_url") and
                result["nemesiis_evidence_url"] != result["url"]):
            lines.extend(["NemesIIS evidence from: " + result["nemesiis_evidence_url"], ""])
            lines.extend(f"• {item['detail']} ({item['strength']})"
                         for item in result.get("nemesiis_evidence", ()))
            lines.append("")
        if result.get("pages_checked"):
            lines.extend(["", f"Pages checked: {result['pages_checked']}"])
            if result.get("entry_url") and result["entry_url"] != result["url"]:
                lines.append("Starting page: " + result["entry_url"])
            if result.get("crawl_partial"):
                lines.append("Page limit reached; additional links were not checked.")
        if result.get("connect_ip"):
            lines.extend(["", "Connected IP: " + result["connect_ip"]])
        if len(result.get("variants", ())) > 1:
            lines.extend(["", "Address variants:", *result["variants"], ""])
        lines.extend(f"• {item['detail']} ({item['strength']})" for item in result["evidence"])
        if not result["evidence"]:
            lines.append("• No IIS or ASP.NET evidence on the observed page")
        lines.extend(["", "NemesIIS is a platform review cue, not a vulnerability verdict."
                      " Public headers cannot establish patch status; confirm the System.Web.dll"
                      " build on the server."])
        if result.get("error"):
            lines.extend(["", "Error: " + result["error"]])
        lines.extend(["", result["limitation"]])
        details.setPlainText("\n".join(lines))
        layout.addWidget(details)
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(dialog.reject)
        layout.addWidget(close)
        dialog.exec()

    def toggle_journal(self, opened: bool) -> None:
        self.animation.stop()
        for column, width in (TABLE_COLUMNS_DRAWER if opened else TABLE_COLUMNS_CLOSED).items():
            self.table.setColumnWidth(column, width)
        self.animation.setStartValue(self.drawer.width())
        width = self.journal_width() if opened else 0
        self.animation.setEndValue(width)
        self.journal_button.setText("Hide journal  ‹" if opened else "Journal  ›")
        if self.isVisible():
            self.animation.start()
        else:
            self.drawer.setFixedWidth(width)

    def journal_width(self) -> int:
        return min(600, max(360, int(self.width() * 0.45)))

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if (hasattr(self, "drawer") and hasattr(self, "journal_button") and
                self.journal_button.isChecked()):
            self.animation.stop()
            self.drawer.setFixedWidth(self.journal_width())

    def export(self) -> None:
        if not self.results:
            return
        path, selected_filter = QFileDialog.getSaveFileName(
            self, "Export results", "iis2bleed-results.csv",
            "CSV files (*.csv);;JSON files (*.json)",
        )
        if not path:
            return
        try:
            if selected_filter.startswith("JSON") or path.lower().endswith(".json"):
                Path(path).write_text(json.dumps({"results": group_site_results(self.results)}, indent=2,
                                                 ensure_ascii=False), encoding="utf-8")
            else:
                with Path(path).open("w", encoding="utf-8-sig", newline="") as handle:
                    writer = csv.writer(handle)
                    writer.writerow(["Address", "HTTP", "IIS", "Protocols", "ASP.NET",
                                     "IIS2Bleed", "NemesIIS"])
                    writer.writerows(self._row_values(result) for result in group_site_results(self.results))
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))

    def _read_history(self) -> list[dict]:
        try:
            if self.history_path.stat().st_size > 5_000_000:
                return []
            data = json.loads(self.history_path.read_text(encoding="utf-8"))
            return data[:20] if isinstance(data, list) else []
        except (OSError, ValueError, TypeError):
            return []

    def _save_history(self, status: str) -> None:
        record = {"started": self.run_started, "status": status,
                  "inputs": self.last_inputs, "results": self.results}
        self.sessions.insert(0, record)
        self.sessions = self.sessions[:20]
        try:
            self.history_path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.history_path.with_suffix(".tmp")
            temp.write_text(json.dumps(self.sessions, ensure_ascii=False), encoding="utf-8")
            temp.replace(self.history_path)
        except OSError as exc:
            self.journal.appendPlainText(f"History could not be saved: {exc}")

    def open_history(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Saved sessions")
        dialog.resize(620, 400)
        layout = QVBoxLayout(dialog)
        sessions = QListWidget()
        for record in self.sessions:
            sessions.addItem(f"{record.get('started', '')}  ·  "
                             f"{len(record.get('results', []))} sites  ·  {record.get('status', '')}")
        layout.addWidget(sessions)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Open | QDialogButtonBox.StandardButton.Close
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted and sessions.currentRow() >= 0:
            record = self.sessions[sessions.currentRow()]
            self.results = record.get("results", [])
            self.targets.setPlainText("\n".join(record.get("inputs", [])))
            self.refresh_results()
            self.export_button.setEnabled(bool(self.results))
            self.status.setText(f"Loaded session from {record.get('started', '')}")

    def closeEvent(self, event) -> None:
        if self.thread is not None and self.thread.isRunning():
            self.close_when_done = True
            self.stop_scan()
            event.ignore()
            return
        super().closeEvent(event)


def main() -> None:
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    if os.environ.get("IIS2BLEED_RADAR_SMOKE") == "1":
        QTimer.singleShot(300, app.quit)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
