"""Capture a synthetic UI preview without scanning any site."""

import os
from pathlib import Path
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "windows" if os.name == "nt" else "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication

from iis2bleed_radar.detection import assess_response
from iis2bleed_radar.gui import MainWindow, STYLE


app = QApplication([])
app.setStyleSheet(STYLE)
with tempfile.TemporaryDirectory() as temp:
    window = MainWindow(Path(temp) / "sessions.json")
    window.targets.setPlainText("example.test")
    window.results = [
        assess_response({"url": "https://forms.example.test/", "status": 200,
                         "headers": {"Server": "Microsoft-IIS/10.0"}, "http_version": "2",
                         "html": '<input type="hidden" name="__VIEWSTATE" value="">'}),
        assess_response({"url": "https://portal.example.test/", "status": 200,
                         "headers": {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0"},
                         "http_version": "2"}),
        assess_response({"url": "https://files.example.test/", "status": 200,
                         "headers": {"Server": "Microsoft-IIS/10.0",
                                     "Alt-Svc": 'h3=":443"'},
                         "http_version": "1.1", "http3_verified": True}),
        assess_response({"url": "https://legacy.example.test/", "status": 200,
                         "headers": {"Server": "Microsoft-IIS/10.0",
                                     "Alt-Svc": 'h3=":443"'}, "http_version": "1.1"}),
        assess_response({"url": "https://other.example.test/", "status": 200,
                         "headers": {"Server": "nginx"}, "http_version": "2"}),
    ]
    window.refresh_results()
    window.status.setText("Example results · no sites were scanned")
    window.show()
    app.processEvents()
    output = Path(__file__).resolve().parents[1] / "assets" / "app-preview.png"
    output.parent.mkdir(exist_ok=True)
    if not window.grab().save(str(output)):
        raise SystemExit("Could not save preview")
    print(output)
    window.close()
app.quit()
