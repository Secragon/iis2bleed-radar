"""Exercise a real window lifecycle without network access."""

import os
from pathlib import Path
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from iis2bleed_radar.detection import assess_response
from iis2bleed_radar.gui import MainWindow, STYLE


def main() -> None:
    with tempfile.TemporaryDirectory() as temp:
        app = QApplication([])
        app.setStyleSheet(STYLE)
        window = MainWindow(Path(temp) / "sessions.json")
        window.results = [assess_response({
            "url": "https://forms.example.test/", "status": 200,
            "headers": {"Server": "Microsoft-IIS/10.0"}, "http_version": "2",
            "html": '<input type="hidden" name="__VIEWSTATE" value="">',
        })]
        window.refresh_results()
        assert window.table.rowCount() == 1
        assert window.table.columnCount() == 7
        assert window.table.item(0, 5).text() == "High risk — Web Forms"
        assert window.table.item(0, 6).text() == "High risk — ASP.NET"
        assert window.metric_label.text() == "IIS sites 1/1"
        window.show()
        QTimer.singleShot(200, window.close)
        QTimer.singleShot(350, app.quit)
        app.exec()


if __name__ == "__main__":
    main()
