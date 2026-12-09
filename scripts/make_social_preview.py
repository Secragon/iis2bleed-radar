"""Create the GitHub social card using the established Radar layout."""

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "windows" if os.name == "nt" else "offscreen")

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QFont, QImage, QLinearGradient, QPainter, QPen, QRadialGradient
from PySide6.QtWidgets import QApplication


def font(size: int, weight: int = 400) -> QFont:
    value = QFont("Segoe UI", size)
    value.setWeight(QFont.Weight(weight))
    return value


def main() -> None:
    app = QApplication([])
    root = Path(__file__).resolve().parents[1]
    image = QImage(1280, 640, QImage.Format.Format_ARGB32)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    background = QLinearGradient(0, 0, 1280, 640)
    background.setColorAt(0, QColor("#f7f9fc"))
    background.setColorAt(0.55, QColor("#f3f5fc"))
    background.setColorAt(1, QColor("#eee8f5"))
    painter.fillRect(image.rect(), background)
    blush = QRadialGradient(70, 595, 330)
    blush.setColorAt(0, QColor(211, 199, 230, 70))
    blush.setColorAt(1, QColor(211, 199, 230, 0))
    painter.fillRect(image.rect(), blush)

    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(QPen(QColor("#d9d5ea"), 2))
    for radius in (180, 260, 340, 420):
        painter.drawEllipse(QRectF(1150 - radius, 320 - radius,
                                   radius * 2, radius * 2))

    icon = QImage(str(root / "iis2bleed_radar" / "app-icon.png"))
    if icon.isNull():
        raise SystemExit("Missing app icon")
    icon = icon.scaled(296, 296, Qt.AspectRatioMode.KeepAspectRatio,
                       Qt.TransformationMode.SmoothTransformation)
    painter.setPen(Qt.PenStyle.NoPen)
    for offset, alpha in ((20, 10), (13, 16), (7, 24)):
        painter.setBrush(QColor(48, 41, 79, alpha))
        painter.drawRoundedRect(QRectF(110 + offset, 178 + offset,
                                       296, 296), 73, 73)
    painter.drawImage(110, 178, icon)

    painter.setPen(QColor("#29243d"))
    painter.setFont(font(66, 700))
    painter.drawText(QRectF(457, 196, 750, 92), Qt.AlignmentFlag.AlignVCenter,
                     "IIS2Bleed")
    painter.drawText(QRectF(457, 292, 750, 92), Qt.AlignmentFlag.AlignVCenter,
                     "Radar")
    painter.setPen(QColor("#6d6c84"))
    painter.setFont(font(29))
    painter.drawText(QRectF(461, 420, 745, 55), Qt.AlignmentFlag.AlignVCenter,
                     "Find IIS sites. Prioritize exposure.")

    painter.setPen(QPen(QColor("#9cb7ee"), 8, Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap))
    painter.drawLine(464, 510, 578, 510)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#8d254d"))
    painter.drawEllipse(QRectF(598, 502, 16, 16))

    painter.end()
    output = root / "assets" / "social-preview.png"
    output.parent.mkdir(exist_ok=True)
    if not image.save(str(output)):
        raise SystemExit("Could not save social preview")
    print(output)
    app.quit()


if __name__ == "__main__":
    main()
