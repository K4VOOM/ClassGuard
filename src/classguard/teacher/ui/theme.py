"""Light and dark colors taken from the Figma screens."""

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Colors:
    window: str
    surface: str
    text: str
    muted: str
    line: str
    accent: str
    button: str
    ok: str
    idle: str
    error: str


LIGHT = Colors(
    window="#f3f3f3", surface="#fbfbfb", text="#1a1a1a", muted="#646464",
    line="#e5e5e5", accent="#005fb8", button="#ffffff", ok="#0f7b0f",
    idle="#8a8a8a", error="#c42b1c",
)
DARK = Colors(
    window="#202020", surface="#272727", text="#ffffff", muted="#a6a6a6",
    line="#3b3b3b", accent="#60cdff", button="#343434", ok="#6ccb5f",
    idle="#8a8a8a", error="#ff99a4",
)


def current_colors() -> Colors:
    scheme = QApplication.styleHints().colorScheme()
    return DARK if scheme == Qt.ColorScheme.Dark else LIGHT


def _stylesheet(c: Colors) -> str:
    return f"""
    QWidget {{ background: {c.window}; color: {c.text};
               font-family: "Segoe UI"; font-size: 14px; }}
    QFrame#card {{ background: {c.surface}; border: 1px solid {c.line};
                   border-radius: 8px; }}
    QFrame#card QLabel, QTableWidget, QHeaderView, QHeaderView::section {{
        background: {c.surface}; }}
    QFrame#card QLabel {{ border: none; }}
    QLabel#title {{ font-size: 20px; font-weight: 600; }}
    QLabel#muted {{ color: {c.muted}; }}
    QLabel#error {{ color: {c.error}; }}
    QTableWidget {{ border: none; outline: none; }}
    QTableWidget::item {{ border-bottom: 1px solid {c.line}; padding: 0 8px; }}
    QHeaderView::section {{ color: {c.muted}; border: none;
        border-bottom: 1px solid {c.line}; padding: 8px; }}
    QPushButton {{ background: {c.button}; border: 1px solid {c.line};
        border-radius: 4px; padding: 6px 16px; }}
    QPushButton:hover {{ border-color: {c.accent}; }}
    QPushButton:focus {{ border: 2px solid {c.accent}; }}
    QPushButton:disabled {{ color: {c.muted}; }}
    """


def follow_system_theme(app: QApplication) -> None:
    app.setStyle("Fusion")

    def apply(*_: object) -> None:
        app.setStyleSheet(_stylesheet(current_colors()))

    app.styleHints().colorSchemeChanged.connect(apply)
    apply()
