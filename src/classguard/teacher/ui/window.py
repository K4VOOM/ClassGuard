"""Main window: shows what DeviceList holds. It contains no device logic."""

import queue
import time
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QCloseEvent, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from classguard.teacher.device_list import DeviceList
from classguard.teacher.runner import TeacherServerThread
from classguard.teacher.server import DeviceState
from classguard.teacher.ui.theme import current_colors

POLL_INTERVAL_MS = 100
SHUTDOWN_JOIN_TIMEOUT_SECONDS = 15.0


def _dot(color: str) -> QIcon:
    pixmap = QPixmap(16, 16)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color))
    painter.drawEllipse(4, 4, 8, 8)
    painter.end()
    return QIcon(pixmap)


def _since_text(timestamp: float | None) -> str:
    if timestamp is None:
        return "ще не підключався"
    moment = time.localtime(timestamp)
    today = time.localtime()
    same_day = (moment.tm_year, moment.tm_yday) == (today.tm_year, today.tm_yday)
    return time.strftime("%H:%M" if same_day else "%d.%m %H:%M", moment)


class MainWindow(QMainWindow):
    def __init__(
        self,
        create_server: Callable[[], TeacherServerThread],
        keys_dir: Path,
    ) -> None:
        super().__init__()
        self._create_server = create_server
        self._keys_dir = keys_dir
        self._closing = False
        self._build()

        QApplication.styleHints().colorSchemeChanged.connect(
            lambda *_: self._render(),
        )
        self._timer = QTimer(self)
        self._timer.setInterval(POLL_INTERVAL_MS)
        self._timer.timeout.connect(self._poll)
        self._start_server()

    # --- layout ---

    def _build(self) -> None:
        self.setWindowTitle("ClassGuard")
        self.resize(900, 600)
        self.setMinimumSize(560, 360)

        title = QLabel("Комп'ютери")
        title.setObjectName("title")

        self._message = QLabel()
        self._message.setWordWrap(True)
        self._message.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse,
        )
        self._retry = QPushButton("Повторити запуск")
        self._retry.clicked.connect(self._start_server)
        notice = QHBoxLayout()
        notice.addWidget(self._message, 1)
        notice.addWidget(self._retry, 0, Qt.AlignmentFlag.AlignTop)

        self._table = QTableWidget(0, 3)
        self._table.setHorizontalHeaderLabels(["Комп'ютер", "Стан", "З котрої години"])
        self._table.verticalHeader().hide()
        self._table.verticalHeader().setDefaultSectionSize(36)
        self._table.setShowGrid(False)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self._table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        header = self._table.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
        )
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(1, 160)
        header.resizeSection(2, 180)

        card = QFrame()
        card.setObjectName("card")
        inside = QVBoxLayout(card)
        inside.setContentsMargins(16, 12, 16, 12)
        inside.setSpacing(12)
        inside.addWidget(title)
        inside.addLayout(notice)
        inside.addWidget(self._table, 1)

        self._server_dot = QLabel()
        self._server_label = QLabel()
        self._server_label.setObjectName("muted")
        self._count_label = QLabel()
        self._count_label.setObjectName("muted")
        status = QHBoxLayout()
        status.setSpacing(8)
        status.addWidget(self._server_dot)
        status.addWidget(self._server_label)
        status.addSpacing(16)
        status.addWidget(self._count_label)
        status.addStretch(1)

        root = QWidget()
        outer = QVBoxLayout(root)
        outer.setContentsMargins(8, 8, 8, 8)
        outer.addWidget(card, 1)
        outer.addLayout(status)
        self.setCentralWidget(root)

    # --- server lifecycle ---

    def _start_server(self) -> None:
        self._devices = DeviceList()
        self._server = self._create_server()
        self._server.start()
        self._timer.start()
        self._render()

    def _poll(self) -> None:
        # Read is_alive before draining: a dead thread has already queued
        # its final event, so this drain is guaranteed to see it.
        alive = self._server.is_alive
        changed = False
        while True:
            try:
                event = self._server.events.get_nowait()
            except queue.Empty:
                break
            self._devices.apply(event)
            changed = True
            if event.kind == "started":
                self._server.request_snapshot()
        if changed:
            self._render()
        if not alive:
            self._timer.stop()
            self._retry.setEnabled(True)
            if self._closing:
                self.close()

    def closeEvent(self, event: QCloseEvent) -> None:
        if not self._server.is_alive:
            event.accept()
            return
        # Keep the window until the thread ends, without blocking the interface.
        event.ignore()
        if not self._closing:
            self._closing = True
            self._server.stop()
            self._timer.start()
            self._render()

    def shutdown(self) -> None:
        """Last resort for exits that bypass closeEvent."""
        if self._server.is_alive:
            self._server.stop()
            self._server.join(SHUTDOWN_JOIN_TIMEOUT_SECONDS)

    # --- rendering ---

    def _render(self) -> None:
        colors = current_colors()
        status = self._devices.status
        rows = self._devices.rows
        stale = self._devices.stale
        reason = self._devices.reason

        text, object_name = "", "muted"
        if self._closing:
            text = "Зупинка сервера…"
        elif status == "starting":
            text = "Запуск сервера…"
        elif status == "failed":
            text, object_name = f"Сервер не запустився. {reason or ''}", "error"
        elif status == "stopped":
            text = "Сервер зупинився. Стани комп'ютерів більше не оновлюються."
            if reason:
                text += f" {reason}"
            object_name = "error"
        elif status == "running" and self._devices.lesson_error:
            text = f"Не вдалося виконати дію з уроком. {self._devices.lesson_error}"
            object_name = "error"
        elif not rows:
            text = (
                "Ще немає відомих комп'ютерів. Покладіть відкриті ключі учнів "
                f"(.pub) у папку {self._keys_dir}"
            )
        self._message.setText(text)
        self._message.setVisible(bool(text))
        if self._message.objectName() != object_name:
            self._message.setObjectName(object_name)
            self._message.style().unpolish(self._message)
            self._message.style().polish(self._message)

        failed = status in ("failed", "stopped") and not self._closing
        self._retry.setVisible(failed)
        self._retry.setEnabled(failed and not self._server.is_alive)

        self._render_rows(rows, stale)

        server_text, dot_color = {
            "starting": ("Запуск сервера…", colors.idle),
            "running": ("Сервер працює", colors.ok),
            "failed": ("Сервер не запустився", colors.error),
            "stopped": ("Сервер зупинено", colors.error),
        }[status]
        self._server_dot.setPixmap(_dot(dot_color).pixmap(16, 16))
        self._server_label.setText(server_text)
        # Before the server runs, or after it stops, a count would be misleading.
        if status == "running":
            online = sum(device.online for device in rows)
            self._count_label.setText(f"{online} з {len(rows)} у мережі")
        else:
            self._count_label.clear()

    def _render_rows(self, rows: tuple[DeviceState, ...], stale: bool) -> None:
        colors = current_colors()
        self._table.setRowCount(len(rows))
        for index, device in enumerate(rows):
            name = QTableWidgetItem(device.pc_id or device.device_uuid)
            name.setToolTip(device.device_uuid)
            if stale:
                state = QTableWidgetItem(_dot(colors.idle), "Невідомо")
            elif device.online:
                state = QTableWidgetItem(_dot(colors.ok), "У мережі")
            else:
                state = QTableWidgetItem(_dot(colors.idle), "Офлайн")
            since = QTableWidgetItem("—" if stale else _since_text(device.status_since))
            since.setForeground(QColor(colors.muted))
            if stale:
                name.setForeground(QColor(colors.muted))
                state.setForeground(QColor(colors.muted))
            for column, item in enumerate((name, state, since)):
                self._table.setItem(index, column, item)
