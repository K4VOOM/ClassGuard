"""Entry point: python -m classguard.teacher.ui"""

import argparse
import logging
import signal
import sys
from collections.abc import Sequence
from pathlib import Path

from PySide6.QtWidgets import QApplication, QMessageBox

from classguard.core.crypto import load_private_key
from classguard.teacher.config import ConfigError, load_config
from classguard.teacher.runner import TeacherServerThread
from classguard.teacher.ui.theme import follow_system_theme
from classguard.teacher.ui.window import MainWindow


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ClassGuard teacher window")
    parser.add_argument("--config", type=Path, help="path to teacher.json")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app = QApplication(sys.argv[:1])
    follow_system_theme(app)

    try:
        config = load_config(args.config)
        private_key = load_private_key(config.private_key_path)
    except (ConfigError, OSError, ValueError) as exc:
        QMessageBox.critical(None, "ClassGuard не запустився", str(exc))
        return 1

    def create_server() -> TeacherServerThread:
        # A thread can be started only once, so every retry needs a new object.
        return TeacherServerThread(
            teacher_id=config.teacher_id,
            ws_port=config.ws_port,
            private_key=private_key,
            agent_public_keys_dir=config.agent_public_keys_dir,
        )

    window = MainWindow(create_server, config.agent_public_keys_dir)
    # Ctrl+C in the terminal closes the window the same way the close button does.
    signal.signal(signal.SIGINT, lambda *_: window.close())
    window.show()
    try:
        return app.exec()
    finally:
        # The server thread is not a daemon: never leave it running.
        window.shutdown()


if __name__ == "__main__":
    sys.exit(main())
