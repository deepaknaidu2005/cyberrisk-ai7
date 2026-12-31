"""Entry point for running CyberRisk AI locally."""
from __future__ import annotations

from backend.api.app import create_app
from backend.config import Config
from backend.logger import get_logger

logger = get_logger("runner")

if __name__ == "__main__":
    app = create_app()
    logger.info("Starting CyberRisk AI on http://%s:%d", Config.HOST, Config.PORT)
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG, threaded=True)
