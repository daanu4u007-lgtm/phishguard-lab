"""PhishGuard Lab entrypoint. Listens ONLY on 127.0.0.1:5000 with debug OFF."""

from __future__ import annotations

from phishguard.config import DEFAULT_APP_HOST, load_config
from phishguard.web import create_app


def main() -> None:
    cfg = load_config()
    app = create_app(config_override=cfg)
    app.run(
        host=DEFAULT_APP_HOST,
        port=cfg.app_port,
        debug=False,
        use_reloader=False,
        threaded=True,
    )


if __name__ == "__main__":
    main()
