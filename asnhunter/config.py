"""Configuration: environment variables, optionally loaded from a .env file."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Config:
    db_path: Path
    cache_dir: Path
    feed_ttl: int = 3600
    http_timeout: int = 25
    user_agent: str = "asnhunter/1.0 (local passive threat-intel tool)"
    abuseipdb_key: str = ""
    greynoise_key: str = ""
    otx_key: str = ""
    vt_key: str = ""
    abusech_key: str = ""
    disabled_feeds: set[str] = field(default_factory=set)

    @classmethod
    def load(cls) -> "Config":
        _load_dotenv(Path.cwd() / ".env")
        _load_dotenv(ROOT / ".env")
        data = Path(os.environ.get("ASNHUNTER_DATA", ROOT / "data")).expanduser()
        cache = data / "cache"
        cache.mkdir(parents=True, exist_ok=True)
        env = os.environ.get
        return cls(
            db_path=data / "asnhunter.db",
            cache_dir=cache,
            feed_ttl=int(env("FEED_TTL", "3600")),
            http_timeout=int(env("HTTP_TIMEOUT", "25")),
            abuseipdb_key=env("ABUSEIPDB_KEY", "").strip(),
            greynoise_key=env("GREYNOISE_KEY", "").strip(),
            otx_key=env("OTX_KEY", "").strip(),
            vt_key=env("VT_KEY", "").strip(),
            abusech_key=env("ABUSECH_KEY", "").strip(),
            disabled_feeds={x.strip() for x in env("DISABLE_FEEDS", "").split(",") if x.strip()},
        )
