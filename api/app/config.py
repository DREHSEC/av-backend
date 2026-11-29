from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    api_key: str
    minio_host: str
    minio_external_endpoint: str
    minio_access_key: str
    minio_secret_key: str
    redis_host: str
    redis_port: int = 6379

    clamd_host: str = "clamav"
    clamd_port: int = 3310
    clamd_timeout: int = 300           # seconds to wait for a verdict per file
    max_concurrent_scans: int = 4      # simultaneous clamd connections
    scan_ttl_seconds: int = 24 * 3600  # how long scan results stay in Redis

    expected_zip_password: str
    max_zip_entries: int = 1000                  # files per archive
    max_file_bytes: int = 200 * 1024 * 1024      # per extracted file (= clamd limit)
    max_extracted_bytes: int = 2 * 1024**3       # total extracted size per archive (bounds CPU/disk)
    max_upload_bytes: int = 1024**3              # uploaded / assembled archive size
    work_dir: str = "/tmp/av-work"               # temp files for uploads being processed

    # Rate limiting (per client IP, fixed window, counters in Redis)
    rate_limit_enabled: bool = True
    rate_limit_seconds: int = 60                 # window length
    rate_limit_times: int = 600                  # all requests per window
    rate_limit_scan_times: int = 60              # scan-creating requests per window
    rate_limit_auth_failures: int = 10           # wrong API keys per window, then blocked
    # Behind exactly one trusted reverse proxy that sets X-Forwarded-For, the
    # client is the LAST entry. Leave off otherwise: the header is spoofable.
    rate_limit_trust_forwarded: bool = False

    @field_validator("api_key", "minio_secret_key", "expected_zip_password")
    @classmethod
    def _not_weak(cls, v: str) -> str:
        if len(v) < 12:
            raise ValueError("secret must be at least 12 characters; generate a random one")
        return v

    # extra="ignore": a shared .env may hold keys meant for other services
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
