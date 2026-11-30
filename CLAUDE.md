# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a malware scanning backend service that scans files (typically from USB drives) for malware using ClamAV. It consists of a FastAPI backend, Flask frontend, and supporting services running in Docker containers.

## Architecture

- **API Service** (`api/`): FastAPI backend with endpoints for file upload and scanning
- **Frontend** (`frontend/`): Flask web interface for file uploads and results viewing
- **ClamAV**: Containerized malware scanner with virus definition updates
- **MinIO**: S3-compatible object storage for file persistence
- **Redis**: Scan state (persistent) and rate limiting (`api/app/ratelimit.py`; see README)

## Key Commands

### Development & Running

```bash
# Start all services
docker-compose up --build -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down

# Rebuild specific service
docker-compose build api
docker-compose up api
```

### Make targets

`make help` lists everything: `make up`, `make test`, `make test-integration`, `make audit`,
`make images-check`, `make check`. Images and Python dependencies are pinned (see README); keep them pinned.

### CI

`.github/workflows/ci.yml` runs `make check` on every pull request and on pushes to `main` (Python 3.11 + 3.12; a branch
without a pull request gets no CI, so run `make check` before pushing); `supply-chain.yml` runs
`make audit` and `make images-check` daily. Keep actions pinned to commit SHAs and permissions read-only
(`tests/unit/test_workflows.py` enforces it). `make check` must stay free of secrets and Docker.

### Workflow: `main` is protected

Direct pushes to `main` are rejected (repository ruleset; see README, "Development workflow"). Changes land
through a branch and a pull request whose required checks pass:

1. `git switch -c <type>/<topic>` from an up-to-date `main` (`feat/`, `fix/`, `docs/`, `chore/`).
2. Run `make check` before pushing (for image or compose changes also `make up && make test-all`: CI does not
   start containers).
3. `git push -u origin HEAD`, then `gh pr create --fill` and `gh pr checks --watch`.
4. Merge only when the user asks you to (`gh pr merge --squash`); the head branch is deleted automatically.

Rules for agents:
- Never push to `main` and never try to bypass the ruleset. Only commit, push or open a pull request when asked.
- The required checks are `make check (Python 3.11)` and `make check (Python 3.12)`. If you rename the CI job or
  change the Python matrix in `ci.yml`, the ruleset must change too (it is a GitHub setting, not a file), and the
  names in the README table must match; `tests/unit/test_workflows.py` enforces the latter.
- Do not change repository settings or the ruleset unless explicitly asked.
- `gh` obeys the `GH_HOST` environment variable. If it is set to another host, prefix `gh` commands with
  `GH_HOST=github.com` (otherwise they fail with "none of the git remotes ... correspond to the GH_HOST").

### Dependabot

`.github/dependabot.yml` keeps the pins (actions, Docker images, Python requirements) moving via weekly PRs.
Every Dockerfile, pinned requirements file and compose file with images must have an entry
(`tests/unit/test_dependabot.py` enforces it). Container-image PRs are not covered by CI: run `make up && make test-all`.

### Testing

```bash
# Test with EICAR test file (safe malware test). Create it first: `make eicar`
curl -X POST "http://localhost:8000/scan/test" \
     -H "X-API-Key: $API_KEY" \
     -F "file=@tests/eicar.txt"

# Check scan status
curl -X GET "http://localhost:8000/scan/{scan_id}" \
     -H "X-API-Key: $API_KEY"
```

### Automated tests (pytest)

```bash
# one-time: install into a venv outside the project tree
python3 -m venv /tmp/av_test_venv && /tmp/av_test_venv/bin/pip install -r tests/requirements.txt

/tmp/av_test_venv/bin/python -m pytest tests/unit          # fast, no Docker needed
/tmp/av_test_venv/bin/python -m pytest tests/integration   # needs `docker compose up -d`; skips if the API is down
AV_TEST_DESTRUCTIVE=1 /tmp/av_test_venv/bin/python -m pytest tests/integration -k clamd_down   # stops/restarts clamav
```

- `tests/unit`: the real FastAPI app, pyzipper and INSTREAM code against a fake clamd, fake Redis and fake S3
  (auth, EICAR, AES ZIPs, size/count/path limits, error mapping, clamd-down/error/timeout, multipart).
- `tests/integration`: the running stack with real ClamAV (reads `API_KEY`/`ZIP_PASSWORD` from env or `.env`).

## Configuration

Secrets live in `.env` (root) and `frontend/.env`, both gitignored. Create/validate/rotate them only with `make secrets`, `make secrets-check`, `make rotate-secrets` (`scripts/rotate_secrets.py`): `API_KEY` and `ZIP_PASSWORD` must match across both files, and secret values must never be printed or logged. `docker-compose.yml` reads the root `.env`:

- `API_KEY`: Authentication key for API endpoints
- `EXPECTED_ZIP_PASSWORD`: Password for encrypted ZIP files (no default; set `ZIP_PASSWORD` in `.env`)
- MinIO credentials for object storage
- Redis and ClamAV connection settings

## Code Structure

### Backend (`api/`)
- `main.py`: FastAPI application with scan endpoints
- `app/config.py`: Settings management using Pydantic
- `app/models.py`: Data models for API responses
- `app/scanner.py`: ClamAV integration and file scanning logic
- `app/storage.py`: MinIO client for file storage and ZIP extraction

### Frontend (`frontend/`)
- `app.py`: Flask application for web interface
- `templates/`: HTML templates for upload and results pages
- `static/`: CSS and JavaScript assets

## Security Notes

- Files are extracted from password-protected ZIPs using the configured password
- All scans are isolated in Docker containers
- API requires authentication via X-API-Key header
- Files are temporarily stored in MinIO and can be cleaned up after scanning

## Scanning Workflow

1. Upload file/ZIP through frontend or API
2. Extract ZIP contents (if applicable) using configured password
3. Store files in MinIO object storage
4. Send individual files to ClamAV for scanning
5. Aggregate results and return scan status
6. Files remain in storage for analysis/audit

## Service Endpoints

- **API**: `http://localhost:8000` (FastAPI with Swagger docs at `/docs`)
- **Frontend**: `http://localhost:5000` (Flask web interface)
- **MinIO Console**: `http://localhost:9021` (Storage management)

## Error handling

Never put exception text in an API response or a scan's `error`. Use `_internal_error()` /
`log_internal_error()` (`api/app/errors.py`): the client gets a generic message + `ref`, the log gets the
traceback. Use `logging` (`av.*` loggers), not `print`. Both rules are enforced by
`tests/unit/test_error_handling.py`.

## Large uploads and scan state

- Uploads and assembled multipart parts are spooled to disk (`WORK_DIR`, default `/tmp/av-work`) in 1 MB chunks,
  validated from the ZIP headers (entry count, per-file/total size, paths, password), then each entry is streamed
  to object storage and to clamd (INSTREAM). Memory use does not grow with upload size.
- Limits (env, with defaults): `MAX_UPLOAD_BYTES` 1 GiB, `MAX_FILE_BYTES` 200 MB (= clamd `StreamMaxLength`),
  `MAX_EXTRACTED_BYTES` 2 GiB, `MAX_ZIP_ENTRIES` 1000. Size the container disk for `MAX_UPLOAD_BYTES`.
- Scan state lives in Redis (append-only file on the `redis_data` volume, results kept 24 h).
  Scans run as in-process background tasks, so at startup any scan still pending/scanning is marked `failed`
  ("Interrupted by a service restart") and stale temp files are removed. Run a single API worker.

## Multipart Upload Support

Large files can be uploaded using multipart upload endpoints:
- `POST /upload/init` - Initialize upload
- `GET /upload/{upload_id}/part/{part_number}` - Get presigned URLs
- `POST /upload/{upload_id}/complete` - Complete and start scan