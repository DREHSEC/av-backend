# USB Malware Scanner Backend

## Overview

This project provides a backend service designed to scan files, typically originating from USB drives, for malware using ClamAV. It's intended to be used in conjunction with a frontend (e.g., a Raspberry Pi-based scanning station) to ensure that removable media introduced into a secure environment is clean.

The workflow involves the frontend zipping the contents of a USB drive (optionally password-protected) and uploading it to this backend. The backend then unpacks the archive, queues the files for scanning using one or more ClamAV instances running in Docker containers, stores the original archive and potentially the unpacked files in a MinIO S3-compatible object storage, and reports the results.

## Architecture

The system is built using Docker Compose and consists of the following services:

1.  **API Service (`api`)**:
    * Built with Python and FastAPI.
    * Provides RESTful endpoints for uploading files/archives and checking scan status/results.
    * Handles API key authentication.
    * Implements rate limiting using Redis.
    * Orchestrates the scanning process by interacting with MinIO and ClamAV containers.
    * Provides OpenAPI (Swagger) documentation.
2.  **Object Storage (`minio`)**:
    * MinIO server providing S3-compatible storage.
    * Used to store uploaded archives and potentially extracted files for scanning and later analysis.
    * Includes the MinIO Console for Browse storage.
3.  **Cache/Rate Limiter (`redis`)**:
    * Redis instance used by the API service for rate limiting requests.
4.  **Malware Scanner (`clamav`)**:
    * One or more ClamAV daemon containers. The `docker-compose.yml` can be configured to run multiple instances for parallel scanning.
    * Keeps virus definitions updated using `freshclam`.
    * Listens for scanning requests from the API service.

## Features

* **File/Archive Upload:** Accepts direct file uploads or password-protected ZIP archives.
* **Asynchronous Scanning:** Uploads return a `scan_id` immediately; results can be polled later.
* **Malware Detection:** Uses ClamAV for identifying threats.
* **Parallel Processing:** Designed to utilize multiple ClamAV containers for faster scanning of multiple files within an archive.
* **Persistent Storage:** Uploaded archives are stored in MinIO.
* **API Key Authentication:** Secures API endpoints.
* **Rate Limiting:** Per-client-IP limits (Redis fixed window) on all requests, on scan-creating requests, and on wrong API keys. See *Rate limiting* below.
* **API Documentation:** Interactive API documentation available via Swagger UI at `/docs`.
* **Containerized:** Fully containerized using Docker and Docker Compose for easy deployment and scaling.

## Setup & Installation

**Prerequisites:**

* Docker
* Docker Compose

**Steps:**

1.  **Clone the repository (if applicable):**
    ```bash
    # git clone <your-repo-url>
    # cd <repo-directory>
    ```
2.  **Create the secrets:**
    ```bash
    make secrets          # creates .env and frontend/.env with generated, consistent secrets
    make secrets-check    # validates them (present, strong, matching, mode 600)
    ```
    Five secrets live in two files (`API_KEY` and `ZIP_PASSWORD` must be identical in both, which is why
    they are generated together; never hand-edit one file only):

    | Secret | Files | Used by |
    |---|---|---|
    | `API_KEY` | `.env`, `frontend/.env` | clients send it as `X-API-Key` |
    | `ZIP_PASSWORD` | `.env`, `frontend/.env` | AES password of the scan archives |
    | `STORAGE_ACCESS_KEY` / `STORAGE_SECRET_KEY` | `.env` | object storage (RustFS) and the API |
    | `FLASK_SECRET_KEY` | `frontend/.env` | signs the frontend's session cookies |

    Other settings in those files (`S3_BIND`, `MINIO_EXTERNAL_ENDPOINT`, `API_URL`, rate limits, ...) are
    preserved. `S3_BIND` is the interface for the storage ports (default `127.0.0.1`, this machine only).

    **Rotating the secrets** (after a suspected leak, when someone leaves, or periodically):
    ```bash
    make rotate-secrets   # asks, rewrites both files, recreates api/storage/frontend, then verifies
    ```
    It backs the old files up as `.env.bak` / `frontend/.env.bak` (mode 600, holding the OLD secrets: delete them
    once the check passes), then proves the running services use the new values and reject the old API key.
    Effects: ZIP archives encrypted with the old password are rejected, users' open frontend sessions end,
    stored scan data is kept. Secret values are never printed (only a short fingerprint).

3.  **Build and Start Services:**
    ```bash
    docker-compose up --build -d
    ```
    *(Use `docker-compose up --build` without `-d` to see logs in the foreground)*

4.  **Access Services:**
    * **API:** `http://localhost:8000`
    * **API Documentation (Swagger UI):** `http://localhost:8000/docs`
    * **MinIO Console:** `http://localhost:9021` (bound to localhost; log in with `STORAGE_ACCESS_KEY` / `STORAGE_SECRET_KEY`)

## Usage Examples

Export your key first: `export API_KEY=...` (from `.env`). Replace `your-zip-password` with the `EXPECTED_ZIP_PASSWORD`.

1.  **Scan a Password-Protected ZIP Archive:**
    * Ensure `test.zip` is protected with the `EXPECTED_ZIP_PASSWORD`.
    ```bash
    curl -X POST "http://localhost:8000/scan" \
         -H "accept: application/json" \
         -H "X-API-Key: $API_KEY" \
         -F "file=@/path/to/your/test.zip"
    ```
    *Expected Response:*
    ```json
    {"scan_id": "some-uuid-string", "status": "pending"}
    ```

2.  **Check Scan Status and Results:**
    * Use the `scan_id` returned from the previous step.
    ```bash
    curl -X GET "http://localhost:8000/scan/some-uuid-string" \
         -H "accept: application/json" \
         -H "X-API-Key: $API_KEY"
    ```
    *Expected Response (Example):*
    ```json
    {
      "scan_id": "some-uuid-string",
      "status": "completed",
      "results": [
        {"filename": "unpacked/file1.txt", "is_malicious": false, "threat_name": null, "scan_time": "..." },
        {"filename": "unpacked/eicar.com", "is_malicious": true, "threat_name": "Eicar-Signature", "scan_time": "..." }
      ],
      "started_at": "...",
      "completed_at": "...",
      "total_files": 2,
      "infected_files": 1
    }
    ```

3.  **Get Basic Statistics (If Implemented):**
    ```bash
    curl -X GET "http://localhost:8000/stats" \
         -H "accept: application/json" \
         -H "X-API-Key: $API_KEY"
    ```

## Rate limiting

Counters live in Redis (one key per client IP and bucket, each with a TTL). When a limit is
exceeded the API answers **429** with a `Retry-After` header; every response carries
`X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`.

| Bucket | Applies to | Default (per client IP, per window) |
|---|---|---|
| all requests | every endpoint | `RATE_LIMIT_TIMES=600` |
| scan-creating | `POST /scan`, `/scan/test`, `/upload/init`, `/upload/{id}/complete` | `RATE_LIMIT_SCAN_TIMES=60` |
| failed auth | requests with a wrong `X-API-Key` | `RATE_LIMIT_AUTH_FAILURES=10`, then **locked out for the rest of the window, even with the right key** |

`RATE_LIMIT_SECONDS=60` is the window; `RATE_LIMIT_ENABLED=false` turns it all off. Set any of
these in `.env`/`docker-compose.yml`.

- Fixed window: the window starts at a client's first request and resets when it ends.
- If Redis is unreachable the limiter **fails open** (logged) rather than taking the API down.
- The client is the TCP peer address. Behind one trusted reverse proxy that sets
  `X-Forwarded-For`, set `RATE_LIMIT_TRUST_FORWARDED=true` (the **last** entry is used);
  otherwise leave it off, because the header can be forged.
- All users of the web frontend reach the API from one address, so they share these budgets
  (polling a scan costs about 30 requests/minute per open results page).

## Errors and logging

Expected problems return specific 4xx messages (bad ZIP, wrong password, limits, rate limiting).
Anything unexpected returns a generic message with a short reference, and the real exception with
its traceback is written to the log under the same reference:

```
HTTP 500  {"detail": "Internal server error (ref: 6b9df99b)"}
log       ERROR av.errors: Completing upload ... failed (ref: 6b9df99b): MaxRetryError('HTTPConnectionPool(host=...
```

A scan that fails for an internal reason shows `"error": "Internal error while scanning (ref: ab9e01cf)"`;
scanner problems show `Virus scanner unavailable` / `timed out`. Look the ref up with
`docker compose logs api | grep "ref: <id>"`. Set `LOG_LEVEL` (default `INFO`) to change verbosity.
The web frontend likewise shows generic messages and logs the details.

## Make targets

`make` lists them. The common ones:

| Target | What it does |
|---|---|
| `make up` / `make up-frontend` / `make up-all` | build and start the backend / the web frontend / both |
| `make down`, `make ps`, `make logs` | stop (volumes are kept), status, follow logs |
| `make test` | unit tests (fast, no Docker) |
| `make test-integration` | integration tests against the running stack |
| `make test-destructive` | also the opt-in tests that stop containers and lock this machine out for ~1 min |
| `make audit` | `pip-audit` on both pinned requirement files (+ the image-pin check) |
| `make images-check` | compare pinned image digests with Docker Hub (reports upstream rebuilds) |
| `make check` | everything that needs no running stack: unit tests + audit + image pins |

## Pinned images and dependencies

Every container image is pinned to a version **and** a digest (`name:1.2.3@sha256:...`), and every Python
dependency to an exact version, so builds are reproducible. Pinning also means nothing updates by itself:
run `make images-check` and `make audit` regularly. To update an image:

1. Find the new version tag and its multi-arch index digest on Docker Hub (`make images-check` prints the
   digest a tag currently points to).
2. Edit the tag and digest together in `docker-compose.yml` / the `Dockerfile`.
3. `make up`, then `make test-all`. Roll back by restoring the old tag + digest.

### Update PRs (Dependabot)

`.github/dependabot.yml` opens pull requests weekly (Mondays, 06:00 Europe/Berlin) so the pins move on purpose
instead of rotting:

| Ecosystem | Covers | PRs |
|---|---|---|
| `github-actions` | the SHA-pinned actions in `.github/workflows` (SHA and `# vX.Y.Z` comment together) | one per action |
| `docker` | the two `Dockerfile` base images | patch releases only: Python stays on 3.11 (API) / 3.12 (frontend) until you choose to move |
| `docker-compose` | redis, rustfs and clamav in `docker-compose.yml` (tag and digest together) | one per image |
| `pip` | `api/requirements.txt` and `frontend/requirements.txt` | all minor/patch bumps in **one** PR per file (the packages are interlocked); majors separately |

New releases wait **7 days** (`cooldown`) before being proposed, which gives the community time to notice a
compromised release. Security fixes are not delayed.

**Before merging a PR:** for `github-actions` and `pip` the CI run is a meaningful check. For `docker` and
`docker-compose` it is **not**, because CI does not start the containers: check out the branch and run
`make up && make test-all` first. `tests/requirements.txt` (pytest, httpx, requests) is deliberately unpinned
and not covered. A unit test fails if a new Dockerfile, pinned requirements file or compose image is added
without Dependabot coverage. In the repository settings, also enable *Dependabot alerts* and *security updates*.

Note that ClamAV *signatures* are not part of the image: `freshclam` updates them continuously in the
`clamav_data` volume, so pinning only freezes the scanning engine. A unit test fails if any image reference
is left unpinned.

## Continuous integration

GitHub Actions workflows in `.github/workflows/`:

| Workflow | Runs | What |
|---|---|---|
| `ci.yml` | every pull request, and every push to `main` (after a merge) | `make check` on Python 3.11 and 3.12 (the API and frontend image versions): unit tests, `pip-audit`, image-pin check |
| `supply-chain.yml` | daily 05:43 UTC, and by hand ("Run workflow") | `make audit` and `make images-check` as separate jobs |

Why the scheduled run exists: new vulnerability advisories and upstream image rebuilds appear without any
commit here. A red scheduled run means *look at this* (update the pin, see "Pinned images and dependencies").
Because `make check` includes the audit, a newly published advisory can also turn a pull request or `main` build red.

Notes:
- Each change is built **once**: a pull request is checked by the `pull_request` run (it re-runs on every push to
  the PR branch), and `main` by a `push` run after the merge. Pushes to other branches are not built on their own
  (that used to run every check twice per pull request), so a branch with no pull request gets no CI: run
  `make check` locally first.
- CI needs no secrets and no running stack: it never reads `.env`, and the integration tests (which need the
  Docker stack) stay a local `make test-integration`.
- The workflows are least-privilege (`contents: read`), run on a pinned runner image, and every action is pinned
  to a commit SHA with its version in a comment. A unit test fails if any of that is loosened. Pinned actions do not
  update themselves: bump the SHA (and comment) together, or let Dependabot do it.
- GitHub only runs schedules on the default branch and pauses them after 60 days without repository activity.
- Workflow failures from a schedule are e-mailed to whoever last edited the schedule; watch the Actions tab.

## Development workflow: branch, pull request, CI, merge

`main` is protected by a repository ruleset: **nothing is pushed to `main` directly**. Every change lands through a
pull request whose CI checks have passed. A direct push is rejected:

```
error: GH013: Repository rule violations found for refs/heads/main.
- 2 of 2 required status checks are expected.
 ! [remote rejected] ... -> main (push declined due to repository rule violations)
```

### Making a change

```bash
git switch main && git pull                  # start from the current main
git switch -c fix/short-description          # one branch per change (feat/, fix/, docs/, chore/)

# ... edit ...
make check                                   # what CI runs: unit tests, pip-audit, image pins
git add <files> && git commit                # .env files are gitignored; never add secrets
git push -u origin HEAD                      # pushing a branch is allowed; only main is protected

gh pr create --fill                          # or open the link git prints after the push
gh pr checks --watch                         # wait for the required checks
gh pr merge --squash                         # when green; the branch is deleted automatically
git switch main && git pull
```

`gh` takes its host from the `GH_HOST` environment variable when that is set. If it points at a different host
(for example a company GitHub Enterprise server), these commands fail with *none of the git remotes ... correspond
to the GH_HOST environment variable*: prefix them with `GH_HOST=github.com`, or unset the variable for this repository.
Squash merge keeps one commit per pull request; merge commits and rebase merges are also allowed.

### What the pull request must pass

| Required check (from `ci.yml`) | What it is |
|---|---|
| `make check (Python 3.11)` | unit tests, `pip-audit`, image-pin check on the API's Python version |
| `make check (Python 3.12)` | the same on the frontend's Python version |

- The checks run when the pull request is opened and again on every push to its branch (once per change, from the
  `pull_request` event), **including documentation-only ones**: there is no path filtering. After the merge they run
  once more on `main`.
- They must be green to merge. The branch does *not* have to be up to date with `main` first.
- Container-image updates need more than CI: it does not start the containers. Run `make up && make test-all`
  on the branch before merging an image bump (this is what the Dependabot section above means).
- Dependabot's pull requests follow the same flow. Nothing is auto-merged.

### What is *not* enforced

- No review is required, so you can merge your own pull request once the checks pass.
- There is no bypass: not even the repository admin can push to `main` directly. An admin can still edit or
  disable the ruleset (Settings, Rules) in an emergency.
- Force-pushing or deleting `main` is not blocked by the ruleset (adding the `non_fast_forward` and `deletion`
  rules would close that gap).

### If you change CI

The required check names above are stored in the ruleset, not in this repository. If you **rename the job, change
its name template or change the Python matrix**, the old names stay "expected" forever and every pull request
shows *"Expected - Waiting for status to be reported"*. Update the ruleset (Settings, Rules, Rulesets, *main:
require CI checks*) in the same change, and update the table above. A unit test fails if this table and `ci.yml`
disagree.

### Repository settings behind this workflow

These live in GitHub, not in the code, so a fork or a re-created repository needs them set again:

| Setting | Value |
|---|---|
| Ruleset *main: require CI checks* | active on `main`, no bypass; requires the two checks above (from the GitHub Actions app only) |
| Require actions to be pinned to a commit SHA | on (all workflows already comply; a new unpinned action fails its run) |
| Automatically delete head branches | on |
| Dependabot alerts and security updates | on |
| Secret scanning and push protection | on |

## Running the Tests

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

## Project Structure
