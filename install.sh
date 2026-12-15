#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${DWMON_INSTALL_DIR:-$SCRIPT_DIR}"

INIT_ENV=0
NO_BUILD=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Quick install script for dwmon. Checks Docker and Python, verifies or initializes
.env with generated secrets, creates runtime directories, starts Docker Compose,
and runs database migrations.

Options:
  --init-env   Create .env from .env.example with fresh secrets if .env is missing
  --no-build   Start services with 'docker compose up -d' instead of rebuilding images
  --dry-run    Run prerequisite, .env, and directory checks without starting containers
  -h, --help   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --init-env) INIT_ENV=1 ;;
    --no-build) NO_BUILD=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

info() { printf '[dwmon-install] %s\n' "$*"; }
err()  { printf '[dwmon-install] ERROR: %s\n' "$*" >&2; }

# 1. Check requirements: Python 3 and Docker + Docker Compose v2
info "Checking prerequisites..."

if ! command -v python3 >/dev/null 2>&1; then
  err "python3 is required but was not found in PATH."
  exit 1
fi

PY_VERSION="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)'; then
  err "Python 3.8+ is required (found Python ${PY_VERSION})."
  exit 1
fi
info "Found python3 ${PY_VERSION}"

if ! command -v docker >/dev/null 2>&1; then
  err "docker is required but was not found in PATH."
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  err "Docker Compose v2 ('docker compose') is required."
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  if ! docker info >/dev/null 2>&1; then
    err "Docker daemon is not reachable. Start Docker or check group permissions."
    exit 1
  fi
fi
info "Found $(docker compose version --short 2>/dev/null || echo 'docker compose')"

cd "$ROOT_DIR"

if [[ ! -f docker-compose.yml ]]; then
  err "docker-compose.yml not found in ${ROOT_DIR}."
  exit 1
fi

# 2. Check or initialize .env
ENV_FILE="${ROOT_DIR}/.env"
ENV_EXAMPLE="${ROOT_DIR}/.env.example"

generate_env() {
  if [[ ! -f "$ENV_EXAMPLE" ]]; then
    err ".env.example not found in ${ROOT_DIR}."
    exit 1
  fi
  umask 077
  python3 - "$ENV_EXAMPLE" "$ENV_FILE" <<'PY'
import base64
import os
import secrets
import sys
from pathlib import Path

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
pg_pw = secrets.token_hex(24)
fernet_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
jwt_secret = secrets.token_hex(32)

lines = []
for line in src.read_text(encoding="utf-8").splitlines():
    if line.startswith("POSTGRES_PASSWORD="):
        lines.append(f"POSTGRES_PASSWORD={pg_pw}")
    elif line.startswith("DATABASE_URL="):
        lines.append(f"DATABASE_URL=postgresql+asyncpg://dwmon:{pg_pw}@postgres:5432/dwmon")
    elif line.startswith("DWMON_ENCRYPTION_KEY="):
        lines.append(f"DWMON_ENCRYPTION_KEY={fernet_key}")
    elif line.startswith("DWMON_JWT_SECRET="):
        lines.append(f"DWMON_JWT_SECRET={jwt_secret}")
    else:
        lines.append(line)

dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
os.chmod(dst, 0o600)
PY
  info "Created .env with generated secrets (mode 600)."
}

if [[ ! -f "$ENV_FILE" ]]; then
  if [[ "$INIT_ENV" -eq 1 ]]; then
    generate_env
  elif [[ -t 0 ]]; then
    printf '[dwmon-install] .env not found. Create .env from .env.example with generated secrets? [Y/n] '
    read -r answer
    if [[ -z "$answer" || "$answer" =~ ^[Yy]$ ]]; then
      generate_env
    else
      err "Aborted. Copy .env.example to .env, set required secrets, and re-run ./install.sh."
      exit 1
    fi
  else
    err ".env not found in ${ROOT_DIR}. Run './install.sh --init-env' to generate one, or copy .env.example to .env first."
    exit 1
  fi
fi

if [[ -O "$ENV_FILE" ]]; then
  chmod 600 "$ENV_FILE"
fi

# Validate required .env entries without printing any secret values
if ! python3 - "$ENV_FILE" <<'PY'
import base64
import binascii
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
values: dict[str, str] = {}
for raw in env_path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, val = line.split("=", 1)
    key = key.strip()
    val = val.strip().strip('"').strip("'")
    values[key] = val

errors: list[str] = []

def check_non_placeholder(name: str) -> str:
    val = values.get(name, "")
    if not val or val.lower().startswith("change_me"):
        errors.append(f"{name} is missing or still set to a placeholder value")
        return ""
    return val

check_non_placeholder("POSTGRES_PASSWORD")
db_url = check_non_placeholder("DATABASE_URL")
if db_url and "change_me" in db_url.lower():
    errors.append("DATABASE_URL still contains a placeholder password")

enc_key = check_non_placeholder("DWMON_ENCRYPTION_KEY")
if enc_key:
    try:
        decoded = base64.urlsafe_b64decode(enc_key.encode("ascii"))
        if len(decoded) != 32:
            errors.append("DWMON_ENCRYPTION_KEY must decode to 32 bytes (Fernet key)")
    except (ValueError, binascii.Error):
        errors.append("DWMON_ENCRYPTION_KEY is not valid URL-safe base64")

jwt_secret = check_non_placeholder("DWMON_JWT_SECRET")
if jwt_secret:
    try:
        raw_jwt = bytes.fromhex(jwt_secret)
        if len(raw_jwt) < 32:
            errors.append("DWMON_JWT_SECRET must be at least 32 random bytes encoded as hex (64+ hex chars)")
    except ValueError:
        errors.append("DWMON_JWT_SECRET must be hex-encoded random bytes (at least 64 hex chars)")

if errors:
    for item in errors:
        print(f"[dwmon-install] ERROR: {item}", file=sys.stderr)
    raise SystemExit(1)
PY
then
  err "Fix the .env errors above and re-run ./install.sh."
  exit 1
fi
info "Verified .env (mode 600, required secrets valid)."

# 3. Create runtime directories with restricted permissions
info "Preparing runtime directories..."
mkdir -p \
  data/postgres \
  data/redis \
  data/artifacts \
  data/scratch \
  data/script-broker-scratch \
  secrets \
  sessions
for d in data/artifacts data/script-broker-scratch secrets sessions; do
  if [[ -O "$d" ]]; then
    chmod 700 "$d"
  fi
done
SCRATCH_OWNER="$(stat -c '%u:%g' data/script-broker-scratch 2>/dev/null || stat -f '%u:%g' data/script-broker-scratch 2>/dev/null || echo '')"
if [[ "$SCRATCH_OWNER" != "10001:10001" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    info "[dry-run] Would run: chown 10001:10001 data/script-broker-scratch"
  elif [[ "$EUID" -eq 0 ]]; then
    chown 10001:10001 data/script-broker-scratch
  elif command -v sudo >/dev/null 2>&1 && sudo -n chown 10001:10001 data/script-broker-scratch 2>/dev/null; then
    :
  elif [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
    sudo chown 10001:10001 data/script-broker-scratch
  else
    err "Run 'sudo chown 10001:10001 data/script-broker-scratch' so script-broker (UID 10001) can write scratch files."
    exit 1
  fi
fi

# 4. Set up Docker Compose stack and run migrations
COMPOSE_UP_ARGS=(up -d)
if [[ "$NO_BUILD" -eq 0 ]]; then
  COMPOSE_UP_ARGS+=(--build)
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  info "[dry-run] Would run: docker compose ${COMPOSE_UP_ARGS[*]}"
  info "[dry-run] Would run: docker compose exec -T api uv run alembic upgrade head"
  info "[dry-run] Checks completed cleanly."
  exit 0
fi

info "Starting Docker Compose services..."
docker compose "${COMPOSE_UP_ARGS[@]}"

info "Running database migrations..."
docker compose exec -T api uv run alembic upgrade head

info "Checking API health..."
HEALTH_ATTEMPTS="${DWMON_HEALTH_ATTEMPTS:-30}"
HEALTH_OK=0
if [[ "$HEALTH_ATTEMPTS" -gt 0 ]]; then
  for _ in $(seq 1 "$HEALTH_ATTEMPTS"); do
    if python3 -c 'import urllib.request; r = urllib.request.urlopen("http://127.0.0.1:8000/api/v1/health", timeout=2); raise SystemExit(0 if r.status == 200 else 1)' >/dev/null 2>&1; then
      HEALTH_OK=1
      break
    fi
    sleep 2
  done
fi

if [[ "$HEALTH_OK" -eq 1 ]]; then
  info "API health check passed."
else
  info "Stack started, but API health check did not respond on http://127.0.0.1:8000/api/v1/health yet. Inspect with: docker compose logs api"
fi

cat <<'EOF'

dwmon is up.

Next steps:
  1. Create an initial admin account:
       docker compose exec -it api uv run dwmon create-admin --username admin --role admin
  2. Open the UI at http://localhost:3000 and configure your monitored domains in Settings.
EOF
