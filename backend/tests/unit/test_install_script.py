import os
import stat
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALL_SCRIPT = REPO_ROOT / "install.sh"
ENV_EXAMPLE = REPO_ROOT / ".env.example"
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"


def _setup_fake_repo(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / ".env.example").write_text(ENV_EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(COMPOSE_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path


def _install_stub_docker(bin_dir: Path, log_file: Path, *, fail_info: bool = False) -> None:
    docker_bin = bin_dir / "docker"
    docker_bin.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >> "{log_file}"\n'
        'if [[ "$1" == "compose" && "$2" == "version" ]]; then\n'
        '  echo "v2.30.0"\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "$1" == "info" ]]; then\n'
        f"  exit {1 if fail_info else 0}\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    docker_bin.chmod(0o755)


def test_install_script_syntax_is_valid() -> None:
    res = subprocess.run(["bash", "-n", str(INSTALL_SCRIPT)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_install_script_fails_when_env_missing_noninteractive(tmp_path: Path) -> None:
    repo = _setup_fake_repo(tmp_path / "repo")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _install_stub_docker(bin_dir, tmp_path / "docker.log")

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "DWMON_INSTALL_DIR": str(repo),
        "DWMON_HEALTH_ATTEMPTS": "0",
    }
    res = subprocess.run(
        ["bash", str(INSTALL_SCRIPT), "--dry-run"],
        input="",
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert ".env not found" in res.stderr


def test_install_script_init_env_generates_valid_secrets_and_dirs(tmp_path: Path) -> None:
    repo = _setup_fake_repo(tmp_path / "repo")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _install_stub_docker(bin_dir, tmp_path / "docker.log")

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "DWMON_INSTALL_DIR": str(repo),
        "DWMON_HEALTH_ATTEMPTS": "0",
    }
    res = subprocess.run(
        ["bash", str(INSTALL_SCRIPT), "--init-env", "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode == 0, res.stderr

    env_file = repo / ".env"
    assert env_file.exists()
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

    parsed = dict(
        line.split("=", 1)
        for line in env_file.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    assert "change_me" not in parsed["POSTGRES_PASSWORD"]
    assert parsed["POSTGRES_PASSWORD"] in parsed["DATABASE_URL"]
    assert len(bytes.fromhex(parsed["DWMON_JWT_SECRET"])) == 32
    # Never echo generated secret values to stdout or stderr
    for secret_val in (parsed["POSTGRES_PASSWORD"], parsed["DWMON_ENCRYPTION_KEY"], parsed["DWMON_JWT_SECRET"]):
        assert secret_val not in res.stdout
        assert secret_val not in res.stderr

    for d in ("data/postgres", "data/redis", "data/artifacts", "data/scratch", "data/script-broker-scratch", "secrets", "sessions"):
        assert (repo / d).is_dir()
    for private_dir in ("data/artifacts", "data/script-broker-scratch", "secrets", "sessions"):
        assert stat.S_IMODE((repo / private_dir).stat().st_mode) == 0o700


def test_install_script_rejects_placeholder_env(tmp_path: Path) -> None:
    repo = _setup_fake_repo(tmp_path / "repo")
    (repo / ".env").write_text(ENV_EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _install_stub_docker(bin_dir, tmp_path / "docker.log")

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "DWMON_INSTALL_DIR": str(repo),
        "DWMON_HEALTH_ATTEMPTS": "0",
    }
    res = subprocess.run(
        ["bash", str(INSTALL_SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "placeholder" in res.stderr


def test_install_script_runs_compose_up_and_migrations(tmp_path: Path) -> None:
    repo = _setup_fake_repo(tmp_path / "repo")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "docker.log"
    _install_stub_docker(bin_dir, log_file)
    sudo_log = tmp_path / "sudo.log"
    sudo_bin = bin_dir / "sudo"
    sudo_bin.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{sudo_log}"\nexit 0\n', encoding="utf-8")
    sudo_bin.chmod(0o755)

    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "DWMON_INSTALL_DIR": str(repo),
        "DWMON_HEALTH_ATTEMPTS": "0",
    }
    res = subprocess.run(
        ["bash", str(INSTALL_SCRIPT), "--init-env"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert res.returncode == 0, res.stderr
    if os.geteuid() != 0:
        assert "-n chown 10001:10001 data/script-broker-scratch" in sudo_log.read_text(encoding="utf-8").splitlines()
    calls = log_file.read_text(encoding="utf-8").splitlines()
    assert "compose up -d --build" in calls
    assert "compose exec -T api uv run alembic upgrade head" in calls
    assert calls.index("compose up -d --build") < calls.index("compose exec -T api uv run alembic upgrade head")


def test_install_script_fails_when_docker_missing(tmp_path: Path) -> None:
    repo = _setup_fake_repo(tmp_path / "repo")
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    # Symlink only python3 and basic coreutils so python3 check passes and docker check fails
    for tool in ("python3", "dirname", "chmod", "mkdir", "printf"):
        found = subprocess.run(["which", tool], capture_output=True, text=True).stdout.strip()
        if found:
            (empty_bin / tool).symlink_to(found)

    env = {"PATH": str(empty_bin), "DWMON_INSTALL_DIR": str(repo)}
    res = subprocess.run(
        ["/bin/bash", str(INSTALL_SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "docker is required" in res.stderr


def test_install_script_fails_when_python_missing(tmp_path: Path) -> None:
    repo = _setup_fake_repo(tmp_path / "repo")
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    for tool in ("dirname", "chmod", "mkdir", "printf"):
        found = subprocess.run(["which", tool], capture_output=True, text=True).stdout.strip()
        if found:
            (empty_bin / tool).symlink_to(found)

    env = {"PATH": str(empty_bin), "DWMON_INSTALL_DIR": str(repo)}
    res = subprocess.run(
        ["/bin/bash", str(INSTALL_SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert res.returncode != 0
    assert "python3 is required" in res.stderr


def test_compose_requires_database_passwords_without_default_fallback() -> None:
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    assert "dwmon_dev_password" not in text
    assert "${POSTGRES_PASSWORD:?" in text
    assert text.count("${DATABASE_URL:?") == 3


def test_compose_sets_mem_limits_for_api_scheduler_and_worker() -> None:
    import yaml

    compose = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    for service in ("api", "scheduler", "worker"):
        assert "mem_limit" in compose["services"][service], f"missing mem_limit on {service}"


def test_install_script_sets_broker_scratch_ownership() -> None:
    text = INSTALL_SCRIPT.read_text(encoding="utf-8")
    assert "chown 10001:10001 data/script-broker-scratch" in text


def test_env_example_documents_all_settings_and_compose_vars() -> None:
    import re

    from app.config import Settings

    env_text = ENV_EXAMPLE.read_text(encoding="utf-8")
    documented = set(re.findall(r"(?m)^(?:#\s*)?([A-Z][A-Z0-9_]+)=", env_text))
    compose_vars = set(re.findall(r"\$\{([A-Z][A-Z0-9_]+)[:?]", COMPOSE_FILE.read_text(encoding="utf-8")))
    settings_vars = {name.upper() for name in Settings.model_fields}

    missing = (compose_vars | settings_vars) - documented
    assert missing == set(), f"Variables missing from .env.example: {sorted(missing)}"
