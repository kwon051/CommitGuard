"""Docker Compose 위험 설정 탐지 테스트.

실행: 저장소 루트에서 python -m pytest worker/tests/test_compose_check.py -v

A. 명세 (비번 평문 / DB 포트 노출 / 깨끗한 파일)
B. environment 형식 (dict / list / 값 없음)
C. 변수 참조는 안전 (${VAR}, $VAR)
D. ports 형식 (짧은·긴 문법, 로컬 바인딩, 비DB 포트, /tcp)
E. 결과 형식 (공통 형식 v1, fingerprint, DB 길이, aggregator 연동)
F. 저장소 탐색 (대상 파일, SKIP_DIRS, 비대상 무시, 중복)
G. 깨진 YAML -> 확인 불가
H. worker 연결
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "worker"))

import aggregator  # noqa: E402
from scanners import compose_check as cc  # noqa: E402

FIELDS = {"tool", "rule_id", "fingerprint", "severity", "file", "line", "title", "why", "fix", "status"}


def scan(text, file="docker-compose.yml"):
    return cc.check_compose(file, text)


# ───────────────────── A. 명세 ─────────────────────

def test_plaintext_password_is_reported():
    findings = scan("""
services:
  db:
    image: mysql:8
    environment:
      MYSQL_ROOT_PASSWORD: supersecret123
""")
    assert len(findings) == 1
    f = findings[0]
    assert set(f) == FIELDS
    assert (f["tool"], f["rule_id"], f["severity"], f["line"], f["status"]) == \
        ("compose-check", "compose-plaintext-secret", "HIGH", None, "open")
    assert "MYSQL_ROOT_PASSWORD" in f["title"] and "db" in f["title"]
    assert f["fingerprint"] == "compose-check:compose-plaintext-secret:docker-compose.yml:db:MYSQL_ROOT_PASSWORD"


def test_exposed_db_port_is_reported():
    findings = scan("""
services:
  db:
    image: postgres
    ports:
      - "5432:5432"
""")
    assert len(findings) == 1
    f = findings[0]
    assert (f["rule_id"], f["severity"]) == ("compose-exposed-db-port", "HIGH")
    assert "PostgreSQL" in f["title"] and "5432" in f["title"]
    assert f["fingerprint"] == "compose-check:compose-exposed-db-port:docker-compose.yml:db:5432"


def test_clean_compose_has_no_findings():
    findings = scan("""
services:
  web:
    image: myapp
    environment:
      MYSQL_PASSWORD: ${MYSQL_PASSWORD}
    ports:
      - "8080:8080"
  db:
    image: mysql
    expose:
      - "3306"
""")
    assert findings == []


def test_both_problems_in_one_service():
    findings = scan("""
services:
  db:
    image: mysql
    environment:
      MYSQL_PASSWORD: hardcoded
    ports:
      - "3306:3306"
""")
    rules = sorted(f["rule_id"] for f in findings)
    assert rules == ["compose-exposed-db-port", "compose-plaintext-secret"]


# ───────────────────── B. environment 형식 ─────────────────────

def test_environment_as_list_is_reported():
    findings = scan("""
services:
  db:
    environment:
      - MYSQL_PASSWORD=secret
""")
    assert len(findings) == 1 and findings[0]["rule_id"] == "compose-plaintext-secret"


def test_environment_list_without_value_is_safe():
    # "- MYSQL_PASSWORD" = 호스트 env에서 주입 -> 평문 아님
    assert scan("""
services:
  db:
    environment:
      - MYSQL_PASSWORD
""") == []


def test_non_secret_key_is_ignored():
    assert scan("""
services:
  web:
    environment:
      APP_NAME: commitguard
      DEBUG: "true"
""") == []


def test_empty_secret_value_is_ignored():
    assert scan("""
services:
  db:
    environment:
      MYSQL_PASSWORD: ""
""") == []


# ───────────────────── C. 변수 참조는 안전 ─────────────────────

@pytest.mark.parametrize("value", ["${MYSQL_PASSWORD}", "$MYSQL_PASSWORD", "${DB_PW:-}", "prefix-${X}"])
def test_variable_reference_is_safe(value):
    assert scan(f"""
services:
  db:
    environment:
      MYSQL_PASSWORD: "{value}"
""") == []


# ───────────────────── D. ports 형식 ─────────────────────

def test_localhost_bound_db_port_is_safe():
    assert scan("""
services:
  db:
    ports:
      - "127.0.0.1:3306:3306"
""") == []


def test_non_db_port_is_ignored():
    assert scan("""
services:
  web:
    ports:
      - "8080:8080"
""") == []


def test_long_form_port_is_reported():
    findings = scan("""
services:
  cache:
    ports:
      - target: 6379
        published: 6379
""")
    assert len(findings) == 1 and "Redis/Valkey" in findings[0]["title"]


def test_long_form_localhost_is_safe():
    assert scan("""
services:
  cache:
    ports:
      - target: 6379
        published: 6379
        host_ip: 127.0.0.1
""") == []


def test_port_with_protocol_suffix():
    findings = scan("""
services:
  db:
    ports:
      - "27017:27017/tcp"
""")
    assert len(findings) == 1 and "MongoDB" in findings[0]["title"]


# ───────────────────── E. 결과 형식 ─────────────────────

def test_fields_and_aggregator_passthrough():
    findings = scan("""
services:
  db:
    environment:
      DB_PASSWORD: plain
    ports:
      - "3306:3306"
""")
    for f in findings:
        assert set(f) == FIELDS
        assert len(f["title"]) <= 255 and len(f["file"]) <= 255 and len(f["fingerprint"]) <= 255
    merged = aggregator.merge(findings)
    assert len(merged) == 2
    assert {f["fingerprint"] for f in merged} == {f["fingerprint"] for f in findings}


def test_long_name_fingerprint_is_hashed():
    f = scan("""
services:
  %s:
    ports:
      - "3306:3306"
""" % ("s" * 300))[0]
    assert f["fingerprint"].startswith("compose-check:sha256:") and len(f["fingerprint"]) <= 255


# ───────────────────── F. 저장소 탐색 ─────────────────────

def test_scan_repo_finds_compose_files(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  db:\n    ports:\n      - \"3306:3306\"\n", encoding="utf-8")
    (tmp_path / "compose.prod.yaml").write_text(
        "services:\n  db:\n    environment:\n      DB_SECRET: abc\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("ports: 3306:3306\n", encoding="utf-8")  # 대상 아님
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "docker-compose.yml").write_text(
        "services:\n  db:\n    ports:\n      - \"6379:6379\"\n", encoding="utf-8")  # SKIP_DIRS

    findings = cc.scan(str(tmp_path))
    files = sorted({f["file"] for f in findings})
    assert files == ["compose.prod.yaml", "docker-compose.yml"]   # .git·README 제외


def test_non_compose_yaml_is_ignored(tmp_path):
    (tmp_path / "config.yml").write_text(
        "services:\n  db:\n    ports:\n      - \"3306:3306\"\n", encoding="utf-8")
    assert cc.scan(str(tmp_path)) == []


# ───────────────────── G. 깨진 YAML ─────────────────────

def test_broken_yaml_becomes_unknown():
    findings = scan("services:\n  db: {{{ 깨짐")
    assert len(findings) == 1
    assert findings[0]["severity"] == "UNKNOWN" and findings[0]["rule_id"] == "compose-parse"


def test_non_mapping_yaml_is_ignored():
    assert scan("- just\n- a\n- list\n") == []


# ───────────────────── H. worker 연결 ─────────────────────

def test_worker_runs_compose_check(monkeypatch, tmp_path):
    pytest.importorskip("valkey")
    import main

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  db:\n    ports:\n      - \"3306:3306\"\n", encoding="utf-8")
    saved = {}

    def fake_clone(url, target):
        Path(target).mkdir(parents=True, exist_ok=True)
        (Path(target) / "docker-compose.yml").write_text(
            "services:\n  db:\n    environment:\n      MYSQL_PASSWORD: plain\n", encoding="utf-8")

    monkeypatch.setattr(main, "clone_repo", fake_clone)
    monkeypatch.setattr(main.gitleaks, "scan", lambda p: [])
    monkeypatch.setattr(main.fake_package, "scan", lambda p: [])
    monkeypatch.setattr(main.similar_package, "scan", lambda p: [])
    # trivy 진입점은 브랜치에 따라 scan 또는 scan_with_upgrades
    if hasattr(main.trivy, "scan_with_upgrades"):
        monkeypatch.setattr(main.trivy, "scan_with_upgrades", lambda p: ([], []))
    else:
        monkeypatch.setattr(main.trivy, "scan", lambda p: [])
    monkeypatch.setattr(main.aggregator, "get_connection",
                        lambda: type("C", (), {"close": lambda self: None})())
    monkeypatch.setattr(main.aggregator, "save_to_db",
                        lambda conn, repo, findings: saved.update(findings=findings) or {"saved": 1, "fixed": 0})

    main.process_job({"repo_url": "https://github.com/user/repo"})
    assert [f["tool"] for f in saved["findings"]] == ["compose-check"]
    assert saved["findings"][0]["rule_id"] == "compose-plaintext-secret"

    

# ───────────────────── I. privileged / 볼륨 / 네트워크 / capability ─────────────────────

def test_privileged_is_reported():
    f = scan("services:\n  app:\n    privileged: true\n")
    assert len(f) == 1 and f[0]["rule_id"] == "compose-privileged" and f[0]["severity"] == "HIGH"


def test_privileged_false_is_safe():
    assert scan("services:\n  app:\n    privileged: false\n") == []


def test_docker_socket_mount_is_reported():
    f = scan("""
services:
  app:
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
""")
    assert len(f) == 1 and f[0]["rule_id"] == "compose-docker-socket" and f[0]["severity"] == "CRITICAL"


def test_sensitive_host_path_mount_is_reported():
    f = scan("services:\n  app:\n    volumes:\n      - /etc:/host-etc\n")
    assert len(f) == 1 and f[0]["rule_id"] == "compose-sensitive-mount"


def test_sensitive_subpath_is_safe():
    assert scan("services:\n  web:\n    volumes:\n      - /etc/nginx/nginx.conf:/etc/nginx/nginx.conf:ro\n") == []


def test_named_and_relative_volumes_are_safe():
    assert scan("services:\n  app:\n    volumes:\n      - db-data:/data\n      - ./src:/app\n") == []


def test_long_form_bind_mount_sensitive():
    f = scan("""
services:
  app:
    volumes:
      - type: bind
        source: /root
        target: /root
""")
    assert len(f) == 1 and f[0]["rule_id"] == "compose-sensitive-mount"


def test_host_network_is_reported():
    f = scan("services:\n  app:\n    network_mode: host\n")
    assert len(f) == 1 and f[0]["rule_id"] == "compose-host-network" and f[0]["severity"] == "MEDIUM"


def test_bridge_network_is_safe():
    assert scan("services:\n  app:\n    network_mode: bridge\n") == []


def test_dangerous_cap_is_reported():
    f = scan("services:\n  app:\n    cap_add:\n      - SYS_ADMIN\n      - NET_BIND_SERVICE\n")
    assert [x["rule_id"] for x in f] == ["compose-dangerous-cap"]
    assert "SYS_ADMIN" in f[0]["title"]


def test_safe_cap_is_ignored():
    assert scan("services:\n  app:\n    cap_add:\n      - NET_BIND_SERVICE\n") == []


def test_many_risks_in_one_service():
    f = scan("""
services:
  danger:
    privileged: true
    network_mode: host
    environment:
      DB_PASSWORD: plain
    ports:
      - "5432:5432"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    cap_add:
      - SYS_ADMIN
""")
    rules = sorted(x["rule_id"] for x in f)
    assert rules == ["compose-dangerous-cap", "compose-docker-socket", "compose-exposed-db-port",
                     "compose-host-network", "compose-plaintext-secret", "compose-privileged"]


# ───────────────────── J. 리뷰 피드백 (오탐/$$) ─────────────────────

@pytest.mark.parametrize("key,value", [
    ("MYSQL_RANDOM_ROOT_PASSWORD", "yes"),
    ("MYSQL_ALLOW_EMPTY_PASSWORD", "yes"),
    ("POSTGRES_PASSWORD_FILE", "/run/secrets/pw"),
    ("DB_PASSWORD_FILE", "/run/secrets/db"),
])
def test_config_flags_and_secret_files_are_not_plaintext(key, value):
    assert scan(f"services:\n  db:\n    environment:\n      {key}: \"{value}\"\n") == []


def test_literal_dollar_password_is_detected():
    f = scan('services:\n  db:\n    environment:\n      DB_PASSWORD: "pa$$word"\n')
    assert len(f) == 1 and f[0]["rule_id"] == "compose-plaintext-secret"


def test_real_variable_reference_still_safe():
    assert scan('services:\n  db:\n    environment:\n      DB_PASSWORD: "${DB_PW}"\n') == []


def test_plain_password_still_detected_after_fixes():
    f = scan("services:\n  db:\n    environment:\n      MYSQL_ROOT_PASSWORD: root1234\n")
    assert len(f) == 1 and f[0]["rule_id"] == "compose-plaintext-secret"