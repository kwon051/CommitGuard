"""Docker Compose 위험 설정 탐지 (기능: compose-check).

docker-compose.yml 등에서 흔한 위험 설정을 찾아 공통 형식(docs/finding-format.md)으로 바꾼다.

탐지 규칙:
  compose-plaintext-secret  - environment에 ${VAR} 참조가 아닌 비밀번호/키가 평문으로 박힘
  compose-exposed-db-port   - ports로 3306/5432/6379 등 DB 포트를 호스트(전체 인터페이스)에 공개
  compose-privileged        - privileged: true (컨테이너가 호스트 권한 획득 가능)
  compose-docker-socket     - /var/run/docker.sock 마운트 (호스트 Docker 전체 제어 = 사실상 호스트 탈취)
  compose-host-network      - network_mode: host (네트워크 격리 우회)
  compose-sensitive-mount   - /, /etc, /root 같은 민감 호스트 경로를 통째로 마운트
  compose-dangerous-cap     - SYS_ADMIN 등 위험한 Linux capability 추가

줄 번호(line)는 YAML 파서가 안정적으로 주지 않아 None으로 둔다 (Trivy와 동일, 화면엔 '확인 불가').

명령줄 사용 (worker 폴더에서):
    python -m scanners.compose_check <저장소경로> [--out findings.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from typing import Any

import yaml

TOOL = "compose-check"
DB_TEXT_MAX = 255           # db/init.sql: file·title·fingerprint가 VARCHAR(255)
MAX_FILE_SIZE = 1_000_000   # 1MB 넘는 compose 파일은 읽지 않음
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}

# 대상 파일: docker-compose.yml, compose.yaml, docker-compose.prod.yml 등
COMPOSE_RE = re.compile(r"(^|/)(docker-)?compose(\.[\w.-]+)?\.ya?ml$", re.IGNORECASE)

# 평문으로 두면 안 되는 환경변수 키에 들어가는 단어 (대소문자 무시, 부분 일치)
SECRET_WORDS = ("password", "passwd", "secret", "token", "private_key", "api_key", "access_key")

# 외부에 열리면 위험한 DB/캐시 포트
DB_PORTS = {
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis/Valkey", 27017: "MongoDB",
    1433: "SQL Server", 5984: "CouchDB", 9200: "Elasticsearch", 11211: "Memcached",
}
# 로컬에만 묶이면 외부 노출이 아니라서 넘어가는 호스트 IP
LOCAL_IPS = {"127.0.0.1", "localhost", "::1"}

# 호스트 Docker를 통째로 제어하게 되는 소켓
DOCKER_SOCKETS = {"/var/run/docker.sock", "/run/docker.sock"}
# 통째로 마운트하면 위험한 호스트 경로 (하위 파일 하나만 마운트하는 건 제외하려고 '정확히 이 경로'만 본다)
SENSITIVE_HOST_PATHS = {
    "/", "/etc", "/root", "/home", "/var", "/var/run", "/var/lib",
    "/boot", "/sys", "/proc", "/usr", "/bin", "/sbin", "/lib",
}
# 추가하면 위험한 Linux capability
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO",
                  "NET_ADMIN", "NET_RAW", "DAC_READ_SEARCH", "DAC_OVERRIDE"}


# ───────────────────── 공통 형식 helper ─────────────────────

def _fit(text: str, limit: int = DB_TEXT_MAX) -> str:
    """VARCHAR(255)를 넘으면 MySQL 저장이 실패해 검사 전체가 날아가므로 자른다."""
    return text if len(text) <= limit else text[:limit - 3] + "..."


def make_fingerprint(rule: str, file: str, ident: str) -> str:
    """compose-check:규칙:파일:식별자. 255자를 넘으면 해시로 줄인다."""
    fp = f"{TOOL}:{rule}:{file}:{ident}"
    if len(fp) > DB_TEXT_MAX:
        fp = f"{TOOL}:sha256:{hashlib.sha256(fp.encode('utf-8')).hexdigest()}"
    return fp


def _finding(rule: str, severity: str, file: str, ident: str,
             title: str, why: str, fix: str) -> dict[str, Any]:
    """공통 형식 v1 dict 하나를 만든다. line은 항상 None(YAML 줄번호 없음)."""
    return {
        "tool": TOOL,
        "rule_id": rule,
        "fingerprint": make_fingerprint(rule, file, ident),
        "severity": severity,
        "file": _fit(file),
        "line": None,
        "title": _fit(title),
        "why": why,
        "fix": fix,
        "status": "open",
    }


# ───────────────────── 파싱 helper ─────────────────────

def _is_var_ref(value: str) -> bool:
    """값이 ${VAR}, $VAR 같은 변수 참조를 쓰면 평문이 아니다 → 안전으로 본다."""
    # compose에서 $$는 리터럴 '$' 한 글자다. 먼저 지워야 pa$$word 같은 평문을 변수로 오인하지 않는다.
    return bool(re.search(r"\$\{?\w+", value.replace("$$", "")))


def _env_items(env: Any):
    """environment를 (키, 값) 목록으로 정규화한다. dict·list 두 형식 모두 지원."""
    if isinstance(env, dict):
        for k, v in env.items():
            yield str(k), v
    elif isinstance(env, list):
        for item in env:
            if not isinstance(item, str):
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                yield k.strip(), v
            else:
                yield item.strip(), None   # 값 없음 = 호스트 env 주입, 평문 아님


def _port_entries(ports: Any):
    """ports를 (호스트IP, 컨테이너포트) 목록으로 정규화한다. 짧은/긴 문법 모두 지원."""
    if not isinstance(ports, list):
        return
    for p in ports:
        if isinstance(p, dict):                       # 긴 문법
            target = _to_int(p.get("target"))
            host_ip = str(p.get("host_ip") or "") or None
            if target is not None:
                yield host_ip, target
            continue
        text = str(p).split("/", 1)[0].strip()        # "3306:3306/tcp" -> "3306:3306"
        parts = text.split(":")
        host_ip = None
        if len(parts) == 3:                           # ip:host:container
            host_ip = parts[0] or None
            container = _to_int(parts[2])
        elif len(parts) == 2:                         # host:container (모든 인터페이스)
            container = _to_int(parts[1])
        else:                                         # "3306" (랜덤 호스트 포트로 노출)
            container = _to_int(parts[0])
        if container is not None:
            yield host_ip, container


def _volume_sources(volumes: Any):
    """volumes에서 호스트 바인드 마운트의 '호스트 경로'만 뽑는다. named volume은 건너뛴다."""
    if not isinstance(volumes, list):
        return
    for v in volumes:
        if isinstance(v, dict):                       # 긴 문법
            if v.get("type") == "bind" and v.get("source"):
                yield str(v["source"])
            continue
        parts = str(v).split(":")
        if len(parts) < 2:
            continue                                  # 익명 볼륨
        src = parts[0]
        if src.startswith(("/", "./", "../")):        # 호스트 경로(바인드 마운트)
            yield src


def _to_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# ───────────────────── 탐지 ─────────────────────

def _check_service(svc_name: str, svc: dict, file: str) -> list[dict[str, Any]]:
    """서비스 하나의 위험 설정을 전부 검사한다."""
    out = []

    # 1) 비밀번호/비밀값 평문 기재
    for key, value in _env_items(svc.get("environment")):
        if value is None or str(value) == "":
            continue
        if not any(w in key.lower() for w in SECRET_WORDS):
            continue
        if not any(w in key.lower() for w in SECRET_WORDS):
            continue
        upper = key.upper()
        # 아래는 '평문 비밀번호'가 아니다 → 오탐 방지
        #   *_FILE      : 비밀값이 아니라 시크릿 파일 경로 (오히려 안전한 방식)
        #   ALLOW_EMPTY : 빈 비밀번호 허용 여부 플래그
        #   RANDOM      : 무작위 비밀번호 생성 여부 플래그
        if upper.endswith("_FILE") or "ALLOW_EMPTY" in upper or "RANDOM" in upper:
            continue
        if _is_var_ref(str(value)):
            continue                                  # ${VAR} 참조면 안전
        
        out.append(_finding(
            "compose-plaintext-secret", "HIGH", file, f"{svc_name}:{key}",
            f"[Compose 위험] {svc_name} 서비스의 {key}가 평문으로 적혀 있음",
            "비밀번호·키가 compose 파일에 그대로 노출됩니다. 저장소에 올라가면 누구나 볼 수 있습니다.",
            f"값을 .env로 빼고 '{key}: ${{{key}}}' 처럼 변수로 참조하세요. .env는 저장소에 올리지 마세요."))

    # 2) DB 포트 외부 공개
    for host_ip, container in _port_entries(svc.get("ports")):
        if container not in DB_PORTS or host_ip in LOCAL_IPS:
            continue                                  # 비DB 포트거나 127.0.0.1 바인딩이면 안전
        db = DB_PORTS[container]
        out.append(_finding(
            "compose-exposed-db-port", "HIGH", file, f"{svc_name}:{container}",
            f"[Compose 위험] {svc_name} 서비스의 {db} 포트({container})가 외부에 공개됨",
            f"{db} 포트가 호스트 전체 인터페이스로 열려 외부에서 바로 접속할 수 있습니다. "
            "무차별 대입·데이터 유출 위험이 있습니다.",
            "ports 대신 expose를 쓰거나, 꼭 열어야 하면 '127.0.0.1:...' 로 로컬에만 바인딩하세요."))

    # 3) privileged 모드
    if svc.get("privileged") is True:
        out.append(_finding(
            "compose-privileged", "HIGH", file, svc_name,
            f"[Compose 위험] {svc_name} 서비스가 privileged 모드로 실행됨",
            "privileged 컨테이너는 호스트의 거의 모든 권한을 가져, 컨테이너를 뚫으면 호스트까지 장악할 수 있습니다.",
            "privileged: true를 제거하고, 꼭 필요한 권한만 cap_add로 최소한만 주세요."))

    # 4·5) 볼륨: Docker 소켓 / 민감 호스트 경로 마운트
    for src in _volume_sources(svc.get("volumes")):
        norm = src.rstrip("/") or "/"
        if norm in DOCKER_SOCKETS:
            out.append(_finding(
                "compose-docker-socket", "CRITICAL", file, f"{svc_name}:{norm}",
                f"[Compose 위험] {svc_name} 서비스가 Docker 소켓({norm})을 마운트함",
                "Docker 소켓을 마운트하면 컨테이너가 호스트의 Docker를 통째로 제어할 수 있어, 사실상 호스트 root 권한과 같습니다.",
                "Docker 소켓 마운트를 제거하세요. 꼭 필요하면 socket-proxy로 권한을 제한하세요."))
        elif norm in SENSITIVE_HOST_PATHS:
            out.append(_finding(
                "compose-sensitive-mount", "HIGH", file, f"{svc_name}:{norm}",
                f"[Compose 위험] {svc_name} 서비스가 민감한 호스트 경로({norm})를 마운트함",
                "호스트의 중요한 디렉터리를 통째로 마운트하면 컨테이너가 호스트 파일을 읽거나 바꿀 수 있습니다.",
                "필요한 하위 경로만, 가능하면 읽기 전용(:ro)으로 마운트하세요."))

    # 6) host 네트워크 모드
    if str(svc.get("network_mode") or "").lower() == "host":
        out.append(_finding(
            "compose-host-network", "MEDIUM", file, svc_name,
            f"[Compose 위험] {svc_name} 서비스가 host 네트워크 모드를 사용함",
            "host 네트워크는 컨테이너의 네트워크 격리를 없애, 컨테이너가 호스트의 모든 포트에 그대로 노출됩니다.",
            "network_mode: host를 제거하고 기본 bridge 네트워크에 필요한 포트만 여세요."))

    # 7) 위험한 capability 추가
    caps = svc.get("cap_add")
    if isinstance(caps, list):
        for cap in caps:
            name = str(cap).upper().lstrip("+")
            if name in DANGEROUS_CAPS:
                out.append(_finding(
                    "compose-dangerous-cap", "HIGH", file, f"{svc_name}:{name}",
                    f"[Compose 위험] {svc_name} 서비스가 위험한 권한({name})을 추가함",
                    f"{name} capability는 호스트 장악에 악용될 수 있는 강력한 권한입니다.",
                    f"{name} 제거를 검토하고, 꼭 필요한 최소 권한만 남기세요."))

    return out


def check_compose(file: str, text: str) -> list[dict[str, Any]]:
    """compose 파일 하나(경로, 내용) -> 공통 형식 목록."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return [_finding("compose-parse", "UNKNOWN", file, "parse",
                         f"[확인 불가] {file} compose 파일을 읽지 못함",
                         "YAML 형식이 올바르지 않아 위험 설정을 검사하지 못했습니다.",
                         "compose 파일의 YAML 문법을 확인하세요.")]
    if not isinstance(data, dict):
        return []
    services = data.get("services")
    if not isinstance(services, dict):
        return []

    findings = []
    for svc_name, svc in services.items():
        if isinstance(svc, dict):
            findings.extend(_check_service(str(svc_name), svc, file))
    return findings


def scan(repo_path: str) -> list[dict[str, Any]]:
    """worker가 호출하는 진입점: 저장소 경로 -> 공통 형식 목록."""
    findings = []
    seen: set[str] = set()
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            path = os.path.join(root, fname)
            rel = os.path.relpath(path, repo_path).replace(os.sep, "/")
            if not COMPOSE_RE.search(rel):
                continue
            if os.path.islink(path) or os.path.getsize(path) > MAX_FILE_SIZE:
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                for finding in check_compose(rel, f.read()):
                    if finding["fingerprint"] not in seen:
                        seen.add(finding["fingerprint"])
                        findings.append(finding)
    return findings


def _main() -> None:
    p = argparse.ArgumentParser(description="Docker Compose 위험 설정 탐지 결과를 공통 형식으로 출력")
    p.add_argument("repo", help="검사할 저장소 폴더")
    p.add_argument("--out", help="공통 형식 JSON 저장 경로 (생략하면 화면에 출력)")
    args = p.parse_args()

    findings = scan(args.repo)
    text = json.dumps(findings, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text, end="")


if __name__ == "__main__":
    _main()