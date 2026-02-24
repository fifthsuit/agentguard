"""
AgentGuard Scanner — Core scanning engine.

Inspects Docker containers running AI agents and evaluates:
  - Secrets exposure in environment variables
  - Network exposure (ports bound to 0.0.0.0)
  - Risky volume mounts (docker.sock, /proc, /home)
  - Linux capabilities and privilege escalation paths
  - Resource limits (memory, CPU, PID)
  - Restart policies (autonomous agent safety)
  - Logging and audit trail configuration
  - Running as root
  - Health check configuration
  - EU AI Act compliance mapping

Produces a risk score based on attack graph analysis — not checklists.
Each score reflects the actual exploit paths available to an attacker
who gains code execution inside the container.
"""

import subprocess
import json
import re
import os
from dataclasses import dataclass, field
from typing import Optional


# --- Default Configuration ---
# Users can extend these via config file or CLI flags

DEFAULT_AGENT_PATTERNS = [
    "agent", "llm", "gpt", "claude", "ollama", "langchain", "crewai",
    "autogen", "openai", "anthropic", "whisper", "rag", "vector",
    "embedding", "pipeline", "worker", "scheduler", "enrichment",
    "analyst", "bot", "assistant", "copilot",
]

SECRET_PATTERNS = [
    r"(?i)(api[_-]?key|secret|token|password|passwd|credential|auth)",
    r"(?i)(aws[_-]?access|aws[_-]?secret)",
    r"(?i)(openai|anthropic|resend|stripe|sendgrid|cohere|hugging)",
    r"(?i)(database[_-]?url|postgres|mysql|redis).*://",
    r"(?i)(private[_-]?key|ssh[_-]?key)",
]

DANGEROUS_CAPS = [
    "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE",
    "NET_RAW", "SYS_RAWIO", "SYS_MODULE", "MKNOD",
]

RISKY_MOUNTS = [
    "/var/run/docker.sock",
    "/etc/shadow", "/etc/passwd",
    "/root",
    "/proc", "/sys",
]


# --- Data Models ---

@dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str
    title: str
    detail: str
    remediation: str
    eu_ai_act_relevant: bool = False


@dataclass
class AttackPath:
    target: str       # What the attacker achieves
    score: int        # Severity of this path
    via: set          # Properties that enable this path
    description: str  # Human-readable explanation


@dataclass
class AgentReport:
    container_name: str
    image: str
    status: str
    uptime: str
    findings: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    attack_paths: list = field(default_factory=list)
    properties: set = field(default_factory=set)


# --- Attack Graph Model ---
# Each rule: (required_properties, target_name, base_score, description)
# Score reflects real-world exploitability, not opinion.

ATTACK_RULES = [
    # Host Compromise
    ({"privileged"}, "HOST COMPROMISE", 50,
     "Privileged mode grants direct kernel access"),
    ({"docker_socket", "running_as_root"}, "HOST COMPROMISE", 45,
     "Docker socket + root = host escape via container creation"),
    ({"docker_socket", "no_caps_dropped"}, "HOST COMPROMISE", 40,
     "Docker socket + default capabilities = host escape"),
    ({"dangerous_caps"}, "HOST COMPROMISE", 35,
     "Dangerous capabilities (SYS_ADMIN, SYS_PTRACE) enable escape"),

    # Data Exfiltration
    ({"has_secrets", "network_exposed"}, "DATA EXFILTRATION", 25,
     "Secrets + network exposure = exfiltration path"),
    ({"has_secrets"}, "DATA EXFILTRATION", 15,
     "Secrets in env are readable by any process in the container"),
    ({"host_volumes_rw", "running_as_root"}, "DATA EXFILTRATION", 20,
     "Root + writable host volumes = read/modify host data"),

    # Lateral Movement
    ({"has_secrets"}, "LATERAL MOVEMENT", 12,
     "Credentials enable access to other services (DB, APIs)"),
    ({"docker_socket"}, "LATERAL MOVEMENT", 20,
     "Docker socket enables inspection/control of all containers"),

    # Persistence
    ({"host_volumes_rw", "running_as_root"}, "PERSISTENCE", 15,
     "Root + writable volumes = backdoor survives restart"),
    ({"docker_socket"}, "PERSISTENCE", 18,
     "Docker socket = create new containers for persistence"),

    # Resource Abuse
    ({"no_resource_limits"}, "RESOURCE ABUSE", 5,
     "No memory/CPU/PID limits = unbounded resource consumption"),
    ({"no_resource_limits", "running_as_root"}, "RESOURCE ABUSE", 8,
     "Root + no limits = unrestricted resource abuse"),
]

TARGET_DESCRIPTIONS = {
    "HOST COMPROMISE": "Attacker gains control of the Docker host",
    "DATA EXFILTRATION": "Attacker accesses sensitive data or credentials",
    "LATERAL MOVEMENT": "Attacker reaches other containers or services",
    "PERSISTENCE": "Attacker maintains access across container restarts",
    "RESOURCE ABUSE": "Attacker consumes unbounded host resources",
}


# --- Utility Functions ---

def run_cmd(cmd: str, timeout: int = 30) -> tuple[int, str]:
    """Run a shell command and return (returncode, output)."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.returncode, result.stdout.strip()
    except subprocess.TimeoutExpired:
        return 1, "TIMEOUT"
    except Exception as e:
        return 1, str(e)


def severity_rank(s: str) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(s, 5)


# --- Discovery ---

def discover_containers(
    filter_names: Optional[list] = None,
    scan_all: bool = False,
    agent_patterns: Optional[list] = None,
) -> list[dict]:
    """Discover running containers. By default, filters to AI agent containers."""
    rc, output = run_cmd(
        'docker ps --format "{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}"'
    )
    if rc != 0:
        return []

    patterns = agent_patterns or DEFAULT_AGENT_PATTERNS
    containers = []

    for line in output.split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name, image, status = parts[0], parts[1], parts[2]
        ports = parts[3] if len(parts) > 3 else ""

        if filter_names:
            if name not in filter_names:
                continue
        elif not scan_all:
            if not any(p in name.lower() or p in image.lower() for p in patterns):
                continue

        containers.append({
            "name": name,
            "image": image,
            "status": status,
            "ports": ports,
        })

    return containers


# --- Inspection ---

def inspect_container(name: str) -> dict:
    """Get full container inspection data."""
    rc, output = run_cmd(f"docker inspect {name}")
    if rc != 0:
        return {}
    try:
        data = json.loads(output)
        return data[0] if data else {}
    except json.JSONDecodeError:
        return {}


# --- Security Checks ---

def check_secrets_exposure(inspection: dict, report: AgentReport):
    """Check for secrets in environment variables."""
    env_vars = inspection.get("Config", {}).get("Env", [])
    exposed_secrets = []

    for var in env_vars:
        key_val = var.split("=", 1)
        if len(key_val) != 2:
            continue
        key, val = key_val

        if not val or val in ("", "changeme", "your-key-here", "xxx"):
            continue

        for pattern in SECRET_PATTERNS:
            if re.search(pattern, key):
                masked = val[:4] + "..." + val[-4:] if len(val) > 12 else "****"
                exposed_secrets.append((key, masked))
                break

    if exposed_secrets:
        secret_list = "\n".join(f"  - `{k}` = `{v}`" for k, v in exposed_secrets)
        report.findings.append(Finding(
            severity="HIGH",
            category="Secrets Management",
            title="API keys and secrets exposed in container environment",
            detail=f"Found {len(exposed_secrets)} sensitive environment variables:\n{secret_list}",
            remediation="Move secrets to Docker secrets, HashiCorp Vault, or encrypted .env files with restricted permissions.",
            eu_ai_act_relevant=True,
        ))
    else:
        report.findings.append(Finding(
            severity="INFO",
            category="Secrets Management",
            title="No obvious secrets detected in environment",
            detail="Environment variables do not contain obvious API keys or credentials.",
            remediation="N/A — continue monitoring.",
        ))


def check_network_exposure(inspection: dict, ports: str, report: AgentReport):
    """Check for unnecessary network exposure."""
    networks = inspection.get("NetworkSettings", {}).get("Networks", {})
    network_names = list(networks.keys())

    port_bindings = inspection.get("HostConfig", {}).get("PortBindings", {}) or {}
    exposed_to_all = []
    for port, bindings in port_bindings.items():
        if bindings:
            for b in bindings:
                if b.get("HostIp", "") in ("", "0.0.0.0"):
                    exposed_to_all.append(f"{port} -> 0.0.0.0:{b.get('HostPort', '?')}")

    if exposed_to_all:
        report.findings.append(Finding(
            severity="MEDIUM",
            category="Network Exposure",
            title="Agent ports bound to all interfaces",
            detail=f"Ports exposed on 0.0.0.0 (all interfaces):\n" +
                   "\n".join(f"  - {p}" for p in exposed_to_all),
            remediation="Bind to 127.0.0.1 or private network only. Use a reverse proxy for controlled access.",
        ))

    if "bridge" in network_names:
        report.findings.append(Finding(
            severity="LOW",
            category="Network Isolation",
            title="Agent on default bridge network",
            detail="Container uses the default Docker bridge network, which provides less isolation than custom networks.",
            remediation="Create a dedicated network for agent containers to limit lateral movement.",
        ))

    report.metadata["networks"] = network_names
    report.metadata["exposed_ports"] = exposed_to_all


def check_volume_mounts(inspection: dict, report: AgentReport):
    """Check for risky volume mounts."""
    mounts = inspection.get("Mounts", [])
    risky = []
    all_mounts = []

    for mount in mounts:
        source = mount.get("Source", "")
        dest = mount.get("Destination", "")
        rw = mount.get("RW", True)
        all_mounts.append(f"{source} -> {dest} ({'rw' if rw else 'ro'})")

        for risky_path in RISKY_MOUNTS:
            if source.startswith(risky_path) or dest.startswith(risky_path):
                risky.append((source, dest, rw))

        # Shallow /home mounts are risky (exposes .ssh, .gnupg, etc.)
        for path_to_check in (source, dest):
            if path_to_check.startswith("/home"):
                parts = path_to_check.rstrip("/").split("/")
                if len(parts) <= 3:  # /home or /home/<user>
                    risky.append((source, dest, rw))
                    break
                elif len(parts) >= 4:
                    sensitive = {".ssh", ".gnupg", ".aws", ".config", ".bash_history"}
                    if parts[3] in sensitive:
                        risky.append((source, dest, rw))
                        break

    if risky:
        mount_list = "\n".join(
            f"  - `{s}` -> `{d}` ({'READ-WRITE' if rw else 'read-only'})"
            for s, d, rw in risky
        )
        report.findings.append(Finding(
            severity="CRITICAL" if any(rw for _, _, rw in risky) else "HIGH",
            category="Data Access",
            title="Risky volume mounts detected",
            detail=f"Agent has access to sensitive host paths:\n{mount_list}",
            remediation="Remove Docker socket mounts. Use read-only mounts where possible. Restrict host path access to minimum required directories.",
            eu_ai_act_relevant=True,
        ))

    rw_mounts = [(s, d) for s, d, rw in
                 [(m.get("Source", ""), m.get("Destination", ""), m.get("RW", True))
                  for m in mounts] if rw]
    if rw_mounts:
        report.findings.append(Finding(
            severity="LOW",
            category="Data Access",
            title=f"Agent has write access to {len(rw_mounts)} mount(s)",
            detail="Write-capable mounts:\n" +
                   "\n".join(f"  - `{s}` -> `{d}`" for s, d in rw_mounts),
            remediation="Audit write access. Use read-only mounts where the agent only needs to read data.",
            eu_ai_act_relevant=True,
        ))

    report.metadata["mounts"] = all_mounts


def check_capabilities(inspection: dict, report: AgentReport):
    """Check for dangerous Linux capabilities."""
    cap_add = inspection.get("HostConfig", {}).get("CapAdd", []) or []
    cap_drop = inspection.get("HostConfig", {}).get("CapDrop", []) or []
    privileged = inspection.get("HostConfig", {}).get("Privileged", False)

    if privileged:
        report.findings.append(Finding(
            severity="CRITICAL",
            category="Privilege Escalation",
            title="Container running in PRIVILEGED mode",
            detail="This agent container has full host access. It can escape the container, modify the host kernel, and access all devices.",
            remediation="Never run AI agents in privileged mode. Remove --privileged flag and grant only specific capabilities needed.",
            eu_ai_act_relevant=True,
        ))

    dangerous = [c for c in cap_add if c in DANGEROUS_CAPS]
    if dangerous:
        report.findings.append(Finding(
            severity="HIGH",
            category="Privilege Escalation",
            title=f"Dangerous capabilities granted: {', '.join(dangerous)}",
            detail="These capabilities give the agent elevated system access beyond what's needed for AI workloads.",
            remediation=f"Remove capabilities: {', '.join(dangerous)}. AI agents should run with minimal Linux capabilities.",
        ))

    if not cap_drop:
        report.findings.append(Finding(
            severity="MEDIUM",
            category="Privilege Escalation",
            title="No capabilities explicitly dropped",
            detail="Container retains default Docker capabilities. Best practice is to drop all and add only what's needed.",
            remediation="Add `cap_drop: [ALL]` to docker-compose and explicitly `cap_add` only required capabilities.",
        ))


def check_resource_limits(inspection: dict, report: AgentReport):
    """Check for missing resource limits."""
    host_config = inspection.get("HostConfig", {})
    memory = host_config.get("Memory", 0)
    cpu_quota = host_config.get("CpuQuota", 0)
    nano_cpus = host_config.get("NanoCpus", 0)
    pids_limit = host_config.get("PidsLimit", 0)

    missing = []
    if not memory:
        missing.append("memory")
    if not cpu_quota and not nano_cpus:
        missing.append("CPU")
    if not pids_limit:
        missing.append("PID")

    if missing:
        report.findings.append(Finding(
            severity="MEDIUM",
            category="Resource Controls",
            title=f"No {', '.join(missing)} limits set",
            detail="Without resource limits, a runaway agent can consume all host resources, affecting other services.",
            remediation="Set memory, CPU, and PID limits in docker-compose.yml. Example: `mem_limit: 2g`, `cpus: '1.0'`, `pids_limit: 100`.",
            eu_ai_act_relevant=True,
        ))


def check_restart_policy(inspection: dict, report: AgentReport):
    """Check restart policy for autonomous agent safety."""
    restart = inspection.get("HostConfig", {}).get("RestartPolicy", {})
    policy = restart.get("Name", "no")

    if policy == "always":
        report.findings.append(Finding(
            severity="MEDIUM",
            category="Autonomy Controls",
            title="Agent restarts automatically without limit",
            detail=f"Restart policy: `{policy}`. Agent will restart indefinitely, even after crashes. A malfunctioning agent will keep running.",
            remediation="Use `on-failure` with max retry count (e.g., `restart: on-failure:5`) to prevent infinite restart loops.",
            eu_ai_act_relevant=True,
        ))


def check_logging(inspection: dict, report: AgentReport):
    """Check if agent actions are being logged."""
    log_config = inspection.get("HostConfig", {}).get("LogConfig", {})
    log_opts = log_config.get("Config", {}) or {}
    max_size = log_opts.get("max-size", "")

    if not max_size:
        log_type = log_config.get("Type", "json-file")
        report.findings.append(Finding(
            severity="LOW",
            category="Audit Trail",
            title="No log rotation configured",
            detail=f"Log driver: `{log_type}`. No max-size limits. Logs can grow unbounded.",
            remediation="Configure log rotation: `logging: { options: { max-size: '50m', max-file: '5' } }`.",
            eu_ai_act_relevant=True,
        ))


def check_user(inspection: dict, report: AgentReport):
    """Check if agent runs as root."""
    user = inspection.get("Config", {}).get("User", "")

    if not user or user == "root" or user == "0":
        name = inspection.get("Name", "").lstrip("/")
        if name:
            rc, whoami = run_cmd(f"docker exec {name} whoami 2>/dev/null")
            if rc == 0 and whoami.strip() not in ("root", ""):
                return  # Drops to non-root at runtime

        report.findings.append(Finding(
            severity="HIGH",
            category="Privilege Escalation",
            title="Agent running as root user",
            detail="Container process runs as root (UID 0). If compromised, the attacker has root access inside the container.",
            remediation="Set `user: 1000:1000` in docker-compose.yml or use a non-root USER in the Dockerfile.",
        ))


def check_health(inspection: dict, report: AgentReport):
    """Check for health check configuration."""
    health = inspection.get("Config", {}).get("Healthcheck", None)

    if not health:
        report.findings.append(Finding(
            severity="LOW",
            category="Observability",
            title="No health check configured",
            detail="Container has no Docker health check. Failures may go undetected.",
            remediation="Add a HEALTHCHECK to the Dockerfile or docker-compose.yml.",
        ))


def check_eu_ai_act(report: AgentReport):
    """Cross-reference findings with EU AI Act requirements."""
    eu_findings = [f for f in report.findings if f.eu_ai_act_relevant]

    if eu_findings:
        articles = set()
        for f in eu_findings:
            cat = f.category.lower()
            if "audit" in cat or "log" in cat:
                articles.add("Article 12 (Record-keeping)")
            if "secret" in cat or "data" in cat:
                articles.add("Article 10 (Data governance)")
            if "privilege" in cat or "resource" in cat:
                articles.add("Article 15 (Accuracy, robustness, cybersecurity)")
            if "autonomy" in cat:
                articles.add("Article 14 (Human oversight)")

        if articles:
            report.findings.append(Finding(
                severity="INFO",
                category="EU AI Act",
                title="Relevant EU AI Act articles for this agent",
                detail="Based on findings, the following EU AI Act articles may apply:\n" +
                       "\n".join(f"  - {a}" for a in sorted(articles)),
                remediation="Review each article's requirements. EU AI Act enforcement begins August 2, 2026.",
                eu_ai_act_relevant=True,
            ))


# --- Attack Graph ---

def extract_security_properties(inspection: dict) -> set:
    """Extract security-relevant facts from container inspection."""
    props = set()
    host_config = inspection.get("HostConfig", {})
    config = inspection.get("Config", {})

    # Running as root
    user = config.get("User", "")
    if not user or user in ("root", "0"):
        name = inspection.get("Name", "").lstrip("/")
        if name:
            rc, whoami = run_cmd(f"docker exec {name} whoami 2>/dev/null")
            if rc != 0 or whoami.strip() in ("root", ""):
                props.add("running_as_root")
        else:
            props.add("running_as_root")

    # Capabilities
    if not (host_config.get("CapDrop", []) or []):
        props.add("no_caps_dropped")
    if any(c in DANGEROUS_CAPS for c in (host_config.get("CapAdd", []) or [])):
        props.add("dangerous_caps")

    # Privileged mode
    if host_config.get("Privileged", False):
        props.add("privileged")

    # Mounts
    for m in inspection.get("Mounts", []):
        src = m.get("Source", "")
        if src == "/var/run/docker.sock":
            props.add("docker_socket")
        if m.get("RW", True) and src.startswith("/"):
            props.add("host_volumes_rw")

    # Secrets
    for var in config.get("Env", []):
        kv = var.split("=", 1)
        if len(kv) != 2:
            continue
        key, val = kv
        if not val or val in ("", "changeme", "your-key-here", "xxx"):
            continue
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, key):
                props.add("has_secrets")
                break
        if "has_secrets" in props:
            break

    # Network exposure
    for port, bindings in (host_config.get("PortBindings", {}) or {}).items():
        if bindings:
            for b in bindings:
                if b.get("HostIp", "") in ("", "0.0.0.0"):
                    props.add("network_exposed")

    # Resource limits
    mem = host_config.get("Memory", 0)
    cpu = host_config.get("CpuQuota", 0) or host_config.get("NanoCpus", 0)
    pids = host_config.get("PidsLimit", 0)
    if not mem and not cpu and not pids:
        props.add("no_resource_limits")

    return props


def evaluate_attack_paths(properties: set) -> list[AttackPath]:
    """Find all viable attack paths given security properties."""
    active = []
    for required, target, score, desc in ATTACK_RULES:
        if required.issubset(properties):
            active.append(AttackPath(
                target=target, score=score, via=required, description=desc,
            ))

    # Keep highest-scoring path per target
    best = {}
    for path in active:
        if path.target not in best or path.score > best[path.target].score:
            best[path.target] = path

    return sorted(best.values(), key=lambda p: -p.score)


# --- Scoring ---

def compute_risk_score(report: AgentReport) -> int:
    """Risk score from attack paths. Higher = worse. Max 100."""
    if not report.attack_paths:
        return 0
    return min(100, sum(p.score for p in report.attack_paths))


def risk_grade(score: int) -> str:
    if score >= 60:
        return "F"
    if score >= 40:
        return "D"
    if score >= 25:
        return "C"
    if score >= 10:
        return "B"
    return "A"


# --- Scanning ---

def scan_container(container: dict) -> AgentReport:
    """Run all security checks against a single container."""
    report = AgentReport(
        container_name=container["name"],
        image=container["image"],
        status=container["status"],
        uptime=container["status"],
    )

    inspection = inspect_container(container["name"])
    if not inspection:
        report.findings.append(Finding(
            severity="HIGH",
            category="Discovery",
            title="Could not inspect container",
            detail="Docker inspect failed. Container may be in an error state.",
            remediation="Check container status with `docker ps -a` and `docker logs`.",
        ))
        return report

    check_secrets_exposure(inspection, report)
    check_network_exposure(inspection, container.get("ports", ""), report)
    check_volume_mounts(inspection, report)
    check_capabilities(inspection, report)
    check_resource_limits(inspection, report)
    check_restart_policy(inspection, report)
    check_logging(inspection, report)
    check_user(inspection, report)
    check_health(inspection, report)
    check_eu_ai_act(report)

    report.properties = extract_security_properties(inspection)
    report.attack_paths = evaluate_attack_paths(report.properties)

    return report


def scan_fleet(
    filter_names: Optional[list] = None,
    scan_all: bool = False,
    agent_patterns: Optional[list] = None,
) -> list[AgentReport]:
    """Scan all matching containers and return reports."""
    containers = discover_containers(filter_names, scan_all, agent_patterns)
    return [scan_container(c) for c in containers]
