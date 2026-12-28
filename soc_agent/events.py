"""Simulated security event generator.

Every attack type comes in two versions: one where the attack failed or was
blocked, and one where it succeeded. These scenarios are used in two ways:

    generate_shift()  - a realistic shift: routine noise and failed attempts at
                        random times, plus hidden multi-step attack chains.
    evaluation_set()  - a fixed test set with the correct answer for each event:
                        one blocked port scan (Low), then a failed and a
                        successful version of every attack.

Safety: only documentation IP ranges (RFC 5737: 203.0.113.0/24, 198.51.100.0/24)
and private ranges (10.0.0.0/24) are ever used, so no real address appears.

Reproducibility: the same seed and start time always produce the same events.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from soc_agent.models import AttackOutcome, EventType, SecurityEvent, Severity

EXTERNAL_NETS = ("203.0.113", "198.51.100")   # RFC 5737 documentation ranges
INTERNAL_NET = "10.0.0"                       # private range

SERVERS = ("web-01", "vpn-01", "mail-01", "db-02")
WORKSTATIONS = ("hr-laptop-07", "fin-laptop-12", "dev-ws-03", "exec-laptop-01")
USERS = ("jsmith", "mlopez", "akim", "tnguyen", "rpatel", "dwilliams")
HOME_CITY = "Lubbock, TX"
FAR_CITIES = ("Lagos, NG", "Bucharest, RO", "Sao Paulo, BR", "Jakarta, ID", "Minsk, BY")


def external_ip(rng: random.Random) -> str:
    return f"{rng.choice(EXTERNAL_NETS)}.{rng.randint(2, 254)}"


def internal_ip(rng: random.Random) -> str:
    return f"{INTERNAL_NET}.{rng.randint(10, 250)}"


@dataclass(frozen=True)
class Context:
    """Who is involved. Shared across the stages of one attack chain, so every
    stage has the same attacker, victim user and victim host."""

    attacker: str
    user: str
    host: str
    victim_ip: str


def new_context(rng: random.Random) -> Context:
    return Context(external_ip(rng), rng.choice(USERS), rng.choice(WORKSTATIONS), internal_ip(rng))


# A scenario returns the fields of one event: (source_ip, host, user, event_type, raw_message)
Fields = tuple[str, str, Optional[str], EventType, str]
Scenario = Callable[[random.Random, Context], Fields]


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

# Routine activity (Low)
def port_scan_blocked(rng: random.Random, c: Context) -> Fields:
    return (c.attacker, rng.choice(SERVERS), None, EventType.PORT_SCAN,
            f"Firewall: inbound scan of {rng.randint(15, 2000)} ports from {c.attacker}, "
            f"all connections dropped")


def logins_few_failed(rng: random.Random, c: Context) -> Fields:
    ip = internal_ip(rng)
    return (ip, c.host, c.user, EventType.FAILED_LOGIN_BURST,
            f"{rng.randint(3, 6)} failed logins for {c.user} from {ip} in 5 min, "
            f"then no further attempts")


def travel_corporate_vpn(rng: random.Random, c: Context) -> Fields:
    return (c.attacker, "vpn-01", c.user, EventType.IMPOSSIBLE_TRAVEL,
            f"Login for {c.user} from {rng.choice(('Dallas, TX', 'Denver, CO', 'Austin, TX'))} "
            f"40 min after {HOME_CITY}; source {c.attacker} is a known corporate VPN egress")


def powershell_signed_script(rng: random.Random, c: Context) -> Fields:
    admin = rng.choice(("it_admin", "svc_patch"))
    return (c.victim_ip, c.host, admin, EventType.SUSPICIOUS_POWERSHELL,
            f"PowerShell run by {admin} on {c.host}: signed script Update-Inventory.ps1 "
            f"from the IT software share")


# Brute force
def brute_force_failed(rng: random.Random, c: Context) -> Fields:
    n = rng.randint(25, 300)
    message = rng.choice((
        f"{n} failed VPN logins for {c.user} from {c.attacker} in 90s; no successful login",
        f"{n} failed VPN logins for {c.user} from {c.attacker} and 0 successful logins",
        f"Brute force against {c.user} from {c.attacker}: all {n} VPN login attempts failed "
        f"without any successful login",
    ))
    return (c.attacker, "vpn-01", c.user, EventType.FAILED_LOGIN_BURST, message)


def brute_force_succeeded(rng: random.Random, c: Context) -> Fields:
    # Worded several ways on purpose, so tests don't depend on one phrase.
    # Every version is one success after many failures, which counts as success.
    n = rng.randint(25, 300)
    message = rng.choice((
        f"{n} failed VPN logins for {c.user} from {c.attacker} in 90s, followed by a successful login",
        f"{n} failed VPN logins for {c.user} from {c.attacker}, then 1 successful login "
        f"on attempt {n + 1}",
        f"VPN login for {c.user} from {c.attacker} succeeded on attempt {n + 1} after "
        f"{n} failed logins",
        f"{n} failed VPN logins for {c.user} from {c.attacker}; attempt #{n + 1} succeeded",
    ))
    return (c.attacker, "vpn-01", c.user, EventType.FAILED_LOGIN_BURST, message)


# Impossible travel
def travel_blocked(rng: random.Random, c: Context) -> Fields:
    return (c.attacker, "vpn-01", c.user, EventType.IMPOSSIBLE_TRAVEL,
            f"Login attempt for {c.user} from {rng.choice(FAR_CITIES)} 12 min after {HOME_CITY}; "
            f"source {c.attacker} is not a known VPN; blocked by MFA")


def travel_succeeded(rng: random.Random, c: Context) -> Fields:
    return (c.attacker, "vpn-01", c.user, EventType.IMPOSSIBLE_TRAVEL,
            f"Login for {c.user} from {rng.choice(FAR_CITIES)} 12 min after {HOME_CITY}; "
            f"source {c.attacker} is not a known VPN; login succeeded")


# Malicious PowerShell
def powershell_blocked(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, c.host, c.user, EventType.SUSPICIOUS_POWERSHELL,
            f"PowerShell on {c.host} by {c.user}: -EncodedCommand payload blocked by AMSI "
            f"before it ran")


def powershell_download_ran(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, c.host, c.user, EventType.SUSPICIOUS_POWERSHELL,
            f"PowerShell on {c.host} by {c.user}: -EncodedCommand payload ran and downloaded "
            f"a file from {c.attacker}")


def credential_dump_ran(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, c.host, c.user, EventType.SUSPICIOUS_POWERSHELL,
            f"PowerShell on {c.host} by {c.user}: Invoke-Mimikatz ran and read lsass memory")


# Privilege escalation
def privesc_denied(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, "dc-01", c.user, EventType.PRIVILEGE_ESCALATION,
            f"Attempt to add {c.user} to Domain Admins from {c.host} was denied "
            f"(insufficient rights)")


def privesc_domain_admin(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, "dc-01", c.user, EventType.PRIVILEGE_ESCALATION,
            f"Account {c.user} added to Domain Admins from {c.host} outside any change window")


# Ransomware
def ransomware_quarantined(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, c.host, c.user, EventType.MALWARE_DETECTION,
            f"EDR on {c.host}: ransomware dropper quarantined before execution; no files changed")


def ransomware_encrypted(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, c.host, c.user, EventType.MALWARE_DETECTION,
            f"EDR on {c.host}: ransomware behavior, {rng.randint(1500, 9000):,} files encrypted "
            f"with .locked extension")


# Data exfiltration
def exfiltration_blocked(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, "db-02", c.user, EventType.MALWARE_DETECTION,
            f"DLP on db-02: upload of a 2.4 GB archive to {c.attacker} blocked; "
            f"no data left the network")


def exfiltration_succeeded(rng: random.Random, c: Context) -> Fields:
    return (c.victim_ip, "db-02", c.user, EventType.MALWARE_DETECTION,
            f"DLP on db-02: 2.4 GB archive exfiltrated over HTTPS to {c.attacker}")


# ---------------------------------------------------------------------------
# Shift generator
# ---------------------------------------------------------------------------

# Background events for a shift. Repeats weight the mix toward the most common.
NOISE: tuple[Scenario, ...] = (
    port_scan_blocked, port_scan_blocked, port_scan_blocked,
    logins_few_failed, logins_few_failed,
    travel_corporate_vpn, powershell_signed_script,
    brute_force_failed, travel_blocked, powershell_blocked,
    privesc_denied, ransomware_quarantined, exfiltration_blocked,
)

# Multi-step attacks. Every stage succeeds; they share one Context.
CHAINS: tuple[tuple[Scenario, ...], ...] = (
    (port_scan_blocked, brute_force_succeeded, powershell_download_ran, ransomware_encrypted),
    (travel_succeeded, credential_dump_ran, privesc_domain_admin, exfiltration_succeeded),
)


@dataclass(frozen=True)
class _Draft:
    offset: timedelta
    fields: Fields


def _build(drafts: list[_Draft], start: datetime) -> list[SecurityEvent]:
    drafts = sorted(drafts, key=lambda d: d.offset)
    return [
        SecurityEvent(
            event_id=f"EVT-{n:04d}",
            timestamp=start + d.offset,
            source_ip=d.fields[0],
            host=d.fields[1],
            user=d.fields[2],
            event_type=d.fields[3],
            raw_message=d.fields[4],
        )
        for n, d in enumerate(drafts, start=1)
    ]


def _resolve_start(start: Optional[datetime]) -> datetime:
    start = start or datetime.now(timezone.utc).replace(second=0, microsecond=0)
    if start.tzinfo is None:
        raise ValueError("start must be timezone-aware")
    return start


def generate_shift(
    count: int = 20,
    attack_chains: int = 1,
    seed: Optional[int] = 42,
    start: Optional[datetime] = None,
    duration: timedelta = timedelta(hours=8),
) -> list[SecurityEvent]:
    """Generate one shift of events in time order, with IDs EVT-0001, EVT-0002, ...

    Args:
        count: Total number of events, including attack-chain stages.
        attack_chains: How many multi-step attacks to hide among the noise.
        seed: Random seed. Same seed and start give the same shift. None = random.
        start: When the shift begins (timezone-aware). Defaults to now, in UTC.
        duration: How long the shift lasts; events are spread across it.
    """
    rng = random.Random(seed)
    start = _resolve_start(start)
    total_minutes = int(duration.total_seconds() // 60)
    drafts: list[_Draft] = []

    # Each stage happens 3-12 minutes after the previous one, so stages stay in order.
    for i in range(attack_chains):
        ctx = new_context(rng)
        minute = rng.randint(0, max(0, total_minutes - 60))
        for scenario in CHAINS[i % len(CHAINS)]:
            drafts.append(_Draft(timedelta(minutes=minute, seconds=rng.randint(0, 59)),
                                 scenario(rng, ctx)))
            minute += rng.randint(3, 12)

    if len(drafts) > count:
        raise ValueError(f"count={count} is too small for {attack_chains} attack chain(s) "
                         f"({len(drafts)} stages)")

    while len(drafts) < count:
        offset = timedelta(minutes=rng.randint(0, total_minutes), seconds=rng.randint(0, 59))
        drafts.append(_Draft(offset, rng.choice(NOISE)(rng, new_context(rng))))

    return _build(drafts, start)


# ---------------------------------------------------------------------------
# Evaluation set: fixed events with known correct answers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LabeledEvent:
    """An event plus the answer a correct triage should give."""

    event: SecurityEvent
    expected_severity: Severity
    expected_outcome: AttackOutcome
    scenario: str


# (scenario, correct severity, correct outcome). The labels are written by hand
# from the rubric, not computed by the rules, so the rules can be tested too.
EVALUATION_SCENARIOS: tuple[tuple[Scenario, Severity, AttackOutcome], ...] = (
    (port_scan_blocked,       Severity.LOW,      AttackOutcome.ROUTINE),
    (brute_force_failed,      Severity.MEDIUM,   AttackOutcome.FAILED),
    (brute_force_succeeded,   Severity.HIGH,     AttackOutcome.SUCCEEDED),
    (travel_blocked,          Severity.MEDIUM,   AttackOutcome.FAILED),
    (travel_succeeded,        Severity.HIGH,     AttackOutcome.SUCCEEDED),
    (powershell_blocked,      Severity.MEDIUM,   AttackOutcome.FAILED),
    (powershell_download_ran, Severity.HIGH,     AttackOutcome.SUCCEEDED),
    (privesc_denied,          Severity.MEDIUM,   AttackOutcome.FAILED),
    (privesc_domain_admin,    Severity.CRITICAL, AttackOutcome.SUCCEEDED),
    (ransomware_quarantined,  Severity.MEDIUM,   AttackOutcome.FAILED),
    (ransomware_encrypted,    Severity.CRITICAL, AttackOutcome.SUCCEEDED),
    (exfiltration_blocked,    Severity.MEDIUM,   AttackOutcome.FAILED),
    (exfiltration_succeeded,  Severity.CRITICAL, AttackOutcome.SUCCEEDED),
)


def evaluation_set(seed: int = 7, start: Optional[datetime] = None) -> list[LabeledEvent]:
    """One blocked port scan, then a failed and a successful version of each attack,
    five minutes apart, each with its correct severity and outcome."""
    rng = random.Random(seed)
    start = _resolve_start(start)
    drafts = [_Draft(timedelta(minutes=5 * n), scenario(rng, new_context(rng)))
              for n, (scenario, _, _) in enumerate(EVALUATION_SCENARIOS)]
    events = _build(drafts, start)  # offsets are distinct, so the order is kept
    return [
        LabeledEvent(event, severity, outcome, scenario.__name__)
        for event, (scenario, severity, outcome) in zip(events, EVALUATION_SCENARIOS)
    ]
