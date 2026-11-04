"""
Варіант 3: Валідатор та аналізатор конфігурацій правил фаєрвола
Задача: Аналіз та перевірка цілісності правил мережевого екран з CSV/JSON файлу.
Функціонал:
    1. Зчитати список правил фаєрвола (ID, Source IP/Subnet, Destination IP, Port,
        Action: ALLOW/DENY).
    2. Валідація коректності IP-адрес та масок за допомогою регулярних виразів re .
    3. Пошук дубльованих або суперечливих правил (наприклад, одне правило
        дозволяє трафік, а інше аналогічне — блокує) за допомогою
        collections.defaultdict .
    4. Виявлення потенційно небезпечних дозволяючих правил ( Action: ALLOW для
        Port: ANY або Source: 0.0.0.0/0 ).
    5. Генерація логів аудиту та збереження очищеного списку правил у новий JSON-
        файл.
CLI Аргументи: --rules-file (шлях), --output (шлях), --check-conflicts(прапорець), --log-level .
"""

import argparse
import csv
import ipaddress
import json
import logging
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

IPV4_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][1-9]|1[1-9][1-9]|[1-9]?[1-9])\.){3}(?:25[0-5]|2[0-4][1-9]|1[1-9][1-9]|[1-9]?[1-9])(?:/(?:3[0-2]|[12]?[1-9]))?$"
)
VALID_ACTIONS = {"ALLOW", "DENY"}

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class FirewallRule:
    id: object
    source: str
    destination: str
    port: str
    action: str


@dataclass
class AuditEntry:
    timestamp: str
    level: str
    message: str


def configure_logging(level):
    logging.basicConfig(
        level=getattr(logging, level.upper()), format="[%(levelname)s] %(message)s"
    )


def load_rules(file_path):
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Rules file not found: {path}")
    logger.info(f"Parsing firewall rules from {path}...")

    try:
        if path.suffix.lower() == ".json":
            with path.open(encoding="utf-8") as file:
                data = json.load(file)
            if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
                raise ValueError("JSON must contain a list of rule objects")
            return data

        if path.suffix.lower() == ".csv":
            with path.open(encoding="utf-8-sig", newline="") as file:
                return list(csv.DictReader(file))
        raise ValueError("Unsupported format: use .json or .csv")
    except PermissionError as e:
        logger.error("%s", e)
        raise
    except FileNotFoundError as e:
        logger.error("%s", e)
        raise


def validate_ip(value, allow_any=False):
    if not isinstance(value, str):
        return False

    value = value.strip()
    if allow_any and value.upper() == "ANY":
        return True
    if not IPV4_PATTERN.fullmatch(value):
        return False
    try:
        ipaddress.ip_network(
            value, strict=False
        ) if "/" in value else ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def normalize_rule(raw):
    errors = []
    for field in ("id", "source", "destination", "port", "action"):
        if field not in raw or raw[field] is None or str(raw[field]).strip() == "":
            errors.append(f"missing or empty field: {field}")
    if errors:
        return None, errors

    source, destination = str(raw["source"]).strip(), str(raw["destination"]).strip()
    port, action = str(raw["port"]).strip().upper(), str(raw["action"]).strip().upper()
    if not validate_ip(source, allow_any=True):
        errors.append(f"invalid source IP/subnet: {source}")
    if not validate_ip(destination, allow_any=True):
        errors.append(f"invalid destination IP: {destination}")
    if port != "ANY":
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            errors.append(f"invalid port: {port}")
        else:
            port = str(int(port))
    if action not in VALID_ACTIONS:
        errors.append(f"invalid action: {action}; expected ALLOW or DENY")
    if errors:
        return None, errors
    return FirewallRule(raw["id"], source, destination, port, action), []


def find_duplicates_and_conflicts(rules):
    groups = defaultdict(list)
    existing_rules = {}
    duplicates = []
    conflicts = []

    for rule in rules:
        key = (rule.source.upper(), rule.destination.upper(), rule.port.upper())

        potential_dupe = (*key, rule.action.upper())
        if potential_dupe in existing_rules:
            duplicates.append((existing_rules[potential_dupe], rule))
        else:
            existing_rules[potential_dupe] = rule

        for previous in groups[key]:
            if previous.action != rule.action:
                conflicts.append((previous, rule))
        groups[key].append(rule)
    return duplicates, conflicts


def find_high_risk(rules):
    findings = []
    for rule in rules:
        if rule.action != "ALLOW":
            continue
        source, port = rule.source.upper(), rule.port.upper()
        if port == "ANY":
            findings.append((rule, "ALLOW rule uses port ANY (unrestricted ports)"))
        if source in {"ANY", "0.0.0.0/0"}:
            findings.append((rule, "ALLOW rule accepts traffic from any source"))
            if port == "22":
                findings.append((rule, "SSH port 22 is publicly accessible"))
    return findings


def write_report(output, parsed_count, valid, invalid, duplicates, conflicts, risks):
    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": {
            "rules_parsed": parsed_count,
            "valid_rules": len(valid),
            "invalid_rules": len(invalid),
            "duplicates": len(duplicates),
            "conflicts": len(conflicts),
            "high_risks": len(risks),
        },
        "cleaned_rules": [asdict(rule) for rule in valid],
        "invalid_rules": invalid,
        "duplicates": [{"rule_ids": [a.id, b.id]} for a, b in duplicates],
        "conflicts": [
            {
                "rule_ids": [a.id, b.id],
                "actions": [a.action, b.action],
                "source": a.source,
                "destination": a.destination,
                "port": a.port,
            }
            for a, b in conflicts
        ],
        "high_risk_rules": [
            {"rule_id": rule.id, "reason": reason} for rule, reason in risks
        ],
    }
    try:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
            file.write("\n")
    except PermissionError as e:
        logger.error("%s", e)
    except FileNotFoundError as e:
        logger.error("%s", e)


def audit_rules(rules_file, output, check_conflicts=False):
    raw_rules = load_rules(rules_file)
    logger.info(
        f"Total rules parsed: {len(raw_rules)}. Validating IP syntax and rule logic."
    )

    valid = []
    invalid = []
    for index, raw in enumerate(raw_rules, 1):
        rule, errors = normalize_rule(raw)
        if errors:
            invalid.append({"row": index, "rule": raw, "errors": errors})
            for error in errors:
                logger.warning(f"Rule #{raw.get('id', index)}: {error}")
        else:
            valid.append(rule)
    duplicates, conflicts = find_duplicates_and_conflicts(valid)
    risks = find_high_risk(valid)
    invalid_ip_count = sum(
        any("IP" in e or "subnet" in e for e in item["errors"]) for item in invalid
    )
    print("=== Firewall Configuration Audit Report ===")
    print(f"Invalid IP Formats    : {invalid_ip_count}")
    print(f"Invalid Rules         : {len(invalid)}")
    print(f"Conflicting Rules     : {len(conflicts)} conflicts found")
    print(f"Duplicate Rules       : {len(duplicates)} duplicates found")
    print(f"High-Risk Rules       : {len(risks)} findings")
    if invalid or conflicts or duplicates or risks:
        print("\n=== Critical Findings ===")
    for item in invalid:
        print(
            f"[INVALID] Rule #{item['rule'].get('id', item['row'])}: {'; '.join(item['errors'])}"
        )
    if check_conflicts:
        for a, b in conflicts:
            print(
                f"[CONFLICT] Rule #{a.id} ({a.action} {a.source} -> {a.destination}:{a.port}) conflicts with Rule #{b.id} ({b.action} {b.source} -> {b.destination}:{b.port})"
            )
    for a, b in duplicates:
        print(f"[DUPLICATE] Rule #{a.id} duplicates Rule #{b.id}")

    for rule, reason in risks:
        print(f"[HIGH-RISK] Rule #{rule.id}: {reason}")

    write_report(output, len(raw_rules), valid, invalid, duplicates, conflicts, risks)
    logger.info(f"Security report successfully exported to {output}")
    return 1 if invalid else 0


def build_parser():
    parser = argparse.ArgumentParser(
        description="Validate and audit firewall rules from JSON or CSV."
    )
    parser.add_argument(
        "--rules-file", default="labs/lab2/data/data_v03/firewall_rules.json"
    )
    parser.add_argument("--output", default="labs/lab2/data/fw_audit_report.json")
    parser.add_argument("--check-conflicts", action="store_true")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
    )
    return parser


def main():
    args = build_parser().parse_args()
    configure_logging(args.log_level)
    try:
        return audit_rules(args.rules_file, args.output, args.check_conflicts)
    except json.JSONDecodeError as e:
        logger.error("%s", e)
        return 2
    except OSError as e:
        logger.error("%s", e)
        return 2
    except ValueError as e:
        logger.error("%s", e)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
