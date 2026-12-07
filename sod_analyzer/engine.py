"""Evaluates IAM role bindings against Segregation of Duties rules."""

from dataclasses import dataclass
from typing import Dict, Iterable, List, Set

from sod_analyzer.rules import DEFAULT_SOD_RULES, SodRule


@dataclass(frozen=True)
class SodViolation:
    principal: str
    rule_id: str
    title: str
    severity: str
    matched_roles: List[str]
    framework: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "principal": self.principal,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "matched_roles": self.matched_roles,
            "framework": self.framework,
            "remediation": self.remediation,
        }


class SodAnalyzer:
    """Detects principals holding conflicting IAM roles."""

    def __init__(self, rules: Iterable[SodRule] = DEFAULT_SOD_RULES) -> None:
        self.rules = list(rules)

    def analyze(self, bindings: List[Dict[str, object]]) -> List[SodViolation]:
        principal_roles: Dict[str, Set[str]] = {}
        for binding in bindings:
            role = str(binding.get("role", ""))
            for member in binding.get("members", []):
                principal_roles.setdefault(str(member), set()).add(role)

        violations: List[SodViolation] = []
        for principal, roles in sorted(principal_roles.items()):
            for rule in self.rules:
                if rule.conflicting_roles.issubset(roles):
                    violations.append(
                        SodViolation(
                            principal=principal,
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            matched_roles=sorted(rule.conflicting_roles),
                            framework=rule.framework,
                            remediation=rule.remediation,
                        )
                    )
        return violations
