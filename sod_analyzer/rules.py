"""Toxic IAM role combination matrix for FSI Segregation of Duties (SoD)."""

from dataclasses import dataclass
from typing import FrozenSet, Tuple


@dataclass(frozen=True)
class SodRule:
    rule_id: str
    title: str
    severity: str  # medium, high, critical
    conflicting_roles: FrozenSet[str]
    framework: str
    remediation: str


DEFAULT_SOD_RULES: Tuple[SodRule, ...] = (
    SodRule(
        rule_id="SOD-PAY-001",
        title="Payment initiator and payment approver assigned to same principal",
        severity="critical",
        conflicting_roles=frozenset({"roles/payments.initiator", "roles/payments.approver"}),
        framework="SOX 404 / APRA CPS 234",
        remediation="Split initiation and approval into separate IAM groups with dual-control workflow.",
    ),
    SodRule(
        rule_id="SOD-KMS-001",
        title="KMS key administrator also holds storage data reader role",
        severity="critical",
        conflicting_roles=frozenset({"roles/cloudkms.admin", "roles/storage.objectViewer"}),
        framework="PCI-DSS v4.0 3.6.1 / ISO 27001 A.5.3",
        remediation="Separate cryptographic key custodianship from encrypted data access.",
    ),
    SodRule(
        rule_id="SOD-DEV-001",
        title="Code deployer also holds production database admin privileges",
        severity="high",
        conflicting_roles=frozenset({"roles/cloudbuild.builds.editor", "roles/cloudsql.admin"}),
        framework="SOX 404 / PCI-DSS v4.0 6.5.3",
        remediation="Restrict production database administration to dedicated DBA break-glass roles.",
    ),
    SodRule(
        rule_id="SOD-LOG-001",
        title="IAM administrator can modify or delete security audit logs",
        severity="critical",
        conflicting_roles=frozenset({"roles/resourcemanager.projectIamAdmin", "roles/logging.admin"}),
        framework="PCI-DSS v4.0 10.3.2 / APRA CPS 234",
        remediation="Isolate audit logging administration in a separate security-owned GCP project.",
    ),
    SodRule(
        rule_id="SOD-BG-001",
        title="Service account key creator also holds organization policy admin",
        severity="critical",
        conflicting_roles=frozenset({"roles/iam.serviceAccountKeyAdmin", "roles/orgpolicy.policyAdmin"}),
        framework="APRA CPS 234 / ISO 27001 A.5.3",
        remediation="Prevent org policy administrators from minting long-lived service account keys.",
    ),
)
