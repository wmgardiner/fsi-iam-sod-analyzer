# FSI Segregation of Duties (SoD) Rule Matrix

| Rule ID | Conflicting Roles | Severity | Framework |
|---|---|---|---|
| `SOD-PAY-001` | `roles/payments.initiator` + `roles/payments.approver` | CRITICAL | SOX 404 / APRA CPS 234 |
| `SOD-KMS-001` | `roles/cloudkms.admin` + `roles/storage.objectViewer` | CRITICAL | PCI-DSS v4.0 / ISO 27001 |
| `SOD-DEV-001` | `roles/cloudbuild.builds.editor` + `roles/cloudsql.admin` | HIGH | SOX 404 / PCI-DSS v4.0 |
| `SOD-LOG-001` | `roles/resourcemanager.projectIamAdmin` + `roles/logging.admin` | CRITICAL | PCI-DSS v4.0 / APRA CPS 234 |
| `SOD-BG-001` | `roles/iam.serviceAccountKeyAdmin` + `roles/orgpolicy.policyAdmin` | CRITICAL | APRA CPS 234 / ISO 27001 |
