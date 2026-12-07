# FSI IAM Segregation of Duties (SoD) Analyzer

Detects toxic IAM role combinations and Segregation of Duties (SoD) violations across regulated financial services cloud and core banking environments.

## Supported Frameworks
- **SOX 404** (Internal Control over Financial Reporting)
- **APRA CPS 234** (Information Security)
- **PCI-DSS v4.0** (Least Privilege & Separation of Duties)
- **ISO 27001** (A.5.3 Segregation of Duties)

## Quick Start
```bash
python3 -m sod_analyzer.cli examples/sample_bindings.json
python3 -m unittest discover -s tests -v
```
