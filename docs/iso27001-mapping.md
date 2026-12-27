# Informal standards mapping

This maps what the project does to ISO/IEC 27001:2022 Annex A controls and, where useful, to GDPR, DORA and PCI DSS. It is a study aid showing how the technical controls relate to those frameworks. It is not an audit, an assessment or a certification claim, and the control numbers should be checked against the standard itself.

| What the project does | ISO 27001:2022 Annex A | Other frameworks (approximate) |
|---|---|---|
| C1: blocks public access to customer-data buckets | A.8.3 Information access restriction, A.8.12 Data leakage prevention | GDPR Art. 32, DORA Art. 9 |
| C2: enforces KMS default encryption | A.8.24 Use of cryptography | GDPR Art. 32, PCI DSS 3.5 |
| C3: requires TLS for bucket access | A.8.24 Use of cryptography, A.8.20 Networks security | PCI DSS 4.2 |
| C4: enables versioning (recovery from tampering or deletion) | A.8.13 Information backup | DORA Art. 9 |
| C5: removes world-open SSH rules | A.8.20 Networks security | GDPR Art. 32 |
| Continuous compliance checks (Config rules, EventBridge) | A.8.9 Configuration management, A.8.16 Monitoring activities | DORA Art. 9 |
| Automatic remediation | A.5.26 Response to information security incidents | DORA Art. 9 |
| Audit log of every detection and fix | A.5.28 Collection of evidence, A.8.15 Logging | |
| CloudTrail | A.8.15 Logging | |
| Permissions boundary guardrail | A.8.2 Privileged access rights, A.5.15 Access control | |
| Keyless OIDC for CI | A.8.5 Secure authentication | |
| Checkov scan and required pull request | A.8.29 Security testing in development and acceptance, A.8.32 Change management | |
| Data classification tag drives which controls apply | A.5.12 Classification of information, A.5.13 Labelling of information | |
| Synthetic data only | A.8.33 Test information | |
