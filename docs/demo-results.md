Measured over 3 rounds with fresh resources each time (synthetic data, region ap-southeast-2).

| Control | Misconfiguration | Config detects (s, median) | Lambda fixes (s, median) | End to end (s, median) | End to end (s, range) |
|---|---|---|---|---|---|
| C1 | Public bucket | 88 | 4 | 100 | 91-100 |
| C2 | KMS encryption | 87 | 5 | 101 | 92-108 |
| C3 | TLS-only access | 87 | 5 | 93 | 92-108 |
| C4 | Versioning | 86 | 5 | 93 | 92-102 |
| C5 | World-open SSH | 78 | 5 | 90 | 90-105 |
