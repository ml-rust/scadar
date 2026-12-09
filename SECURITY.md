# Security Policy

## Supported Versions

Security fixes go into the latest release. Upgrade to it to receive them.

## Reporting a Vulnerability

Report vulnerabilities privately through [GitHub security advisories](https://github.com/ml-rust/scadar/security/advisories/new). Do not open a public issue.

Include the affected version, the steps to reproduce, and the impact you observed.

| Step | Target |
| --- | --- |
| Acknowledge the report | 5 working days |
| Fix a critical issue in a release | 30 days |

We publish an advisory with each fix and credit the reporter unless they ask otherwise.

## Security Claims

scadar is designed to IEC 62443-4-2 security level 2 requirements. It is not certified. See the [threat model](docs/threat-model.md) for the controls in place and the known limits.

Interlocks and trips stay in PLC logic and hardwiring. scadar supervises; it is not a safety system.
