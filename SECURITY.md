# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `master` branch.

| Version | Supported |
| ------- | --------- |
| Latest release (`v1.x`) | Yes |
| Older releases | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using GitHub Security Advisories:

- **Private disclosure:** https://github.com/boostguy/edgeway/security/advisories/new

Please include:
- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof of concept
- Affected version(s) and platform(s)

You can expect an initial acknowledgment within **7 days**, followed by updates as we investigate, develop a fix, and coordinate disclosure.

## Scope & Threat Model Note

`edgeway`'s direct DPI evasion (`Break` mode) sends modified DNS and TLS records directly without an outer encrypted tunnel. Traffic metadata, destination IPs, and reconstructed handshakes may still be observable by network intermediaries. Issues related to traffic-analysis anonymity are outside the threat model; memory safety, parser panics/DoS, proxy SSRF/leakage, credential leakage, and supply-chain vulnerabilities are in scope.
