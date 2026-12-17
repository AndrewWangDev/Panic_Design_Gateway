# Security Policy

## Supported Versions

Security fixes are provided for the current release series (**1.x**) and the latest `main` branch of **Panic Design Gateway**.

| Version | Security support |
| :--- | :--- |
| `1.x` / `main` | Supported |
| Earlier releases | Unsupported |

---

## Reporting a Vulnerability

The Gateway validates experiment tokens and destinations, evaluates fault policies, and forwards eligible requests.

If you discover a vulnerability affecting the edge gateway, please **do not open a public issue**.

### Preferred Reporting Method

1. **GitHub Private Vulnerability Reporting (PVR)**:
   Submit an advisory privately via **[GitHub Security Advisory](https://github.com/AndrewWangDev/Panic_Design_Gateway/security/advisories/new)**.

2. **Security Contact**:
   Email our security maintainer directly at:
   **`security@andrewwangdev.com`**

---

## Report handling

Maintainers review reports privately, assess their impact, and coordinate remediation and disclosure with the reporter. Include the affected version, a concise reproduction, and relevant redacted evidence.

---

## Scope & High-Priority Areas

* **Fast-Path Cryptography**: In-memory HS256 HMAC verification bypasses, token forgery, or replay vulnerabilities.
* **SSRF & Network Ingress**: Bypassing second-layer target host filtering to access private, cloud metadata, or loopback networks.
* **Credential handling**: Forwarding internal credentials to an upstream target.
* **State Synchronization**: Token and signing-salt revocation checks, including cache handling and failure modes.
