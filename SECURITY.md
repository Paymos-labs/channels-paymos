# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `channels-paymos` — including any WebSocket authorization bypass, Live/Sandbox partition leak, webhook signature verification flaw, HTTP framing issue, Hosted Checkout URL allowlist bypass, or secret redaction defect — please report it responsibly to **security@paymos.io** rather than opening a public GitHub issue.

Please include:
- A minimal reproducible example or ASGI test payload
- Affected `channels-paymos`, Django, Channels, and Python versions
- Expected vs. actual behavior

We acknowledge security reports within 2 business days and coordinate disclosure once a fix is released.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |
