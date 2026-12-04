## Description

<!-- Describe the rationale and technical overview of this change. -->

## Related Issue

Closes #

## Type of Change

- [ ] 🐛 Bug fix (non-breaking change which fixes an edge proxy anomaly)
- [ ] ✨ New feature (new fault strategy, scope filter, or telemetry metric)
- [ ] ⚡ Performance optimization (edge memory, crypto speed, or executionCtx latency)
- [ ] 🔒 Security hardening (SSRF, token sanitization, header stripping)
- [ ] ♻️ Code refactoring
- [ ] 📝 Documentation update

## Edge Performance & Protocol Impact

<!-- Describe changes to request-path I/O, response headers, audit logging, or credential removal. Include measurements if performance is part of the change. -->

## Quality Checklist

- [ ] `npm test` and `npx tsc --noEmit` pass
- [ ] Examples, logs, and screenshots use placeholders and redact credentials and personal data
- [ ] Sensitive tokens verified stripped before upstream forwarding
