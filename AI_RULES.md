# CyberShield SOC - AI Development Rules

## PROJECT

Name:
CyberShield SOC

Description:
An intelligent Cyber Security Operations,
Threat Detection & Incident Response Platform.

The goal is to build a realistic startup-style
security operations platform.

---

## TECHNOLOGY

Frontend:
Next.js
TypeScript
Tailwind CSS

Backend:
Python
FastAPI

Database:
PostgreSQL
Supabase

Authentication:
Supabase Auth

Threat Framework:
MITRE ATT&CK

AI:
Provider-independent AI service

---

## DEVELOPMENT PRINCIPLES

1. Build incrementally.
2. Never rewrite working code unnecessarily.
3. Keep frontend and backend separated.
4. Use clean architecture.
5. Write tests for important functionality.
6. Explain major architectural decisions.
7. Never hardcode secrets.
8. Never commit API keys.
9. Use environment variables.
10. Validate all user input.
11. Use proper authentication and authorization.
12. Follow least-privilege principles.
13. Maintain audit logs for security-sensitive actions.

---

## CYBERSECURITY RULES

CyberShield SOC must be designed for defensive
and authorized security operations.

Never implement functionality intended to:

- compromise unauthorized systems
- steal credentials
- deploy malware
- evade security controls
- perform destructive attacks
- scan systems without authorization

Security scanners must operate only against
authorized targets.

---

## AI RULES

AI is an assistant, not the sole source of truth.

AI-generated security conclusions must include
supporting evidence where possible.

AI must never automatically execute dangerous
security commands.

AI responses must be auditable where practical.

---

## MITRE ATT&CK

Use MITRE ATT&CK for:

- tactics
- techniques
- sub-techniques
- attack behavior mapping
- detection context
- investigation context
- remediation context

Do not invent MITRE technique IDs.

---

## CODE QUALITY

Prefer:

- readable code
- modular architecture
- type safety
- error handling
- logging
- tests
- documentation

Avoid:

- unnecessary complexity
- duplicate code
- hardcoded configuration
- unexplained magic numbers
- fake security functionality