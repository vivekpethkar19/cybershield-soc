# ??? CyberShield SOC

### Intelligent Security Operations • AI-Powered Threat Detection • Incident Response

<p align="center">
  <strong>An AI-assisted cybersecurity platform for security monitoring, threat investigation, risk assessment, and incident response.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-Backend-blue?logo=python" alt="Python"/>
  <img src="https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/Next.js-Frontend-black?logo=next.js" alt="Next.js"/>
  <img src="https://img.shields.io/badge/Supabase-Database-3FCF8E?logo=supabase" alt="Supabase"/>
  <img src="https://img.shields.io/badge/Google_Gemini-AI-4285F4?logo=google" alt="Google Gemini"/>
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK-red" alt="MITRE ATT&CK"/>
</p>

---

## ?? Overview

**CyberShield SOC** is an intelligent Security Operations Center (SOC) platform developed to support defensive cybersecurity operations through centralized security monitoring, threat detection, incident management, analytics, and AI-assisted investigation.

The platform brings together security event analysis, phishing detection capabilities, vulnerability assessment workflows, MITRE ATT&CK knowledge, and an AI Security Copilot to help analysts understand security findings and make informed decisions.

Rather than treating alerts as isolated events, CyberShield SOC aims to connect detection, investigation, assignment, mitigation, and resolution in one unified workflow.

> **Our mission:** Make security monitoring and incident investigation more accessible, understandable, and actionable through intelligent automation and AI assistance.

## ?? Vision

Build a modular cybersecurity platform that combines traditional security detection with AI-assisted analysis, evidence-based recommendations, and structured incident response.

## ? Core Capabilities

### ?? 01. Security Operations Dashboard

A centralized view of security operations.

- Monitor alerts and incidents.
- Review threat statistics and risk levels.
- Analyze security activity through analytics.
- Support faster identification of events requiring investigation.

### ?? 02. Intelligent Threat Detection

Analyze security events to identify potentially suspicious behavior.

- Rule-based security event analysis.
- Severity classification and risk scoring.
- Detection of suspicious authentication activity.
- Investigation support through event details and findings.

### ?? 03. Phishing Detection & Analysis

Help identify potentially malicious URLs and email content.

- URL analysis for suspicious indicators.
- Email content analysis.
- Findings to support phishing investigations.
- Defensive recommendations for suspicious content.

### ?? 04. Vulnerability Assessment

Support authorized security assessment and remediation workflows.

- Vulnerability assessment capabilities.
- Security configuration checks.
- Risk-oriented findings.
- Recommendations to help prioritize remediation.

### ?? 05. AI Security Copilot

An AI-assisted security analyst powered by the Google Gemini API, with rule-based fallbacks when AI responses are unavailable.

- Explain security alerts in understandable language.
- Summarize incidents and investigations.
- Generate defensive investigation recommendations.
- Assist with incident and executive summaries.
- Highlight missing evidence and uncertainty.
- Support analysts without claiming that suggested actions have already been executed.

### ?? 06. Incident Management

Organize the response process from detection to resolution.

- Create incidents from alerts.
- Assign incidents for investigation.
- Track investigation and incident status.
- Support mitigation and resolution workflows.
- Maintain a structured view of incident progress.

### ?? 07. MITRE ATT&CK Integration

Use the MITRE ATT&CK knowledge base to add context to security investigations.

- Reference adversary tactics and techniques.
- Support mapping relevant findings to ATT&CK techniques.
- Improve the context available to security analysts.
- Assist with structured defensive investigations.

### ?? 08. Security Analytics & Reporting

Turn security records into useful operational insights.

- Review alert and detection statistics.
- Analyze incident information.
- Support security trend analysis.
- Provide information for security reports and executive summaries.

---

## ??? System Architecture

```text
                     SECURITY ANALYST
                            |
                            v
                +------------------------+
                |   Next.js Frontend     |
                | Dashboard & Workflows  |
                +-----------+------------+
                            |
                       REST API
                            |
                            v
                +------------------------+
                |    FastAPI Backend     |
                | Authentication & APIs  |
                +-----------+------------+
                            |
          +-----------------+-----------------+
          |                 |                 |
          v                 v                 v
  +---------------+ +---------------+ +---------------+
  | Threat        | | Alerts &       | | Analytics &   |
  | Detection     | | Incidents      | | Reporting     |
  +---------------+ +---------------+ +---------------+
          |                 |                 |
          +-----------------+-----------------+
                            |
              +-------------+-------------+
              |                           |
              v                           v
    +-------------------+       +-------------------+
    | Supabase          |       | AI Security       |
    | Database & Auth   |       | Copilot           |
    +-------------------+       +---------+---------+
                                          |
                                          v
                                 +------------------+
                                 | Google Gemini   |
                                 | API              |
                                 +------------------+

                  MITRE ATT&CK Knowledge Base
                              |
                              v
                    Investigation Context
```

*This diagram represents the intended logical architecture. Actual integrations depend on the implementation and configuration of each module.*

## ?? Incident Response Workflow

```text
Security Event
      |
      v
Threat Analysis
      |
      v
Alert Generation
      |
      v
Investigation
      |
      v
Incident Assignment
      |
      v
Mitigation & Remediation
      |
      v
Resolution & Reporting
```

The AI Security Copilot assists with explanations and recommendations throughout the workflow. Analysts remain responsible for validating findings and approving response actions.

---

## ?? Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | Next.js | Web application and dashboard |
| UI Framework | React | Reusable interface components |
| Programming Language | TypeScript | Frontend development |
| Backend | Python | Application logic and security analysis |
| API Framework | FastAPI | REST API endpoints |
| Database | Supabase | Security data storage |
| Authentication | Supabase Auth | User authentication |
| AI Integration | Google Gemini API | AI-assisted security analysis |
| Security Framework | MITRE ATT&CK | Adversary behavior knowledge |
| API Documentation | Swagger UI | API exploration and testing |
| Version Control | Git and GitHub | Source control and collaboration |

## ?? Project Structure

```text
cybershield-soc/
¦
+-- backend/
¦   +-- app/
¦   ¦   +-- alerts/
¦   ¦   +-- analytics/
¦   ¦   +-- copilot/
¦   ¦   +-- detection/
¦   ¦   +-- incidents/
¦   ¦   +-- main.py
¦   ¦
¦   +-- scripts/
¦   +-- requirements.txt
¦
+-- frontend/
¦   +-- src/
¦
+-- docs/
+-- mitre/
+-- ml/
+-- scripts/
+-- tests/
¦
+-- AI_RULES.md
+-- PROJECT_CONTEXT.md
+-- SECURITY.md
+-- README.md
```

*The directory tree is representative; update it if your local project structure changes.*

---

## ?? Getting Started

Follow these instructions to run the project locally on Windows.

### ?? Prerequisites

Install the following:

- Python compatible with the project's dependencies.
- Node.js and npm.
- Git.
- A Supabase project.
- A Google Gemini API key for AI Copilot functionality.

### 1. Clone the Repository

After publishing your repository to GitHub, run:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd cybershield-soc
```

Replace the placeholder with your actual repository URL.

### 2. Set Up the Backend

From the project root, run:

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Configure Environment Variables

Create a local file named `backend/.env` and provide the credentials required by the backend.

```dotenv
SUPABASE_URL=your_supabase_project_url
SUPABASE_ANON_KEY=your_supabase_anon_key
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-3.5-flash-lite
```

**Security requirements:**

- Replace all example values with your own credentials.
- Never commit `.env` files to GitHub.
- Never expose the Supabase service-role key in frontend code.
- Store privileged credentials only in the backend environment.
- Do not share API keys in screenshots, logs, or public repositories.

### 4. Run the Backend

From the `backend` directory, activate the virtual environment if necessary and run:

```powershell
uvicorn app.main:app --reload
```

Backend:

`http://127.0.0.1:8000`

Interactive API documentation:

`http://127.0.0.1:8000/docs`

### 5. Run the Frontend

Open a second terminal at the project root:

```powershell
cd frontend
npm install
npm run dev
```

Open the application:

`http://localhost:3000`

Configure any required frontend environment variables using the names expected by your frontend code. Browser-exposed variables must never contain privileged secrets.

---

## ?? Testing & Verification

Before considering a feature ready, verify:

- [ ] Backend starts successfully.
- [ ] API documentation loads.
- [ ] Authentication and authorization behave correctly.
- [ ] Database access policies restrict unauthorized access.
- [ ] Threat detection produces expected results for test events.
- [ ] Alert and incident workflows operate correctly.
- [ ] Gemini-powered endpoints work when configured.
- [ ] Rule-based fallbacks work when Gemini is unavailable.
- [ ] Frontend pages communicate correctly with the backend.
- [ ] Errors are handled without exposing credentials or sensitive data.

Use test accounts and non-sensitive sample data during development.

## ?? Security & Responsible Use

CyberShield SOC is designed for educational and defensive cybersecurity use.

- Assess only systems you own or have explicit permission to test.
- Protect API keys, authentication tokens, and database credentials.
- Apply least-privilege access controls.
- Validate untrusted input.
- Avoid recording sensitive information in application logs.
- Review AI-generated findings before taking action.
- Keep dependencies updated and conduct security testing before deployment.

AI output may be inaccurate or incomplete. All security findings and remediation recommendations should be validated by an authorized analyst.

**This project is not represented as a production-ready SOC without additional testing, security hardening, monitoring, and operational validation.**

## ??? Development Roadmap

The roadmap should reflect verified project progress.

- [x] Core backend API structure
- [x] Security alert and incident workflows
- [x] MITRE ATT&CK technique import
- [x] Gemini Copilot integration with fallback logic
- [ ] Complete end-to-end integration testing
- [ ] Expand automated test coverage
- [ ] Complete frontend and backend integration validation
- [ ] Configure and verify deployment
- [ ] Perform a production security review
- [ ] Improve operational monitoring and documentation

## ?? Project Objectives

CyberShield SOC demonstrates how modern web technologies and AI can support defensive security operations.

1. Centralize security event and incident information.
2. Support the identification of potentially suspicious activity.
3. Improve investigation workflows through AI-assisted explanations.
4. Provide contextual references to MITRE ATT&CK.
5. Support evidence-based defensive recommendations.
6. Demonstrate practical skills in software development, APIs, databases, and cybersecurity.

## ?? Contributing

Suggestions, bug reports, and improvements are welcome.

When reporting a problem:

1. Describe the issue clearly.
2. Include reproducible steps.
3. Remove credentials and sensitive data from logs.
4. Never publish confidential security information.

## ?? License

A license has not yet been specified. Add a `LICENSE` file before distributing this project under an open-source license.

---

<p align="center">
  <strong>CyberShield SOC</strong><br/>
  Intelligent Monitoring. Informed Investigation. Defensive Security.
</p>
