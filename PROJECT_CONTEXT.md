\# CyberShield SOC



\## Project Name



CyberShield SOC



\## Subtitle



An Intelligent Cyber Security Operations, Threat Detection \& Incident Response Platform



\---



\# 1. Vision



CyberShield SOC is a startup-style cybersecurity operations platform designed to help security analysts monitor security events, detect threats, analyze phishing attempts, assess vulnerabilities, investigate incidents, and receive AI-assisted security recommendations.



The system should be designed as a realistic defensive cybersecurity platform rather than a static college dashboard.



\---



\# 2. Core Objectives



CyberShield SOC should:



1\. Collect and normalize security events.

2\. Detect suspicious activity.

3\. Detect phishing URLs and emails.

4\. Perform authorized vulnerability assessments.

5\. Generate security alerts.

6\. Calculate risk and severity.

7\. Map relevant detections to MITRE ATT\&CK.

8\. Correlate related security events.

9\. Manage security incidents.

10\. Provide AI-assisted investigation.

11\. Generate security reports.

12\. Maintain audit logs.

13\. Provide role-based access control.



\---



\# 3. Core Modules



\## Authentication



Roles:



\* Admin

\* SOC Analyst

\* Viewer



Authentication should use Supabase Auth.



\---



\## SOC Dashboard



The dashboard should display real application data including:



\* Total security events

\* Active alerts

\* Critical alerts

\* Open incidents

\* Risk distribution

\* Threat trends

\* Phishing detections

\* Vulnerability findings

\* MITRE ATT\&CK activity

\* Recent alerts



Never use fake random security statistics in production functionality.



\---



\## Threat Detection Engine



The initial detection pipeline should be:



Security Event

→ Detection Rules

→ Evidence

→ Risk Calculation

→ Alert



Later versions may include:



Security Event

→ Rules

→ ML Detection

→ Correlation

→ Risk Engine

→ MITRE Mapping

→ Alert



Example detection types:



\* Suspicious process execution

\* Repeated failed authentication

\* Suspicious PowerShell activity

\* Unusual login behavior

\* Abnormal network activity

\* Privilege-related events



\---



\## Phishing Detection Engine



The system should analyze authorized:



\* URLs

\* Domains

\* Email content

\* Email headers where available



Possible indicators:



\* Suspicious domain

\* URL obfuscation

\* Excessive redirects

\* IP-based URL

\* Suspicious TLD

\* Domain age where reliable data is available

\* Credential harvesting indicators

\* Urgency/social-engineering language

\* Suspicious links



Output:



\* Risk score

\* Severity

\* Detection reasons

\* Indicators

\* Recommendation



\---



\## Vulnerability Assessment Engine



Only authorized targets may be assessed.



The MVP should focus on safe security checks rather than offensive exploitation.



Possible checks:



\* Missing security headers

\* HTTPS configuration

\* TLS configuration

\* Exposed services where safely detectable

\* Common web security configuration issues

\* Outdated software indicators where reliable evidence exists

\* Weak configuration indicators



Each finding should contain:



\* Asset

\* Finding

\* Severity

\* Evidence

\* Recommendation

\* Timestamp

\* Status



Do not implement unauthorized scanning or exploitation.



\---



\## Event/Finding Normalization



Normalize data from different modules into a common structure.



Example:



\* event\_id

\* timestamp

\* source

\* asset

\* user

\* event\_type

\* indicator

\* evidence

\* severity

\* metadata



\---



\## Correlation Engine



Correlate related security events.



Example:



Multiple failed logins

\+

Successful login

\+

Suspicious command execution

============================



Higher-risk security incident



Correlation should use explainable rules initially.



\---



\## Risk Engine



Risk should be calculated using explainable factors such as:



\* Severity

\* Confidence

\* Asset importance

\* Evidence strength

\* Number of related events

\* Threat indicators



Avoid arbitrary AI-generated scores without supporting evidence.



\---



\## MITRE ATT\&CK



Use official MITRE ATT\&CK data.



MITRE ATT\&CK should be used for:



\* Tactics

\* Techniques

\* Sub-techniques

\* Detection context

\* Investigation context



Do not invent technique IDs.



MITRE ATT\&CK should primarily represent adversary behavior.



Vulnerability findings should retain appropriate vulnerability identifiers and severity information rather than forcing every vulnerability into ATT\&CK.



\---



\## Alert Management



Alert lifecycle:



NEW

→ ACKNOWLEDGED

→ INVESTIGATING

→ RESOLVED



Alert fields should include:



\* Title

\* Description

\* Severity

\* Confidence

\* Risk score

\* Evidence

\* Source

\* MITRE mapping

\* Status

\* Assigned analyst

\* Created timestamp

\* Updated timestamp



\---



\## Incident Management



Incident lifecycle:



Alert

→ Investigation

→ Assignment

→ Containment

→ Remediation

→ Resolution



Incidents should maintain:



\* Related alerts

\* Evidence

\* Timeline

\* Analyst notes

\* Status

\* Severity

\* Risk

\* MITRE techniques

\* Recommended actions



\---



\## AI Security Copilot



AI should assist security analysts.



Capabilities:



1\. Explain an alert.

2\. Explain why an alert is risky.

3\. Summarize an incident.

4\. Analyze related events.

5\. Explain MITRE techniques.

6\. Recommend investigation steps.

7\. Recommend remediation.

8\. Generate executive summaries.

9\. Help prioritize alerts.



AI is an assistant and must not be the sole source of truth.



AI conclusions should reference supporting evidence whenever possible.



AI must never automatically execute dangerous security commands.



\---



\## Reports



Reports should include:



\* Security event reports

\* Alert reports

\* Incident reports

\* Phishing analysis reports

\* Vulnerability reports

\* MITRE activity

\* Executive summaries



\---



\# 4. Technology Stack



\## Frontend



\* Next.js

\* TypeScript

\* Tailwind CSS

\* Recharts

\* Lucide Icons



\## Backend



\* Python

\* FastAPI

\* Pydantic



\## Database



\* PostgreSQL

\* Supabase



\## Authentication



\* Supabase Auth



\## Machine Learning



\* Python

\* Pandas

\* NumPy

\* Scikit-learn



\## Security Framework



\* MITRE ATT\&CK

\* STIX/TAXII where appropriate



\## Development



\* VS Code

\* Git

\* GitHub

\* Claude AI



\---



\# 5. Architecture Principles



Keep the system modular.



Frontend and backend must remain separated.



Security logic should not be placed directly inside UI components.



Use APIs between frontend and backend.



Use environment variables for secrets.



Never hardcode:



\* API keys

\* passwords

\* database credentials

\* authentication secrets



Use validation on all external input.



Use proper authentication and authorization.



Maintain audit logs for security-sensitive operations.



\---



\# 6. Security Principles



CyberShield SOC is a defensive cybersecurity platform.



All security testing must be performed only against systems for which the user has authorization.



Do not implement functionality intended to:



\* compromise unauthorized systems

\* steal credentials

\* deploy malware

\* evade security controls

\* perform destructive attacks

\* exploit unauthorized targets



\---



\# 7. MVP



The first functional MVP should implement:



Security Event

→ Detection

→ Alert

→ Risk Score

→ MITRE Mapping

→ Incident

→ AI Explanation



Alongside this, the MVP must include functional:



\* Phishing analysis

\* Vulnerability assessment

\* SOC dashboard

\* Authentication



\---



\# 8. Product Principle



CyberShield SOC should behave like a real security platform.



Do not create fake security statistics, fake customers, fake certifications, fake alerts, or fake detection results.



Build working functionality first.



Improve sophistication incrementally.



\---



\# 9. Development Strategy



Build in this order:



1\. Project setup

2\. Database

3\. Authentication

4\. Backend API

5\. Frontend shell

6\. Security event ingestion

7\. Detection engine

8\. Alert management

9\. Risk engine

10\. MITRE integration

11\. Incident management

12\. Phishing detection

13\. Vulnerability assessment

14\. AI Security Copilot

15\. Dashboard analytics

16\. Reports

17\. Testing

18\. Security hardening

19\. Deployment

20\. Documentation



Never attempt to build the entire platform in one step.
