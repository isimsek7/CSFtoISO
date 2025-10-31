# NIST CSF → ISO/IEC 27001:2022 — Concrete Crosswalk

[![Format: Crosswalk](https://img.shields.io/badge/Type-Crosswalk-blue)](https://example.com) [![Version: 1.0](https://img.shields.io/badge/Version-1.0-lightgrey)](https://example.com)

---

## Executive summary

This document provides a concise, auditable crosswalk between the **NIST Cybersecurity Framework (CSF)** core functions/subcategories and **ISO/IEC 27001:2022** clauses and Annex A controls.

**Canonical link (https://github.com/isimsek7/CitizenDataDisclosure):** `[NIST↔ISO Crosswalk — v1.0]`

---

# 1. High-level alignment

| NIST CSF Function | Purpose | ISO/IEC 27001 reference |
|---|---|---:|
| **Govern (GV)** | Define strategy, governance and risk appetite | Clause 5 (Leadership), Clause 6 (Planning) |
| **Identify (ID)** | Asset and risk understanding | Clause 6 (Planning), Clause 8 (Operation), A.8 |
| **Protect (PR)** | Safeguards & access controls | Annex A (A.5–A.10, A.12–A.15) |
| **Detect (DE)** | Identify cybersecurity events | A.8.16 (Monitoring), A.12 (operations & logging) |
| **Respond (RS)** | Incident response & mitigation | A.5.25 (Incident management) |
| **Recover (RC)** | Business continuity & recovery | A.5.29 (Information security continuity) |

---

# 2. Concrete crosswalk: Selected NIST subcategories

Below are high-value NIST subcategories mapped to ISO controls with concrete, auditable examples.

> **Notation:** `ISO` refers to ISO/IEC 27001:2022 Annex A controls or clauses (e.g. `A.8.1` or `Clause 6`).

### ID.AM — Asset Management

**NIST**: ID.AM-1 — Hardware assets are inventoried.  
**ISO**: A.8.1 (Inventory of information and associated assets).  
**Concrete implementation**: Maintain a central CMDB/asset inventory with required fields: asset ID, owner, classification, location, data types processed, backup location and business criticality. Use auto-discovery (agent or cloud inventory) to reconcile records weekly.  
**Evidence for audit**: CMDB CSV export (with timestamps), auto-discovery reconciliation report, asset-owner assignment log.  
**Success metric**: ≥98% coverage of production hosts and databases; asset reconciliation run weekly with anomalies <2%.

---

### ID.RA — Risk Assessment

**NIST**: ID.RA-1 — Organisational risk assessment.  
**ISO**: Clause 6 (Planning) / Annex A (risk treatment).  
**Concrete implementation**: Formal risk assessment with scoring (Likelihood × Impact), documented methodology (including CVSS/BIAs), and a risk register containing owners, treatment plans and due dates.  
**Evidence**: Risk assessment report, risk-register export, treatment ticket history.  
**Success metric**: All high risks (<30 days) assigned with active treatment and owner; annual risk review completed.

---

### PR.AC — Access Control (MFA & RBAC)

**NIST**: PR.AC-5 — Multi-factor authentication for remote/admin access.  
**ISO**: A.5.17 (Authentication information), A.9 (Access control).  
**Concrete implementation**: Enforce MFA via identity provider (Azure AD, Okta). Conditional Access: require MFA for privileged roles, remote logins and vendor sessions.  
**Evidence**: Conditional Access policy export, MFA enrollment and exception log, authentication logs showing MFA challenges.  
**Success metric**: 100% privileged accounts with MFA; zero privileged logins without MFA in last 90 days.

---

### PR.DS — Data Security & Encryption

**NIST**: PR.DS-4 — Data is protected at rest.  
**ISO**: A.8.24 (Use of cryptography), A.8.12 (Prevention of data leakage).  
**Concrete implementation**: Field-level encryption for PII (column encryption using envelope encryption), database TDE, encrypted backups with KMS-managed CMKs. Enforce encryption policies via IaC and admission controllers.  
**Evidence**: DB config for TDE, KMS key policy, encrypted backup inventory, encryption enforcement policy in IaC.  
**Success metric**: 100% of datasets classified as PII are encrypted at rest; key rotation every 12 months.

---

### PR.DLP — Data Loss Prevention

**NIST**: PR.DS-1 (Data loss prevention controls).  
**ISO**: A.8.12 (Prevention of data leakage) and A.12 (operations).  
**Concrete implementation**: DLP rules to detect national ID patterns (e.g., 11-digit Turkish ID regex), block or quarantine exfiltration, and alert SOC. DLP integrations for endpoints, email, cloud storage and DB exports.  
**Evidence**: DLP rule export, blocked-quarantine logs, triage tickets.  
**Success metric**: DLP blocks or alerts on >95% of synthetic exfil test cases; false positives <10% after tuning.

---

### DE.AE / DE.CM — Monitoring & Detection

**NIST**: DE.AE-1 — Activity monitoring; DE.CM-1 — Continuous monitoring processes.  
**ISO**: A.8.16 (Monitoring activities), A.12 (Logging & operations).  
**Concrete implementation**: Central SIEM ingesting OS, DB, app, cloud audit logs. Implement detection rules (Sigma) for: large DB SELECTs, many DELETEs, mass file downloads, external SFTP to suspicious IPs. Retain logs per policy (e.g., 12 months for critical systems).  
**Evidence**: SIEM rule list, log ingestion dashboard, test alerts from tabletop exercises.  
**Success metric**: MTTD (Mean time to detect) < 4 hours for high‑severity indicators; 100% of critical systems log to SIEM.

---

### RS — Incident Response & Analysis

**NIST**: RS.MI-3 — Incident analysis and root cause identification.  
**ISO**: A.5.25 (Information security incident management).  
**Concrete implementation**: Maintain IR runbooks for data breach with playbooks for containment, preservation of forensic images and mass-notification to stakeholders. Perform RCA and capture lessons learned into corrective actions.  
**Evidence**: IR runbook, incident timeline, forensic hash logs, RCA report.  
**Success metric**: First IR action initiated within 1 hour of confirmed incident; RCA completed within 7 days.

---

### RC — Recovery & Continuity

**NIST**: RC.IM-2 — Recovery testing.  
**ISO**: A.5.29 (Information security continuity).  
**Concrete implementation**: Quarterly recovery tests: restore DB from backup to isolated environment; verify data integrity and application behaviour; update runbooks.  
**Evidence**: Test plans, execution reports, RTO/RPO metrics.  
**Success metric**: Recovery test meets RTO/RPO targets at least 90% of runs.

---

# 3. Technical & procedural examples (copyable)

Below are short, copy‑ready examples for direct insertion into policy, ticket or guide.

**A. SQL Injection prevention**  
- Use parameterised queries / prepared statements across all codebases.  
- WAF rules: include ModSecurity Core Ruleset and custom rules to block common SQLi patterns.  
**Evidence**: SAST scan results, WAF rule export.  
**Test**: App-level SAST shows 0 instances of string-concatenated SQL in the most recent build.

**B. MFA enforcement policy**  
> All administrative and vendor accounts shall have multi-factor authentication enforced; exceptions require documented CISO approval and time-limited compensating controls.

**C. DLP rule**
```
IF payload.contains(regex='\b\d{11}\b') AND destination.is_external THEN quarantine_and_notify(SOC)
```
**Evidence**: Rule config export and one sample quarantine incident.

**D. SIEM correlation**
```
IF DB_QUERY(rows > 10000) AND NETWORK_TRANSFER(destination.country != 'TR') THEN escalate(priority=High)
```
**Evidence**: SIEM alert, playbook execution log.

---

# 4. Evidence pack checklist (for auditors)

1. Board-signed Information Security Policy & Risk Appetite statement.  
2. Asset inventory export (CMDB).  
3. Risk register snapshot for mapped risks.  
4. MFA enforcement report for privileged accounts.  
5. Encryption evidence for PII repositories (TDE configs / KMS).  
6. DLP rule export and one recent test incident.  
7. SIEM rule library and sample detection alert.  
8. Incident Response runbook and evidence of most recent exercise.  
9. Vendor security attestations and access logs.

---

# 5. Versioning & ownership

- **Document owner:** Information Security Team / CISO.  
- **Version:** 1.0  
- **Last reviewed:** 2025‑10‑31  
