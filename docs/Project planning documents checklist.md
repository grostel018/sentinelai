# Writing down everything a solo security project needs

**The complete list is not a single standard's list: no source names one "exact" set, so this report builds a master checklist of 196 rows (some rows bundle related items) from project-management, software-engineering, cybersecurity, AI, legal and academic sources, and tags each for your project.** The sources agree that documents are tailorable ("not every project needs every plan", [Project Management Compass](https://projectmanagementcompass.substack.com/p/inside-pmbok-7-models-methods-and); PRINCE2 7 makes tailoring more explicit, [PRINCE2 USA](https://www.prince2.com/usa/blog/what-is-prince2-version-7-and-what-changed-from-6th-edition)), so "mandatory" almost never comes from a standard. It comes from your department, your supervisor, or the law. For a solo 3-month build of a log-analysis and auto-blocking tool with ML scoring and an LLM layer, roughly **60 items are core, about 70 deserve a paragraph to one page (often a section of one document), and the rest can be skipped with a stated reason**. The highest-value written decisions are specific to your design, not generic: an allow-list and kill switch for automatic blocking, a rule that the LLM can never trigger a block, lab isolation, and a synthetic-data statement. Confidence is uneven. Most official standards (PMBOK, ISO 21502, 16326, 29148, 29119, 27001) are paywalled and were not read directly, so item names are verified mostly through secondary summaries, and clause-level contents are marked as unverified. **Nothing about Karabük's own rules could be found online; get the department's writing guide, proposal form and jury rules first, because they override everything here.**

## How to read the checklist and how far to trust it

Every row has: the item, its one-line purpose, the source that names it, its status, a basis code, and a relevance tag. The **Basis** column is the confidence signal. **V** means the item name or fact was confirmed on a page that was actually fetched (the link is in the row). **V-sec** means confirmed only in a vendor, law-firm or blog summary of a standard, not the standard itself. **GP** means general practice or background knowledge that was not verified against a source in this research; the name is well known but treat contents as typical, not clause-accurate. The **Status** column uses five values: *Required (by source)* where a source states an obligation; *Expected* where a standard or framework assumes it but tailoring allows omission; *Recommended*; *Optional*; and *Dept?* where only Karabük or your supervisor can say. **Tag** is CORE (write it properly), LIGHT (one page or a section inside another document) or SKIP with the reason.

Two cautions on status. First, only a few obligations are source-stated: ISO/IEC/IEEE 16326:2019 "specifies the required content of the project management plan" ([ISO](https://www.iso.org/standard/75276.html)); a LICENSE file must be included when launching open source ([Open Source Guides](https://opensource.guide/starting-a-project/)); and written authorisation is legally essential for security testing under the Turkish Penal Code (secondary only, see the gaps section). Second, "Expected" for ISO 27001 items comes from Advisera's vendor reading of which documents are mandatory ([Advisera](https://advisera.com/27001academy/knowledgebase/list-of-mandatory-documents-required-by-iso-27001-revision/)), which itself cautions that Annex A items are required only if the control is in the Statement of Applicability. None of ISO 27001's ISMS machinery applies to a student project unless your department asks for it.

Edition notes that affect citations as of October 2026: ISO/IEC/IEEE 12207 now has a **2026 second edition (published 29 April 2026)** that supersedes 2017 ([ISO](https://www.iso.org/standard/90219.html)); 29148:2018 is current but marked "to be revised" ([ISO](https://www.iso.org/standard/72089.html)); 42010 is 2022 ([ISO](https://www.iso.org/standard/74393.html)); 25010 is 2023 ([ISO](https://www.iso.org/standard/78176.html)); PMBOK 8 appeared in November 2025 ([Learning Tree](https://www.learningtree.com/blog/pmbok-guide-8th-edition-whats-new/)); PRINCE2 7 launched September 2023; NIST SP 800-61 Rev 3 (April 2025) replaced Rev 2 ([NIST](https://csrc.nist.gov/pubs/sp/800/61/r3/final)); ASVS is at 5.0.0 ([OWASP](https://owasp.org/www-project-application-security-verification-standard/)); ATT&CK was at v19.2 on 28 April 2026 ([MITRE](https://attack.mitre.org/resources/versions/)). Pin whichever versions you use in the documents themselves.

## Master checklist by phase and discipline

### A. Project management (initiation, planning, control)

PMBOK 6 outputs are the superset; PMBOK 7 and 8 treat the same material as tailorable artifacts. PRINCE2's "management products" are recommended templates, not all compulsory (the latter is general knowledge, unverified). For a solo project, fold A1 to A8 into one 6 to 10 page "project plan" and keep A9 to A14 as living logs.

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| A1 | Project charter / brief | Authorises the work; objectives, scope, stakeholders, authority | PMBOK 7 strategy artifacts ([PM Compass](https://projectmanagementcompass.substack.com/p/inside-pmbok-7-models-methods-and)); PRINCE2 Project Brief ([ProjectEngineer](https://www.projectengineer.net/the-26-project-documents-of-prince2/)); ISO 21502 charter ([PMWJ](https://pmworldlibrary.net/wp-content/uploads/2021/03/pmwj103-Mar2021-Guida-Monassi-the-new-iso-21502.pdf)) | Expected | V | CORE (1 page; doubles as the proposal) |
| A2 | Business case / justification | Why the project is worth doing; benefits, costs, risks | PMBOK 7; PRINCE2 Business Case; ISO 21502 | Expected | V | LIGHT (one paragraph: learning value, defensive value) |
| A3 | Project vision statement | One-sentence target state | PMBOK documents list ([ProjectEngineer](https://www.projectengineer.net/the-pmboks-project-management-documents/)) | Optional | V-sec | LIGHT (merge into A1) |
| A4 | Project management plan (master) | Integrates all subsidiary plans | PMBOK; ISO/IEC/IEEE 16326 requires defined content ([ISO](https://www.iso.org/standard/75276.html)); PRINCE2 PID | Required if claiming 16326; otherwise Expected | V (existence); contents GP | CORE |
| A5 | Scope statement with explicit out-of-scope list | Fixes boundaries and prevents creep | PMBOK 6 | Expected | GP | CORE |
| A6 | Work breakdown structure (+ short dictionary) | Decomposes deliverables into tasks | PMBOK hierarchy charts ([PM Compass](https://projectmanagementcompass.substack.com/p/inside-pmbok-7-models-methods-and)) | Expected | V (WBS); dictionary GP | CORE |
| A7 | Schedule: milestones, Gantt, effort estimate | Time plan across 12 weeks, with buffer | PMBOK; Rutgers requires Gantt and cost estimate in the conceptual design report ([Rutgers](https://ece.rutgers.edu/sites/default/files/2024-03/Capstone-Design-Program-Handbook-January-2024.pdf)) | Expected; Dept? | V | CORE |
| A8 | Budget / cost estimate (hardware, API tokens) | Cost visibility and cap | PMBOK cost plan; Rutgers | Optional | V | LIGHT (include hosted-LLM token cost cap) |
| A9 | Risk register (+ brief risk management approach) | Tracks project risks with probability, impact, mitigation, owner | PMBOK; PRINCE2 Risk Register ([Knowledge Train](https://www.knowledgetrain.co.uk/project-management/prince2/prince2-management-products)); 12207 risk process | Expected | V | CORE |
| A10 | Assumption log (assumptions, constraints, dependencies) | Records what you are taking for granted | PMBOK assumption log | Recommended | V | CORE |
| A11 | Issue log / decision log | Tracks problems and why choices were made | PMBOK; PRINCE2 Issue Register | Recommended | V | CORE (GitHub Issues + ADRs can serve) |
| A12 | Change log / change-control approach | Records scope changes with date, reason, impact | PMBOK Change Log and Change Control Plan; PRINCE2 | Recommended | V; the claim "strongest evidence for managing scope" is GP | CORE (a table; no change board needed) |
| A13 | Daily/weekly log and status report | Progress evidence for supervisor | PRINCE2 Daily Log, Highlight Report; PMBOK status reports | Recommended; Dept? (logbook) | V | CORE (weekly, 5 lines) |
| A14 | Lessons learned register (kept throughout) | Captures lessons as they occur | PMBOK; PRINCE2 Lessons Log | Recommended | V | LIGHT |
| A15 | Requirements management plan | How requirements are captured and changed | PMBOK 6 | Optional | GP | SKIP (covered by B-section and A12) |
| A16 | Stakeholder register / list | Who has an interest (supervisor, jury, "users") | PMBOK; PRINCE2 | Recommended | V | LIGHT (3 to 5 lines) |
| A17 | Stakeholder engagement and communications plans | Who is told what and when | PMBOK; PRINCE2 Communication Management Approach | Optional | V | SKIP (solo; replaced by weekly supervisor meeting and A13) |
| A18 | Resource plan, RACI, team charter | Roles and working agreements | PMBOK | Optional | V | SKIP (one person; write "single maintainer") |
| A19 | Quality management plan | Defines quality criteria and checks | PMBOK; PRINCE2 Quality Management Approach | Optional | V | LIGHT (point to test plan and Definition of Done) |
| A20 | Procurement plan, contracts, SOW | Buying and vendor agreements | PMBOK; PRINCE2 Commercial Approach | Optional | V | SKIP (no procurement; only free tiers and API terms, see G) |
| A21 | Baselines: scope, schedule, cost; performance measurement baseline, earned value | Reference for variance tracking | PMBOK | Optional | V (names) | SKIP (overkill; the milestone plan is the baseline) |
| A22 | Benefits management plan | How benefits are realised after delivery | ISO 21502; PRINCE2 | Optional | V | SKIP (no operating organisation) |
| A23 | PRINCE2 governance products: PID, stage and exception reports, Product Description, Work Packages, Configuration Item Record, Project Log, Product Register | Formal stage control | PRINCE2 6 and 7 ([ProjectEngineer](https://www.projectengineer.net/the-26-project-documents-of-prince2/); [Knowledge Train](https://www.knowledgetrain.co.uk/project-management/prince2/prince2-management-products)) | Optional | V-sec (V7 attribution unconfirmed) | SKIP (large-project governance); keep the Project Product Description idea as your acceptance criteria in B |
| A24 | Product backlog + Product Goal; Sprint Backlog + Sprint Goal | Scrum planning artifacts | [Scrum Guide](https://scrumguides.org/scrum-guide.html) | Optional (if you say you use Scrum) | V | CORE if you adopt sprints (use 6 one-week sprints, issue board) |
| A25 | Definition of Done; Definition of Ready; working agreements; roadmap/release plan | Shared completion criteria and sequencing | DoD in Scrum Guide; DoD/DoR in [Atlassian](https://www.atlassian.com/agile/project-management/definition-of-done); roadmap and agreements are team practice | Optional | DoD V; DoR/roadmap GP | DoD CORE (3 to 6 lines); others SKIP |
| A26 | Iteration/burn/velocity/cycle-time charts, dashboards | Agile progress visuals | PMBOK document lists ([ProjectEngineer](https://www.projectengineer.net/the-pmboks-project-management-documents/)) | Optional | V-sec | SKIP (one issue-board burndown at most) |

### B. Requirements and analysis

ISO/IEC/IEEE 29148 defines five document types (BRS, OpsCon/ConOps, StRS, SyRS, SRS), end-to-end traceability, and quality characteristics of individual requirements (necessary, complete, singular, unambiguous, correct, verifiable, appropriate, feasible, consistent) ([Modern Requirements](https://www.modernrequirements.com/blogs/iso-29148-explained/)). The standard prescribes information content rather than a mandatory document set, so one SRS with a short stakeholder/ConOps section is the normal student answer (the tailoring conclusion is GP). IEEE 830-1998 is superseded by 29148 ([IEEE SA](https://standards.ieee.org/ieee/830/1222/)) but its eight quality attributes (correct, unambiguous, complete, consistent, ranked, verifiable, modifiable, traceable) remain what supervisors check ([UFPE slides](https://www.cin.ufpe.br/~if716/arquivos20192/03-%20IEEE-830&IEEE-29184)).

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| B1 | Problem statement, motivation, objectives (SMART), success criteria | States why and how success is judged | Rutgers SOW and conceptual design report ([Rutgers](https://ece.rutgers.edu/sites/default/files/2024-03/Capstone-Design-Program-Handbook-January-2024.pdf)); 29148 BRS | Dept? (nearly universal) | V (Rutgers); "mandatory in nearly all schools" GP | CORE |
| B2 | Concept of Operations / operational scenarios | How the tool is used (SSH brute-force from attacker VM to block) | 29148 OpsCon ([Modern Requirements](https://www.modernrequirements.com/blogs/iso-29148-explained/)) | Optional | V | LIGHT (3 to 5 scenarios inside the SRS) |
| B3 | Stakeholder requirements (StRS) | Stakeholder needs with acceptance criteria | 29148 | Optional | V | LIGHT (merge into SRS) |
| B4 | System requirements (SyRS) | Whole-system requirements including hardware | 29148 | Only if more than software | V | SKIP (software plus lab VMs; lab covered in E) |
| B5 | Software Requirements Specification | Contract of what the software must do | 29148 (supersedes IEEE 830); outline in [UFPE](https://www.cin.ufpe.br/~if716/arquivos20192/03-%20IEEE-830&IEEE-29184) | Expected; Dept? | V (existence and 830 outline); 2018 section list GP | CORE |
| B6 | Functional requirements with unique IDs, priority (MoSCoW) and verification method | Testable "shall" statements | 29148 attributes | Expected | GP | CORE |
| B7 | Non-functional requirements structured by ISO 25010 characteristics | Performance (detection delay, throughput), reliability, security, usability, maintainability | [ISO 25010:2023](https://www.iso.org/standard/78176.html) (nine characteristics) | Recommended | V (vocabulary) | CORE |
| B8 | External interface and data requirements | Log formats, firewall interface, LLM API, dashboard | 29148/830 outlines | Expected | V (830 outline) | CORE |
| B9 | Use cases / user stories with acceptance criteria | Behaviour in user terms | 29148; agile practice; Atlassian | Optional | GP | CORE |
| B10 | Requirements traceability matrix | Links need, requirement, design, code, test | 29148 calls for end-to-end traceability ([Modern Requirements](https://www.modernrequirements.com/blogs/iso-29148-explained/)); PMBOK RTM | Expected | V | CORE (spreadsheet; also traces to threats and tests) |
| B11 | Glossary / data dictionary | Shared terms (log fields, severity levels) | 29148 | Recommended | GP | LIGHT |
| B12 | Feasibility study (technical, schedule, legal/ethical) | Shows the 3-month scope is achievable | Common proposal practice | Often Dept? | GP | LIGHT |
| B13 | Literature review / related work with gap analysis (fail2ban, OSSEC/Wazuh, SIEM, ML log anomaly work, LLM triage) | Positions the project and justifies choices | Capstone proposal practice | Dept? (often mandatory) | GP | CORE |
| B14 | Research questions / hypotheses | Frames the evaluation if thesis-style | Capstone practice | Optional | GP | LIGHT (2 or 3 evaluation questions) |
| B15 | Security requirements specification (ASVS level L1 or L2 with justification; applicability matrix) | States what must be protected and how | SSDF PW.1, SAMM Security Requirements, ASVS ([NIST](https://csrc.nist.gov/pubs/sp/800/218/final); [SAMM](https://owaspsamm.org/model/); [ASVS](https://owasp.org/www-project-application-security-verification-standard/)) | Expected by frameworks; optional for students | V (frameworks); task IDs GP | CORE (use the ASVS CSV as a checklist) |

### C. Architecture and design

42010:2022 requires an architecture description organised around stakeholders, concerns, viewpoints and views but prescribes no notation, so C4 plus ADRs is the lightweight way to satisfy it ([ISO 42010](https://www.iso.org/standard/74393.html); [C4](https://c4model.com/); [ADR](https://adr.github.io/)). Which elements 42010 makes mandatory was not read; do not claim "shall" lists.

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| C1 | Architecture description / overview (docs/architecture.md) | Explains structure to stakeholders | 42010:2022 | Expected if claiming conformance | V (scope); mandatory elements GP | CORE (via C2 and C3) |
| C2 | C4 diagrams: context and container (component level if needed) | Shows system, containers, relationships | [c4model.com](https://c4model.com/) | Optional | V | CORE |
| C3 | Architecture Decision Records | Records decisions, options, rationale, consequences | [adr.github.io](https://adr.github.io/) (Nygard, MADR) | Optional but strongly recommended | V | CORE (see list in section "ADRs worth writing") |
| C4 | Viewpoint definitions | Conventions for each view | 42010 | Required for 42010 conformance | GP | LIGHT (one line per view) |
| C5 | Data-flow design: parser, rule engine, ML scorer, triage, dashboard, blocker | Shows component interfaces and data paths | Practice | Recommended | GP | CORE (also feeds the threat model) |
| C6 | Data model: ER/schema, event schema (ECS or OCSF-like field names) | Persistent data and normalised log fields | DB practice; detection practice | Recommended | GP | CORE |
| C7 | Interface specification / API spec (OpenAPI) | Contracts between components | OpenAPI Initiative | Recommended | GP | LIGHT (CORE if components are separate services) |
| C8 | Deployment diagram and environment inventory | Which VM runs what, and the network | C4 supplementary ([c4model.com](https://c4model.com/)) | Optional | V (C4 deployment diagram) | CORE (merge with lab design in E) |
| C9 | Detailed design / SDD | Module-level design | IEEE 1016 (legacy), 15289 | Optional | GP | LIGHT (class/sequence diagrams for the blocking path only) |
| C10 | Technology selection / feasibility | Justifies the stack | Practice | Optional | GP | LIGHT (as ADRs) |
| C11 | UI/dashboard design (wireframes, what is shown to whom) | Streamlit page specification | Practice; detection dashboard spec | Optional | GP | LIGHT |
| C12 | Log schema / normalisation spec | Consistent fields across auth.log, journald, firewall logs | ECS/OCSF practice | Recommended | GP | CORE |
| C13 | Configuration and hardening baseline for lab VMs and app | Known-good settings | CIS Benchmarks, ISO A.8.9 | Optional | GP | LIGHT |
| C14 | Failure-mode analysis for automation (parser failure, log flood, clock skew, service down, false-positive storm) | Anticipates breakage in unattended response | FMEA practice | Optional | GP | LIGHT (a table) |

### D. Security and threat modelling

Everything in this section is background knowledge: no threat-modelling source was fetched, so check names against the Threat Modeling Manifesto and OWASP's cheat sheet before quoting. OWASP SAMM v2.0 has five functions and 15 practices ([SAMM](https://owaspsamm.org/model/)), and SSDF v1.1 (SP 800-218) has four groups PO, PS, PW, RV ([NIST](https://csrc.nist.gov/pubs/sp/800/218/final)); a 1.2 draft was issued December 2025 and its final status is unconfirmed. ISO 27001's mandatory-document list is organisational, so the table maps it to proportionate student versions.

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| D1 | Asset inventory (VMs, logs, API keys, model endpoint, repo) with classification | Defines what is being protected | ISO 27001 A.5.9 ([Advisera](https://advisera.com/27001academy/knowledgebase/list-of-mandatory-documents-required-by-iso-27001-revision/)); ISO 27005; NIST SP 800-30 | Expected | V-sec | CORE |
| D2 | Data-flow diagram with trust boundaries | Core threat-model artifact | Shostack, OWASP cheat sheet (not fetched) | Expected | GP | CORE |
| D3 | STRIDE table per element or flow, with mitigations and residual status | Systematic threat enumeration | Microsoft STRIDE | Optional | GP | CORE |
| D4 | Attacker personas and capability assumptions, including out-of-scope attackers | States who you defend against (remote brute-forcer, source-IP spoofer, log writer) | PASTA, NIST SP 800-30 | Optional | GP | CORE (short table) |
| D5 | Abuse / misuse cases: log poisoning to block a legitimate IP, auto-blocking the admin, log injection into the dashboard, prompt injection via log text | Highest-value threats for an auto-block tool | SAMM Security Requirements; OWASP | Optional | GP | CORE |
| D6 | Threat register linking threat to requirement, mitigation, test, status | Traceability | Practice | Optional | GP | CORE (merge with D3) |
| D7 | The four-question outline (what are we working on, what can go wrong, what do we do, did we do a good job) | Structure of the model document | Threat Modeling Manifesto | Optional | GP | CORE |
| D8 | Attack trees ("cause denial of service via auto-block", "evade detection") | Visualises attacker goals | Schneier | Optional | GP | LIGHT (one or two) |
| D9 | LINDDUN privacy threat table | Privacy threats if logs hold personal data (IPs and usernames) | LINDDUN | Optional | GP | LIGHT |
| D10 | PASTA, VAST, Trike, OCTAVE, DREAD scoring | Alternative or heavier methods | Various | Optional | GP | SKIP (heavier than needed; DREAD is deprecated; STRIDE suffices) |
| D11 | ATT&CK technique mapping (T1110 Brute Force subtechniques, T1021.004, T1078), version pinned | Links threats to detection coverage | [MITRE](https://attack.mitre.org/resources/versions/) (version fact V; technique IDs GP) | Optional | Mixed | CORE |
| D12 | Threat-model review record and update triggers | Keeps the model current | Practice | Optional | GP | LIGHT |
| D13 | Risk assessment methodology (likelihood and impact scales, acceptance criteria) | Makes risk scores reproducible | ISO 27001 6.1.2; 27005; SP 800-30 | Expected | V-sec | CORE (half page) |
| D14 | Risk register and treatment plan with residual-risk acceptance | Records mitigate/accept/transfer/avoid | ISO 27001 6.1.3; 27005 | Expected | V-sec | CORE (merge with A9, tag security risks) |
| D15 | Statement of Applicability (mini version mapped to relevant ISO 27001 Annex A or CIS Controls v8.1 IG1 controls) | Shows which controls apply and why | ISO 27001 6.1.3 d | Required only for ISMS certification | V-sec; CIS version unverified | LIGHT |
| D16 | Project security policy (access control, logging/monitoring, secrets, change) | Rules for the tool and lab | ISO 27001 5.2 and Annex A | Expected for ISMS; optional here | V-sec | LIGHT (2 to 3 pages replacing a full policy set) |
| D17 | Access control policy and privilege matrix (who can block/unblock, sudoers rules for the firewall helper) | Least privilege for the dangerous action | ISO A.5.15, A.8.2, A.8.3 | Expected | GP | CORE |
| D18 | Secure design review record (self-review checklist) | Evidence the design was checked | SSDF PW.2, SAMM Secure Architecture | Expected | GP | LIGHT |
| D19 | Secure coding standard (input validation, subprocess/shell-injection rules for firewall calls, logging, error handling) | Consistent safe code | SSDF PW.5; ISO A.8.28 | Expected | GP | LIGHT (one page) |
| D20 | Dependency policy and SBOM (CycloneDX or SPDX) | Controls supply chain | SSDF PW.4, PS.3 | Expected; optional for students | GP | CORE (cheap to generate) |
| D21 | Secrets management note (LLM API key, pre-commit secret scan, .gitignore) | Keeps keys out of the repo | SSDF PS.1; ASVS | Expected | GP | CORE |
| D22 | SAST/SCA/DAST results and triage log (e.g. Bandit, Semgrep, pip-audit, ZAP) | Verification evidence | SSDF PW.7/PW.8; SAMM Security Testing | Expected | GP | CORE |
| D23 | Security test plan and results, mapped to requirements and abuse cases | Requirements-driven security tests | SSDF PW.8; SAMM | Expected | GP | CORE (feeds H) |
| D24 | Vulnerability disclosure policy (SECURITY.md) and defect-handling process | How bugs are reported and triaged | SSDF RV.1 and RV.2; [GitHub Docs](https://docs.github.com/en/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file) (file is a supported community health file) | Recommended | V (file); task IDs GP | CORE if repo is public |
| D25 | Build/release integrity (signed tags, protected branch) and release security sign-off | Trustworthy releases | SSDF PS.2/PS.3 | Optional | GP | LIGHT |
| D26 | Pen-test style items for your own attack simulations: scope and target list; authorisation memo; rules of engagement; test methodology (PTES or NIST SP 800-115 phases); tooling and testbed record; findings report with CVSS and CWE; remediation tracker; retest report; clean-up record | Verification of the tool against real attack tools in the lab | PTES (fetch blocked), [NIST SP 800-115](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-115.pdf) (2008, no revision found), CVSS v4.0 ([Sysdig](https://www.sysdig.com/blog/cvss-version-4-0-whats-new)) | Authorisation and scope Expected; others optional | Names V (800-115, CVSS v4); contents GP | CORE for scope, authorisation memo, RoE, tool record, findings and retest; LIGHT for CVSS scoring and clean-up (snapshot revert note) |
| D27 | Evidence handling and chain-of-custody log (hashes of captured logs and pcaps, encrypted store) | Integrity of test evidence | SP 800-86 (not fetched) | Optional | GP | LIGHT |
| D28 | SOW, NDA, communication/deconfliction plan, attestation letter | Commercial pen-test paperwork | PTES | Optional | GP | SKIP (no client; the charter and supervisor sign-off replace them) |
| D29 | NIST RMF artifacts (SSP, SAR, POA&M, FIPS 199 categorisation) | US federal authorisation | SP 800-37r2 ([SaltyCloud](https://www.saltycloud.com/blog/nist-800-37-implementation-complete-guide/), secondary) | Optional | V-sec | SKIP (federal authorisation process); borrow POA&M as the remediation tracker |
| D30 | ISMS governance: security objectives and KPIs, internal audit, management review, training records, roles/RACI, SAMM scorecard, BSIMM | Organisational ISMS and maturity | ISO 27001 clauses 6.2, 7.2, 9.1 to 9.3 ([Advisera](https://advisera.com/27001academy/knowledgebase/list-of-mandatory-documents-required-by-iso-27001-revision/)); SAMM; BSIMM | Mandatory only for ISO certification | V-sec | SKIP (one maintainer; supervisor review notes replace audit and management review). Keep a "security objectives" paragraph as part of the evaluation plan |
| D31 | Detection use-case catalogue / detection requirement cards (ID, ATT&CK mapping, data source, logic and window, severity, expected false positives, response action, test) | The rule-based detection specification | Detection-as-code and Sigma practice | Optional | GP | CORE |
| D32 | ATT&CK Navigator coverage layer | Shows covered techniques honestly | MITRE practice | Optional | GP | CORE (state that coverage is small) |
| D33 | Data-source inventory (auth.log, journald, sshd, firewall logs: fields, time zone, completeness, sensitivity) | Knows what the detectors can see | ATT&CK data sources practice | Optional | GP | CORE |
| D34 | Log retention and integrity policy (retention, rotation, hashing, time sync, personal-data minimisation) | Trustworthy and lawful log handling | ISO A.8.15 to A.8.17; NIST SP 800-92 (Rev 1 draft status unverified) | Expected | GP | CORE |
| D35 | Detection rule version control, change log and false-positive tuning log | Auditable rule evolution | Detection-as-code practice | Optional | GP | CORE (git history plus one table) |
| D36 | Test dataset and ground-truth labelling document (how synthetic and honeypot logs were generated, attack tools, label method) | Makes evaluation credible | Practice | Optional | GP | CORE |
| D37 | Purple-team test plan and results (SSH scenarios: slow-and-low, distributed, valid-user, IPv6) | Shows detections work against realistic attacks | MITRE/Atomic Red Team practice | Optional | GP | CORE |
| D38 | Response playbook (trigger, triage, decision points, auto versus manual, rollback, evidence capture) | Defines what the tool does on an alert | NIST SP 800-61r3 ([NIST](https://csrc.nist.gov/pubs/sp/800/61/r3/final)); CACAO/SANS (not fetched) | Expected | Existence of 800-61r3 V; internal structure GP | CORE |
| D39 | Automated-response safety controls: allow-list of never-block IPs (admin, gateway, DNS), block TTL, rate limit, dry-run/monitor-only mode, human approval threshold, kill switch, idempotence, audit trail, blast-radius limit, spoofed-source protection | Prevents the tool causing an outage | Design practice (SOAR) | Recommended | GP | CORE (the most important design document in this project) |
| D40 | Change approval checklist for enabling auto-block (test evidence, staged rollout, rollback) | Controlled enablement | ISO A.8.32; ITIL | Optional | GP | LIGHT |
| D41 | Alert severity and escalation matrix | Triage consistency | SOC practice | Optional | GP | LIGHT |
| D42 | Metrics definitions: MTTD, time to block, precision, recall, false-positive rate, wrongful-block count, alert volume, ATT&CK coverage | Defined, measurable outcomes | SANS; ISO 9.1; NIST 800-61r3 | Optional | GP (definitions unverified) | CORE (define MTTR precisely or drop it) |
| D43 | Incident response plan for the tool itself (what if it mis-blocks or is compromised) plus severity matrix and post-incident template | Operates the tool safely | NIST SP 800-61r3; ISO A.5.24 to A.5.28 | Recommended | GP (Rev 3 structure unverified) | CORE (short) |
| D44 | Supplier assessment of the hosted LLM provider (data use, retention, region, terms) | Third-party risk | ISO A.5.19 to A.5.23 | Expected | GP | CORE (see G) |

### E. Lab, isolation and safety (security and legal overlap)

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| E1 | Isolated lab network design: VirtualBox internal or host-only networks, no bridged adapter to the home LAN, IP plan, snapshots, egress allow-list (only the LLM endpoint if the chatbot is exercised) | Ensures attacks and blocks cannot leave the lab | Lab practice | Expected for any security project | GP | CORE |
| E2 | Lab safety controls: deny-to-non-lab rule, rate limit on attack tools, kill switch, snapshot restore | Prevents accidental off-lab impact | Practice | Recommended | GP | CORE |
| E3 | Authorisation / permission-to-test memo signed by you and your supervisor | Legal and ethical cover; never test third-party systems | PTES practice; Turkish Penal Code arts. 243 to 245/A ([Eralp](https://www.eralp.av.tr/en/subject-11-cybercrimes-and-crimes-against-property-in-the-information-system/), law-firm source) | Expected; legally essential in practice | V-sec | CORE |
| E4 | Responsible-disclosure plan (if you find a bug in a third-party tool) | Handles discoveries properly | ISO/IEC 29147 and 30111 (not fetched); CERT/CC; USOM (verify) | Optional | GP | LIGHT |
| E5 | Offensive-tool distribution note (publish lab configs, not working malware) | Avoids dual-use problems | Art. 245/A, export-control awareness (unverified) | Recommended | V-sec for 245/A; export control GP | LIGHT |
| E6 | Business continuity / DR / backup note (rebuild VMs from snapshots; 3-2-1 for code and data) | Recovery of the project environment | ISO 22301, ISO A.8.13 (not fetched) | Optional | GP | LIGHT (one paragraph) |

### F. AI/ML-specific items

The sources here are thinner than elsewhere. Verified: the OWASP Top 10 for LLM Applications 2025 list LLM01 to LLM10 ([Checkmarx summary](https://checkmarx.com/learn/breaking-down-the-owasp-top-10-for-llm-applications/), not the OWASP site itself); NIST AI RMF 1.0 (Jan 2023) has Govern, Map, Measure, Manage, with a Generative AI Profile (NIST-AI-600-1, July 2024) and a revision announced ([NIST](https://www.nist.gov/itl/ai-risk-management-framework)); SP 800-218A is the SSDF profile for generative AI and dual-use foundation model development ([NIST](https://csrc.nist.gov/pubs/sp/800/218/final)). MITRE ATLAS could not be read. Note that 800-218A targets model developers, so for a hosted-API user it is background, not a checklist.

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| F1 | LLM section of the threat model (trust boundary at the hosted API; untrusted inputs are log lines and chat questions) | Treats logs as attacker-controlled input | OWASP LLM Top 10 | Expected for an LLM feature | V-sec (list); design GP | CORE |
| F2 | Indirect prompt-injection analysis (username, user-agent, crafted SSH data reaching the prompt) and mitigations | Top risk for an LLM reading logs | LLM01 | Expected | V-sec | CORE |
| F3 | OWASP LLM Top 10 applicability table (LLM01 to LLM10: applicable, control, residual) | Covers each named risk or justifies exclusion | [Checkmarx summary](https://checkmarx.com/learn/breaking-down-the-owasp-top-10-for-llm-applications/) | Recommended | V-sec | CORE |
| F4 | Action-boundary ADR: the chatbot and triage layer are read-only and never trigger a block or unblock | Controls excessive agency | LLM06 | Recommended | V-sec; decision is yours | CORE |
| F5 | Output-handling rule (render as plain text; escape markup in Streamlit; no code execution) | Prevents downstream injection | LLM05 | Recommended | V-sec | CORE |
| F6 | Data-flow and privacy note for what is sent to the API (redaction of IPs and usernames, provider retention, region) | Limits disclosure and legal exposure | LLM02; KVKK/GDPR | Expected | V-sec; GP | CORE |
| F7 | Model and data provenance record (model, version, date, provider, terms, any fine-tune or RAG corpus, update policy); optional ML-BOM | Reproducibility and supply-chain traceability | LLM03; AI RMF Map; CycloneDX ML-BOM (unverified) | Recommended | GP | CORE (one table) |
| F8 | ML anomaly-scoring model card: features, training and validation data, algorithm, hyperparameters, thresholds, seeds, known failure modes | Documents the non-LLM ML component | Model card practice | Recommended | GP | CORE |
| F9 | Dataset datasheet / data statement: source, licence, size, split, labelling method, class balance, bias, privacy status | Credibility of the ML evaluation | Datasheets practice; Rutgers-style evidence | Recommended | GP | CORE |
| F10 | Evaluation plan for ML and LLM: baselines (fail2ban threshold, naive heuristic), metrics (precision, recall, F1, AUC, false-positive rate, latency), ablations, accuracy and hallucination tests for triage, pinned model version | Measurable AI quality | AI RMF Measure; evaluation practice | Recommended | GP | CORE (see I-section for statistical reporting) |
| F11 | LLM red-team plan and results (injection corpus, jailbreaks, system-prompt and key exfiltration, cost abuse; tools like garak, promptfoo or PyRIT, confirm current) | Evidence the mitigations work | AI RMF Measure/Manage; ATLAS | Recommended | GP | CORE |
| F12 | Resource and cost controls (rate limits, max tokens, budget alert, scoped key) | Prevents unbounded consumption | LLM10 | Recommended | V-sec | CORE |
| F13 | System-prompt confidentiality assumption (assume it leaks) | Avoids secrets in prompts | LLM07 | Recommended | V-sec | LIGHT |
| F14 | Human-oversight statement and transparency notice (AI answers may be wrong) | Defines human-in-the-loop for blocks | AI RMF; EU AI Act norms (not legally applicable to a lab tool; unverified) | Optional | GP | LIGHT |
| F15 | Short AI risk assessment aligned to AI RMF functions and the GenAI profile; AI incident addendum | Names AI-specific risks and responses | [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) | Optional | V (framework exists); content GP | LIGHT |
| F16 | MITRE ATLAS mapping | Maps AI threats to a taxonomy | ATLAS (site unreadable; IDs unverified) | Optional | GP | LIGHT (only if IDs are verified) |
| F17 | Vendor fallback and deprecation plan | Handles provider outage or model retirement | Practice | Optional | GP | SKIP (one sentence in the limitations list) |
| F18 | ISO/IEC 42001 (AI management system), ISO/IEC 23894 | Organisational AI governance | ISO | Optional | GP | SKIP (organisation-level) |

### G. Legal, ethics and data protection

KVKK (Law 6698) applies in Turkey. A law-firm summary reports a 72-hour Board notification duty for breaches by data controllers ([Mona Hukuk](https://monahukuk.com/en/articles/data-breach-notification-kvkk-turkey)) and that Law 7499 changed cross-border transfer rules, effective mostly 1 June 2024 ([Güleryüz](https://www.guleryuz.av.tr/tr/news-publications/detail/https-wwwguleryuzavtr-tr-news-publications-detail-6698-sayili-kisisel-verilerin-korunmasi-kanunu-nda-degisiklikler)). Both are secondary sources; the official kvkk.gov.tr text was not readable. Using only synthetic and self-generated logs removes most exposure, but IPs and usernames in real SSH logs can be personal data (stated as GP in the notes).

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| G1 | Data-protection record: data inventory, categories, lawful basis, minimisation, pseudonymisation of IPs, retention and deletion, storage, access, breach steps | Demonstrates KVKK/GDPR-aware handling | KVKK; [GDPR Art. 33](https://gdpr-text.com/read/article-33/) requires breach documentation | Required if personal data processed | V-sec (KVKK); V (GDPR Art. 33) | CORE (one page; "synthetic data plus own honeypot logs" if true) |
| G2 | Privacy statement mapped to KVKK Art. 12 security measures; aydınlatma metni and açık rıza only if human participants | Transparency and consent | KVKK | Required only with real subjects | GP | LIGHT |
| G3 | VERBIS registration check | Registry duty for controllers | KVKK | Likely N/A to a student project (unverified) | GP | SKIP (note "not applicable" after confirming with supervisor) |
| G4 | DPIA / privacy impact assessment | Formal privacy risk | GDPR Art. 35 (not fetched); KVKK has no formal DPIA duty per notes (unverified) | Optional | GP | LIGHT (merge with LINDDUN, D9) |
| G5 | Synthetic-data-only statement or approval for any real logs | Avoids personal-data handling | Practice | Recommended | GP | CORE |
| G6 | Ethics statement / research-ethics declaration; ethics-board exemption note if participants are involved | Documents ethical conduct | University practice | Dept? | GP | CORE (ask supervisor) |
| G7 | Project licence decision (LICENSE file with reasoning) | Lets others lawfully use the code; no licence means no permission | [choosealicense](https://choosealicense.com/licenses/); [Open Source Guides](https://opensource.guide/starting-a-project/) | Required if public (per Open Source Guides); also check university IP policy | V | CORE |
| G8 | Third-party licence register (dependencies, tools, datasets, model terms; Streamlit is Apache-2.0 per the notes, verify) | Avoids copyleft and term conflicts | choosealicense; SBOM | Recommended; mandatory for third-party data | V (licence descriptions); GP | CORE (generated from the SBOM) |
| G9 | Third-party API and LLM provider terms register and acceptable-use review (what may be sent; security-content restrictions) | Prevents terms violations | Provider terms; [Anthropic AUP](https://www.anthropic.com/aup) as an example (prohibits unauthorised vulnerability exploitation, malware and DoS tools) | Recommended | V (AUP content) | CORE |
| G10 | Copyright and attribution for figures, code and AI-generated code | Avoids plagiarism and copyright issues | Rutgers requires copyright verification of figures ([Rutgers](https://ece.rutgers.edu/sites/default/files/2024-03/Capstone-Project-Report-Guidelines.pdf)) | Expected | V | CORE |
| G11 | AI-assistance disclosure (tools, versions, purposes, what you verified) | Academic integrity | ACM and IEEE disclosure norms ([Monperrus summary](https://www.monperrus.net/martin/ai-policy-summary)); department policy | Dept? (increasingly required) | V-sec | CORE |
| G12 | Legal and regulatory requirements list (KVKK, GDPR if relevant, TCK 243 to 245/A, licences, terms) | One reference for obligations | ISO A.5.31 ([Advisera](https://advisera.com/27001academy/knowledgebase/list-of-mandatory-documents-required-by-iso-27001-revision/)) | Expected | V-sec | CORE (half page; cites the TCK articles with "verify against mevzuat.gov.tr") |
| G13 | Conflict of interest and acknowledgements | Transparency | Practice | Optional | GP | SKIP (acknowledgements only) |

### H. Testing and evaluation

ISO/IEC/IEEE 29119-3:2021 defines about 16 test document types with elements marked mandatory, recommended or possible ([microtool](https://www.microtool.de/en/document-management/test-documentation-with-iso-iec-ieee-29119-32021/)). Wikipedia's grouping uses older names (test design specification, organizational test strategy), so the 2021 names are microtool's and unconfirmed against the standard. Per-element status was not readable.

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| H1 | Test plan including test strategy (scope, levels, techniques, entry and exit criteria, environment, schedule, risks) | Defines what and how to test | 29119-3 | Expected | V (name) | CORE (2 to 4 pages) |
| H2 | Test case specifications linked to requirements, with test model/conditions | Concrete testable checks | 29119-3 | Expected | V (name) | CORE |
| H3 | Test procedure specification | Ordered execution steps | 29119-3 | Optional | V (name) | LIGHT (automated scripts) |
| H4 | Test data requirements and readiness report | Which data, confirmation it is ready | 29119-3 | Optional | V (name) | LIGHT (merge with D36) |
| H5 | Test environment requirements and readiness report | Confirms the lab is ready and unchanged | 29119-3 | Optional | V (name) | LIGHT (merge with E1) |
| H6 | Test execution log, actual results, test results (CI output) | Evidence of runs | 29119-3 | Expected | V (name) | CORE |
| H7 | Incident (defect) report | Tracks failures | 29119-3 | Expected | V (name) | CORE (GitHub Issues) |
| H8 | Test status report | Mid-project progress | 29119-3 | Optional | V (name) | LIGHT (fold into weekly report) |
| H9 | Test completion report | Summary, deviations, residual risk | 29119-3 | Expected | V (name) | CORE |
| H10 | Test policy; organizational test practices/strategy | Organisation-level testing rules | 29119-3 | Organisation-level | V (name) | SKIP (not a single-project item) |
| H11 | Unit, integration, system, end-to-end tests and coverage report | Test layers and evidence | Practice | Recommended | GP | CORE |
| H12 | Parser robustness, fuzz and malformed-log tests | Parser is attacker-reachable | Security practice | Recommended | GP | CORE |
| H13 | Performance/load test report (log flood, detection latency, resource use) | Shows behaviour under load | Practice | Optional | GP | LIGHT |
| H14 | Evaluation design: questions mapped to objectives, baselines, metrics, datasets, setup, repeated runs with mean and spread, effect sizes | Credible results | Rutgers expects validation and error/performance analysis ([Rutgers](https://ece.rutgers.edu/sites/default/files/2024-03/Capstone-Project-Report-Guidelines.pdf)); rest GP | Recommended | V (Rutgers); detail GP | CORE |
| H15 | Threats to validity (internal, external, construct, conclusion) and failure-case analysis | Honest limits of conclusions | Empirical SE practice | Recommended | GP | CORE |
| H16 | Reproducibility package: tagged release, dependency lock, container or environment file, scripts regenerating every figure and table, fixed seeds, data checksums, clean-machine test | Lets others rerun results | [ACM badging](https://www.acm.org/publications/policies/artifact-review-and-badging-current): Functional, Reusable, Available, Results Reproduced, Results Replicated | Optional (rarely required for undergraduates) | V (ACM vocabulary); package contents GP | CORE as a README plus scripts |
| H17 | Acceptance test / UAT report and sign-off | Evidence stakeholders accept | 12207 validation | Expected | GP | CORE (supervisor demo as acceptance) |
| H18 | Requirements coverage / V&V summary (RTM with results) | Shows every requirement verified | 29148 traceability | Recommended | GP | CORE |

### I. Delivery and operations

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| I1 | README (what, why, quick start, where to get help) | Entry point to the project | [Open Source Guides](https://opensource.guide/starting-a-project/) | Recommended | V | CORE |
| I2 | LICENSE file | Legal permission to use | Open Source Guides | Required if public | V | CORE |
| I3 | CHANGELOG (Keep a Changelog format, SemVer, ISO dates) | Version history | [keepachangelog](https://keepachangelog.com/en/1.1.0/) | Recommended | V | CORE |
| I4 | SECURITY.md | Vulnerability reporting | [GitHub Docs](https://docs.github.com/en/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file) | Recommended | V | CORE |
| I5 | CONTRIBUTING and CODE_OF_CONDUCT | Contributor expectations | Open Source Guides (Contributor Covenant) | Optional | V | LIGHT (only if you invite contributors) |
| I6 | SUPPORT, GOVERNANCE, CODEOWNERS, FUNDING | Community and maintainers | GitHub Docs (GOVERNANCE not a supported default file) | Optional | V | SKIP (solo, no community) |
| I7 | Issue and PR templates | Consistent reports | GitHub Docs | Optional | V | LIGHT |
| I8 | User guide and administrator/installation guide structured by Diataxis (tutorial, how-to, reference, explanation) | Usable documentation | [Diataxis](https://diataxis.fr/) | Recommended | V (framework) | CORE |
| I9 | Developer setup guide, coding standards and linter configs | Reproducible development | Practice | Recommended | GP | LIGHT |
| I10 | Configuration management / version control strategy (branching, commit conventions, tags, SCM plan) | Controls changes and baselines | IEEE 828, 12207 CM process (not fetched; numbers unverified) | Core in standards; optional in practice | GP | CORE (a half-page strategy, not a full SCMP) |
| I11 | CI/CD pipeline definition (stages, gates, secrets, artifacts) | Automated build, test and scans | DevOps practice | Recommended | GP | CORE (workflow YAML) |
| I12 | Environment inventory; infrastructure-as-code or Vagrant/Docker files; deployment plan; rollback plan; release checklist | Reproducible lab and releases | Practice | Recommended | GP | LIGHT |
| I13 | Release notes with known issues | User-facing summary per release | Practice | Recommended | GP | CORE |
| I14 | Runbook / operations manual (install, configure, start/stop, health checks, upgrade, backup, restore, troubleshooting) | Operates the tool | SRE practice | Recommended | GP | CORE |
| I15 | Monitoring and alerting plan (health of the tool itself) | Detects the tool failing silently | SRE practice | Optional | GP | LIGHT |
| I16 | SLO/SLI definition (e.g. detection latency, block-time target) | Measurable service targets | [Google SRE Workbook](https://sre.google/workbook/implementing-slos/) | Optional | V | LIGHT (two SLIs) |
| I17 | Postmortem template and any incident postmortem | Learning from failures | [Google SRE](https://sre.google/sre-book/postmortem-culture/); [Atlassian](https://www.atlassian.com/incident-management/handbook/postmortems) (mandatory for Sev 1 and 2 in their handbook; optional otherwise) | Optional | V | LIGHT (use if a wrongful block happens during testing) |
| I18 | Known limitations list; technical-debt register | Honest residual issues and future work | Practice | Recommended | GP | CORE for limitations; LIGHT for debt |
| I19 | Maintenance plan; transition/handover document; training material | Support after delivery | 12207 maintenance; ISO/IEC/IEEE 14764 (edition unverified) | Recommended | GP | LIGHT (one page: update cadence, dependency patching) |
| I20 | Capacity plan, third-party notices | Scaling; legal notices | Practice | Optional | GP | SKIP (single lab host; notices covered by G8) |

### J. Academic submission

No Karabük rule was found: the only Karabük document located lists BLM421 (small-scale project, 7th semester) and BLM422 (large-scale project, 8th semester) under an academic advisor, with no proposal, format, jury or plagiarism rules ([KBÜ](https://muh.karabuk.edu.tr/yuklenen/dosyalar/126723202173742.pdf)). Verified comparators are Rutgers ECE (scope of work, 3 to 6 page conceptual design report with 250-word abstract, progress and demo presentations, elevator-pitch video, poster, final report, team evaluation) ([Rutgers](https://ece.rutgers.edu/sites/default/files/2024-03/Capstone-Design-Program-Handbook-January-2024.pdf)) and ÇOMÜ (Project I and II, advisor confirmation, proposal forms, a writing guide, template and poster guideline) ([ÇOMÜ](https://ce.muhendislik.comu.edu.tr/lisans/bitirme-projesi-r13.html)). Anything below not matched to those is general practice.

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| J1 | Department writing guide, report template, page limits, citation style | Governs format of everything else | ÇOMÜ ("Bitirme Projesi Yazım Kılavuzu"); KBÜ's guide not found | Dept? | V (ÇOMÜ); KBÜ unknown | CORE: request first |
| J2 | Advisor (danışman) acceptance/registration form and proposal form | Formal start | ÇOMÜ | Dept? | V (ÇOMÜ) | CORE: request |
| J3 | Project proposal (title, abstract, problem, objectives, scope, method, plan, risks, resources, evaluation plan, references) | Gate to proceed | Rutgers Scope of Work and conceptual design report | Dept? | V (Rutgers); contents GP | CORE (reuse A1, B1, A7, A9) |
| J4 | Supervisor meeting minutes / logbook | Evidence of progress and individual contribution | Practice | Dept? | GP | CORE (weekly) |
| J5 | Interim/progress report and presentation | Mid-project checkpoint | Rutgers progress presentation | Dept? | V (Rutgers) | CORE if the department schedules one |
| J6 | Final report: cover, originality and AI-use declaration, Özet and Abstract, TOCs, abbreviations, introduction, background, requirements, design, implementation, testing, evaluation, discussion with limitations, ethical/legal/sustainability considerations, conclusion, references, appendices | Main graded deliverable | Rutgers report guidelines (cover, introduction, methods/results, standards, cost and sustainability, conclusions, IEEE references) ([Rutgers](https://ece.rutgers.edu/sites/default/files/2024-03/Capstone-Project-Report-Guidelines.pdf)); rest GP | Dept? | V (Rutgers structure); bilingual abstract unverified for KBÜ | CORE |
| J7 | Standards, cost and sustainability analysis | Accreditation-style content | Rutgers (ABET-aligned) | Dept? (MÜDEK relevance unverified) | V (Rutgers) | LIGHT |
| J8 | Appendices: SRS, test cases, threat model, user manual, licence inventory, minutes, cost log | Supporting evidence | Practice | Optional | GP | CORE (this is where most of this checklist lives) |
| J9 | Source code archive and submission package | Delivers the artifact | Practice | Dept? | GP | CORE |
| J10 | Poster and elevator-pitch/demo video | Exhibition deliverables | Rutgers; ÇOMÜ poster guideline | Dept? | V | CORE if required; skip video otherwise |
| J11 | Demo plan: script, offline fallback video, test data, environment checklist | Prevents live-demo failure | Practice | Recommended | GP | CORE |
| J12 | Final presentation and defence (jury) preparation, Q&A list | Oral assessment | Practice; Turkish jury convention unverified | Dept? | GP | CORE |
| J13 | Plagiarism / similarity report (Turnitin or intihal.net) and originality statement | Integrity | A 2016 article reports YÖK made plagiarism-detection software mandatory for theses and cites about 15% as an international benchmark ([DergiPark](https://dergipark.org.tr/tr/download/article-file/474131)); undergraduate rule unknown | Dept? | V (thesis context only) | CORE: ask whether required and what threshold |
| J14 | Individual contribution statement / team evaluation | Assessment of contribution | Rutgers team evaluation form | Dept? | V | SKIP (solo; one-line statement) |
| J15 | Submission checklist and deadline calendar | Avoids missed deadlines | Practice | Recommended | GP | CORE |

### K. Closure

| # | Item | Purpose | Named by | Status | Basis | Tag |
|---|---|---|---|---|---|---|
| K1 | End project / final status report vs plan (scope, schedule, effort, cost variances) | Formal closure evidence | PRINCE2 End Project Report ([Knowledge Train](https://www.knowledgetrain.co.uk/project-management/prince2/prince2-management-products)) | Expected in PRINCE2 | V | LIGHT (can be a chapter in J6) |
| K2 | Lessons learned report | Retrospective output | PRINCE2 Lessons Report; PMBOK Lessons Learned Register; Scrum Retrospective ([Scrum Guide](https://scrumguides.org/scrum-guide.html)) | Recommended | V | CORE |
| K3 | Acceptance sign-off by supervisor | Confirms deliverables accepted | Practice | Recommended | GP | CORE |
| K4 | Final configuration baseline: tagged release and archive (e.g. Zenodo DOI), CITATION.cff | Permanent record | Practice | Optional | GP | LIGHT |
| K5 | Post-implementation review (3 to 12 months later), benefits realisation hand-off | Checks outcomes after use | PMBOK/PRINCE2 practice | Optional | GP | SKIP (no operating life after the jury) |
| K6 | Contract close-out, financial reconciliation, resource release, formal archive, end-of-life/retirement plan | Commercial closure | PMBOK/12207 disposal | Optional | GP | SKIP (no contracts); one paragraph "decommissioning: delete data and revoke API keys" |
| K7 | Credentials and secrets rotation or revocation record; data deletion confirmation | Leaves no live secrets or personal data | Security practice | Recommended | GP | CORE (3 lines) |

## ADRs worth writing, and a three-month sequencing

Eight architecture decisions deserve ADRs because each is a place where the project can fail safely or dangerously: why the LLM is read-only and never blocks (F4); the blocking mechanism and its safety controls (D39); the isolated lab topology (E1); ML algorithm choice and threshold policy (F8); which data is sent to the hosted LLM and how it is redacted (F6); synthetic versus real log data (G5); log normalisation schema (C12); and the ASVS level selected (B15). This is a design judgement, not a source claim.

For sequencing, the sources give no schedule, so this is judgement. Weeks 1 to 2: request the Karabük guide, forms and jury rules (J1, J2, J13), then write A1, A5, A7, A9, B1, B13, E1, E3, G5, G6, G7 and the DFD with abuse cases (D2, D5). Weeks 3 to 4: B5 with B10, C2, C3, D1, D13 to D14, F1 to F3, and the test plan skeleton (H1). Weeks 5 to 9: build while keeping living logs (A10 to A14, D35, I3, J4), and write D31 to D39, F8 to F10 as each component lands. Weeks 10 to 11: H14 to H17, D22 to D26, F11, I8, I14, then J6 drafting. Week 12: K2, K3, K7, J11, J12, J15. The design reason for this order is that the safety decisions (E3, D39, F4) must exist before the blocker is switched on, not after.

## Gaps, unverified claims and what to confirm before relying on this list

**Paywalled or unread standards.** PMBOK 6/7/8, PRINCE2 (AXELOS/PeopleCert), ISO 21500/21502, ISO/IEC/IEEE 16326, 12207:2026, 29148, 29119, 42010, 15289, ISO 27001/27005, IEEE 828/730/1012/1016 and ISO 22301 were not read. Item names come from secondary summaries; the PMBOK 6 "33 documents" list, the PRINCE2 7 product counts (16 baselines, 7 reports, 7 records, from one training vendor whose per-edition attribution is unconfirmed) and the document lists in the PMBOK table could not be checked against the official texts. The PMBOK 8 artifact catalogue was not accessed. Contents attributed to 16326's plan, 29148's SRS (2018 section list), 42010's mandatory elements and 29119-3's per-element mandatory/recommended/possible status are typical, not clause-accurate. Two secondary sources give conflicting 29119-3 document names (microtool versus Wikipedia). Whether 12207:2026 changed process outputs relative to 2017, and whether 15289 (which references the 2017 edition) lags, is unknown.

**Cybersecurity framework details.** SSDF task IDs (e.g. PS.3.2, PW.4) and the final status of SSDF 1.2 (draft December 2025) were not confirmed. ASVS 5.0.0's release date conflicts across sources and its requirement count was not verified. No source was fetched for STRIDE, PASTA, LINDDUN, attack trees, Sigma, CACAO, Navigator, SP 800-92 (Rev 1 draft status), MTTD/MTTR definitions, PTES (blocked by robots.txt), WSTG version status, CIS Controls v8.1, ISO 29134, SP 800-86 or SP 800-30. SP 800-61r3's internal structure beyond its CSF 2.0 alignment was not retrieved. ATT&CK subtechnique IDs were not rechecked against v19. CVSS v4.0 detail rests on a Sysdig summary; whether it was revised after 2025 is unchecked. ISO 27001's "mandatory documents" list is Advisera's reading.

**AI items.** The OWASP LLM Top 10 list comes from a Checkmarx summary rather than genai.owasp.org, and any 2026 update or OWASP agentic guidance was not checked. MITRE ATLAS was unreadable, so technique IDs such as AML.T0051 are from memory. Whether NIST's AI RMF revision has been issued is unconfirmed. The EU AI Act's relevance is an unverified assumption. Tools named for red-teaming should be checked for current maintenance.

**Legal.** KVKK figures (72-hour breach notice, fines, Law 7499 changes) rest on law-firm blogs; kvkk.gov.tr and koksal.av.tr blocked fetching. The Art. 28 research exemption, VERBIS thresholds, whether KVKK requires a DPIA, and TCK 243 to 245/A wording (via Eralp, a law-firm source; check mevzuat.gov.tr) are unverified. Export-control rules for offensive tools and any KBÜ intellectual-property claim on student work were not found. Provider terms beyond Anthropic's usage policy (e.g. OpenAI, Google) were not read, and Anthropic's policy is cited only as an example of what to check for whichever provider you use.

**Karabük and Turkish academic rules.** No Karabük bitirme projesi yönergesi, proposal form, jury rules, similarity threshold, ethics-board requirement, language requirement (Turkish report, Özet plus Abstract) or poster exhibition rules could be found. The only Karabük material is a course-content PDF naming BLM421 and BLM422. The Graduate Institute's thesis guides are for graduate theses ([KBÜ](https://lisansustu.karabuk.edu.tr/icerikGoster.aspx?K=S&id=1040&BA=index.aspx)) and should not be assumed to apply. MÜDEK/ABET alignment is unverified. **Ask the department (bölüm başkanlığı) and your supervisor for:** the yazım kılavuzu and template; proposal and advisor forms; whether an interim report, logbook, poster, video or ethics form is required; jury composition and defence format; similarity-report requirement and threshold; language and abstract requirements; submission format for code; and IP and AI-use policies.

**Judgement, not source.** All "CORE / LIGHT / SKIP" tags and the minimal-set sizing are inferences from the notes' reasoning about a solo, 3-month, lab-only project; no source gives size-based minimum sets. The row counts in the opening paragraph are a tally of this table's tags, and rows with mixed tags are counted under each.

## Conclusion

The practical insight is that the standard document families overlap heavily, so the "complete list" collapses into about a dozen real documents once you merge them: a charter-plus-plan, an SRS with traceability, a C4-plus-ADR architecture pack, one threat model carrying the abuse cases, an asset-and-risk register, a detection catalogue with ATT&CK mapping, a response-safety design, a combined test-and-evaluation plan, an LLM risk section, a legal and data statement, a runbook-plus-README set, and the academic report with its appendices. What changes the outcome is not completeness for its own sake but which written decisions are made before the blocker is enabled.

The main unresolved risk is not missing an item but missing the local rule. Because the department's own template, forms and jury rules override this list, and because the paywalled standards were only read second-hand, treat the checklist as a superset to prune against Karabük's requirements, and verify any clause-level claim before quoting it in your report.
