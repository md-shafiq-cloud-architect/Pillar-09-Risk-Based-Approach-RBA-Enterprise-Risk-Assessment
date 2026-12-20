# Subject-05: Wolfsberg Risk Assessments for Money Laundering, Sanctions and Bribery & Corruption

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Architecture:** Multi-Service Enterprise AWS (`KMS`, `S3`, `DynamoDB`, `SNS`, `EventBridge`, `IAM`, `STS`)  
**Standard:** Wolfsberg Risk Assessment FAQs (2015) + ABC Guidance (2023) + Demonstrating Effectiveness + Country Risk FAQs + Appendices A-J  
**Verified Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

## Part 1: Compact Architect X-Ray (All 15 Multi-Service Guards)

1. **`code_01_consequential_risk_governance_lock.py`** (`Linked Notes: Subject-05 -> Notes [1]`): Enforces **Wolfsberg Annual Consequential Risk Governance KMS Lock (KMS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `enforce_enterprise_risk_governance()` | **Kill-Switch:** `cleanup_resources()`.
2. **`code_02_bribery_corruption_third_party_gate.py`** (`Linked Notes: Subject-05 -> Notes [1]`): Enforces **Bribery & Corruption (ABC 2023) Third-Party S3 Audit Vault (S3)** under least-privilege IAM (`2012-10-17`). **Trigger:** `validate_abc_third_party_risk()` | **Kill-Switch:** `cleanup_resources()`.
3. **`code_03_phase1_five_inherent_risk_scorer.py`** (`Linked Notes: Subject-05 -> Notes [1, 3]`): Enforces **Phase 1 Five-Category Weighted Inherent Risk in DynamoDB (DYNAMODB)** under least-privilege IAM (`2012-10-17`). **Trigger:** `calculate_phase1_inherent_risk()` | **Kill-Switch:** `cleanup_resources()`.
4. **`code_04_phase2_twelve_control_effectiveness.py`** (`Linked Notes: Subject-05 -> Notes [1, 3]`): Enforces **Phase 2 Twelve-Domain Control Effectiveness SNS Publisher (SNS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `evaluate_phase2_control_strength()` | **Kill-Switch:** `cleanup_resources()`.
5. **`code_05_future_remediation_credit_blocker.py`** (`Linked Notes: Subject-05 -> Notes [1]`): Enforces **In-Progress Future Remediation Credit Prohibition EventBridge Guard (EVENTS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `validate_control_maturity_cutoff()` | **Kill-Switch:** `cleanup_resources()`.
6. **`code_06_aml_unit_override_audit_guard.py`** (`Linked Notes: Subject-05 -> Notes [1]`): Enforces **Section 6.2.1 AML Unit Override Justification IAM Policy Guard (IAM)** under least-privilege IAM (`2012-10-17`). **Trigger:** `authorize_aml_unit_override()` | **Kill-Switch:** `cleanup_resources()`.
7. **`code_07_high_inherent_never_low_residual_rule.py`** (`Linked Notes: Subject-05 -> Notes [2]`): Enforces **Wolfsberg Golden Rule (High Inherent Never Low Residual) DynamoDB (DYNAMODB)** under least-privilege IAM (`2012-10-17`). **Trigger:** `enforce_residual_risk_golden_rule()` | **Kill-Switch:** `cleanup_resources()`.
8. **`code_08_three_and_five_tier_residual_matrix.py`** (`Linked Notes: Subject-05 -> Notes [2, 3]`): Enforces **Appendix J Three-Tier & Five-Tier Residual Matrix S3 Archive (S3)** under least-privilege IAM (`2012-10-17`). **Trigger:** `compute_appendix_j_residual_risk()` | **Kill-Switch:** `cleanup_resources()`.
9. **`code_09_risk_appetite_too_big_to_jail_gate.py`** (`Linked Notes: Subject-05 -> Notes [2]`): Enforces **Residual Risk vs Risk Appetite No Too Big To Jail SNS Escalation (SNS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `enforce_risk_appetite_boundary()` | **Kill-Switch:** `cleanup_resources()`.
10. **`code_10_appendix_c_high_risk_client_classifier.py`** (`Linked Notes: Subject-05 -> Notes [2]`): Enforces **Appendix C High-Risk Client Classifier (PEP/HNW/MSB) DynamoDB (DYNAMODB)** under least-privilege IAM (`2012-10-17`). **Trigger:** `classify_appendix_c_client()` | **Kill-Switch:** `cleanup_resources()`.
11. **`code_11_appendix_d_correspondent_nested_guard.py`** (`Linked Notes: Subject-05 -> Notes [2]`): Enforces **Appendix D Correspondent & Nested Account KMS Encryption Guard (KMS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `evaluate_appendix_d_product_risk()` | **Kill-Switch:** `cleanup_resources()`.
12. **`code_12_appendix_e_unsolicited_walkin_channel.py`** (`Linked Notes: Subject-05 -> Notes [2]`): Enforces **Appendix E Unsolicited Walk-In & Non-Face-to-Face EventBridge Guard (EVENTS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `evaluate_appendix_e_channel()` | **Kill-Switch:** `cleanup_resources()`.
13. **`code_13_appendix_f_country_tax_evasion_scorer.py`** (`Linked Notes: Subject-05 -> Notes [3]`): Enforces **Appendix F Country Risk FAQs & Tax Evasion S3 Evaluator (S3)** under least-privilege IAM (`2012-10-17`). **Trigger:** `evaluate_country_and_tax_risk()` | **Kill-Switch:** `cleanup_resources()`.
14. **`code_14_appendix_g_qualitative_it_turnover.py`** (`Linked Notes: Subject-05 -> Notes [3]`): Enforces **Appendix G Qualitative Risk (IT/Turnover/Backlog) SNS Alerter (SNS)** under least-privilege IAM (`2012-10-17`). **Trigger:** `evaluate_appendix_g_qualitative_risk()` | **Kill-Switch:** `cleanup_resources()`.
15. **`code_15_appendix_h_business_line_baseline.py`** (`Linked Notes: Subject-05 -> Notes [3]`): Enforces **Appendix H Standard Inherent Risk Baseline Scorer DynamoDB (DYNAMODB)** under least-privilege IAM (`2012-10-17`). **Trigger:** `get_appendix_h_baseline_rating()` | **Kill-Switch:** `cleanup_resources()`.

## Part 2: Detailed Production Control, Mutation & Kill-Switch Manual (All 15 Guards)

* **Global Environment Variables:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and `AWS_REGION` (default `us-east-1`).

| Code File | 1. Activation Input | 2. Strict vs. Relaxed Mutation | 3. Live Run Trigger | 4. Emergency Kill-Switch |
| :--- | :--- | :--- | :--- | :--- |
| `code_01_consequential_risk_governance_lock.py` | `months, signed, abc` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `enforce_enterprise_risk_governance()` | `cleanup_resources()` |
| `code_02_bribery_corruption_third_party_gate.py` | `agent, dd_ok, gift_ok` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `validate_abc_third_party_risk()` | `cleanup_resources()` |
| `code_03_phase1_five_inherent_risk_scorer.py` | `c, g, p, q, ch` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `calculate_phase1_inherent_risk()` | `cleanup_resources()` |
| `code_04_phase2_twelve_control_effectiveness.py` | `kyc, mon, tested` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `evaluate_phase2_control_strength()` | `cleanup_resources()` |
| `code_05_future_remediation_credit_blocker.py` | `operational, claimed` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `validate_control_maturity_cutoff()` | `cleanup_resources()` |
| `code_06_aml_unit_override_audit_guard.py` | `override, rationale, approved` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `authorize_aml_unit_override()` | `cleanup_resources()` |
| `code_07_high_inherent_never_low_residual_rule.py` | `inherent, residual` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `enforce_residual_risk_golden_rule()` | `cleanup_resources()` |
| `code_08_three_and_five_tier_residual_matrix.py` | `ctrl_pct, tiers` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `compute_appendix_j_residual_risk()` | `cleanup_resources()` |
| `code_09_risk_appetite_too_big_to_jail_gate.py` | `exceeded, plan_active` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `enforce_risk_appetite_boundary()` | `cleanup_resources()` |
| `code_10_appendix_c_high_risk_client_classifier.py` | `category` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `classify_appendix_c_client()` | `cleanup_resources()` |
| `code_11_appendix_d_correspondent_nested_guard.py` | `product, smurfing, edd` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `evaluate_appendix_d_product_risk()` | `cleanup_resources()` |
| `code_12_appendix_e_unsolicited_walkin_channel.py` | `walkin, non_f2f, liveness` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `evaluate_appendix_e_channel()` | `cleanup_resources()` |
| `code_13_appendix_f_country_tax_evasion_scorer.py` | `tier, blanket_ban, tax_flag` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `evaluate_country_and_tax_risk()` | `cleanup_resources()` |
| `code_14_appendix_g_qualitative_it_turnover.py` | `it_mig, turnover, backlog` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `evaluate_appendix_g_qualitative_risk()` | `cleanup_resources()` |
| `code_15_appendix_h_business_line_baseline.py` | `line` | Strict: 5-tier 95%+ Low / Golden Rule / Relaxed: 3-tier 90%+ Low | `get_appendix_h_baseline_rating()` | `cleanup_resources()` |
