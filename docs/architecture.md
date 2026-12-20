# Architecture

```mermaid
flowchart LR
  subgraph GH["GitHub"]
    PR["Pull request"] --> CI["Actions: Checkov + terraform plan"]
  end
  subgraph MGMT["Management account"]
    SCP["Organizations + SCPs"]
  end
  subgraph WL["Workload account"]
    ROLE["IAM role (OIDC)"] --> TF["Terraform apply"]
    TF --> LAB["vulnerable-lab: public S3, open SG, unencrypted EBS"]
    CT["CloudTrail"] --> SH["Security Hub"]
    CFG["AWS Config rules"] --> SH
    GD["GuardDuty"] --> SH
    LAB -. misconfig .-> CFG
    SH --> EB["EventBridge"]
    EB --> LMB["Remediation Lambdas"]
    LMB -- fixes --> LAB
    LMB --> DDB[("DynamoDB audit log")]
    LMB --> SNS["SNS email"]
  end
  CI -- "OIDC, no access keys" --> ROLE
  SCP -. guardrails .-> WL
```

## Layers
1. **Guardrails (preventive):** SCPs from the management account.
2. **Detection:** CloudTrail, Config rules and GuardDuty feed Security Hub.
3. **Response:** EventBridge triggers Lambdas that fix the issue and log detection time and fix time to DynamoDB.
4. **Pipeline (shift-left):** GitHub Actions assumes a role via OIDC, Checkov blocks risky Terraform.

> **Note:** GuardDuty and Security Hub are not deployed. An organization policy on the Free plan account denies them. Detection runs on AWS Config compliance-change events routed through EventBridge. The PNG in the README shows the deployed design, with those two services as dashed future components.
