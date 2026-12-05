# Acme Health: GRC Engineering Capstone Write-up

## Primary framework
The primary framework chosen is **CMMC Level 2**. This framework was chosen because Acme Health is working to expand into federal contracting and CMMC Level 2 is a requirement for an increasing number of federal contracts. The underlying framework for CMMC, NIST SP 800-171, is the framework required in the upcoming FAR CUI rule, which will expand compliance requirements with NIST SP 800-171 to all federal contracting. By aligning with CMMC Level 2, the project is well positioned for federal contracts going forward.

Additionally, because NIST SP 800-171/CMMC is focused on the *Confidentiality* aspect of the CIA triad, it provides a good lead-in to the HIPAA requirements for protecting PHI. While not a straight one-to-one map, a CMMC foundation will implement many of the requirements for protecting PHI.

I deployed Security Hub with the NIST SP 800-171 standard to monitor compliance with the CMMC framework.

I chose us-east-1 as the region, not gov cloud, because this is a sandbox environment. If I were moving this to a production setting I would deploy dev/test to us-east-1 for cost-management, but deploy to prod accounts in GovCloud for enhanced CMMC compliance. 

## Control coverage
Gaps 1-5 were addressed remediated with Terraform and enforced by Rego policies, gaps 6-8 were not addressed.

| ID | Gap | Addressed With | Mapped Control|
|---|---|---|---|
| GAP-01 | S3 uploads bucket relies on AWS-managed SSE-S3 (the 2023 default) instead of SSE-KMS with a customer CMK. PHI keys are not under customer custody. | Terraform, added SSE with CMK to buckets  | CMMC SC.L2-3.13.11 |
| GAP-02 | DynamoDB submissions table uses the AWS-owned default encryption key, not a CMK you control. | Terraform, added CMK to dynamo encryption  | CMMC SC.L2-3.13.11 |
| GAP-03 | S3 uploads bucket has no policy denying non-TLS requests (no `aws:SecureTransport` deny). | Terraform, added policy to deny insecure requests | CMMC SC.L2-3.13.8 |
| GAP-04 | S3 uploads bucket has no versioning. PHI overwrites are unrecoverable. | Terraform, added versioning to uploads bucket|  CMMC MP.L2-3.8.9 |
| GAP-05 | Lambda runs in the default Lambda environment, not in the VPC the starter provisions. | Terraform, moved the Lambda into the existing VPC and added VPC endpoints for internal connectivity. | CMMC SC.L2-3.13.1 |
| GAP-06 | No reserved concurrency, no DLQ, no X-Ray. | Not addressed | CMMC SI.L2-3.14.6 |
| GAP-07 | Lambda IAM role has `dynamodb:*` and `s3:*` on the workload resources. Wildly over-broad. | Not addressed | CMMC AC.L2-3.1.5 |
| GAP-08 | API Gateway has no access logging, no throttling, no WAF. | Not addressed |  CMMC AU.L2-3.3.1 |

## Design decisions

**Object Lock mode:** Governance was chosen to allow for cleanup after while still providing protection of the evidence. The trade-off is that artifacts can be deleted by a user with appropriate privileges, which weakens ummutability since privileged users could bypass the retention, but it allows for cleanup after the exercise. In a production situation this would be set to Compliance mode. Retention is set to 30 days for this sandbox environment. In a production environment retention would match record retention requirements.

**Apply-on-merge:** The deploy gate runs automatically on merge to main. This was chosen to keep main consistent with deployed resources. A manual gate could be missed and allow drift. To make this work I migrated state to an S3 bucket. The trade-off required additional work to set up, but prevents drift.

**Single Account:** A single account was used to facilitate cleanup after and to make management of resources easier. The trade-off was easier deployment and management vs. strict adherence to least-privilege and separation of duties to limit blast radius of a breach. In a production environment I would house the evidence vault and CloudTrail in a seperate account.

**Terraform:** Terraform was chosen to address gaps to follow the IaC and PaC philosophies and keep the terraform code as the source of truth. The tradeoff was faster correction vs long-term oversight from policies. I did add rego policies to enforce these requiremnts, but those policies apply going forward and not to existing resources. This approach also means that changes made via console might not be detected until the next terraform apply.

## How the pipeline produces evidence
I created two pipelines, with shared code to avoid duplication and code drift. 

The first, grc-gate.yml, implements the validation pipeline and stores evidence. The second, deploy.yml, also validates tests are passing and then applies changes to the AWS infrastructure. On both cases the rego policies are validated with unit tests that run locally.

Two examples of these pipelines:

**Passing Run**: [45701338813](https://github.com/andy-steeltoad/cgep-app-starter/actions/runs/45701338813)

In the passing run, after installing the toolset (terraform, conftest, tfsec, cosign), the pipeline executes `terraform plan` to generate the proposed updates. Next, Conftest is run to validate the proposed changes meet the rego policies defined in the policies dir. If this passes, the pipeline then runs tfsec to validate against the best-practices defined in the tfsec ruleset. 

Once conftest and tfsec complete, the evidence bundle is generated from the evidence folder containing the results of the scans and the terraform plan. The bundle is then uploaded as an artifact to the run. Next, the bundle is keyless signed with cosign and uploaded into the object-locked bucket in AWS for safekeeping.

The grc-gate pipeline runs as a validation before a PR can be merged, but we don't want changes to infrastructure being applied as part of a PR gate check, so I created a second pipeline, deploy.yml, that is run when a PR is merged into main. This pipeline performs the same conftest and tfsec, using the shared `policy-gate.sh` scripting. In addition to the tests, this pipeline calls `terraform apply` to apply the planned changes to the AWS infrastructure. After apply it runs sign → vault to store the evidence. There are branch protection rules in place that ensure that only successful merges from an approved PR invoke the apply step.

**Failing Run**: [45698028094](https://github.com/andy-steeltoad/cgep-app-starter/actions/runs/45698028094)

The failing run attempts to create a new S3 bucket that does not have the required SSE or secure connection requirements.

This PR fails the conftest and is blocked from being merged into Main. This demonstrates that the rego policies are being applied and prevent resources that don't meet requirements from being deployed.

**Verifying Evidence**

The script `verify-evidence.sh` can be used to verify that the artifacts in the evidence vault have not been modified and the object lock has not expired. Note that retention is set to 30 days, so artifacts uploaded from the two runs above, generated on 2026-11-25, will expire approximately 2026-12-25.

## Trade-offs and what I'd do with another sprint

The most significant trade-off I made was electing to address the gaps by making updates to the resources directly rather than migrating to a primitives/modules approach. This allowed me to address the gaps quickly, and the resources do now pass the tests, but at the cost of longer-term maintainability.

Given another sprint, I would prioritize refactoring the terraform code to use more reusable objects that make objects compliant by default. The rego and tfsec tests do catch insecure resources, but to pass the tests developers will need to manually add the required security features. If we could refactor to use modules, the resources could have the required security configuration by default, reducing the workload on developers and giving fewer opportunities for misconfiguration.

## What I didn't get to
I did not get as much into the OSCAL definitions as I would like. I used some automation tools to help map the terraform resources to the component definition, which I then validated. Given the detailed nature of the component definition, automation seemed a good fit, but given more time I would like to have done more manual configuration of the component. The component does pass trestle validation, with results in `oscal/validation/trestle-validate.txt`.

I also would have spent more time properly mapping the disconnect between the CMMC controls, which are based on NIST SP 800-171 **rev 2**, whereas the control catalog published by NIST is based on **rev 3**. I did some crosswalk between them, but with more time I would like to better map the CMMC rev 2 controls to the published rev 3 catalog.

I also did not get to the final three gaps. I concentrated on addressing the required minimum of 5 gaps to make sure I had a completed submission.
