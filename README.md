# cgep-app-starter

> Patient Intake API for "Acme Health". The deliberately-flawed workload your **CGE-P capstone** wraps with GRC controls.

Code is a fork of the Capstone starter: https://github.com/GRCEngClub/cgep-app-starter


## Validation

This PR shows validation passing and allowing a merge, with evidence uploaded to the evidence vault S3 bucket:

**Passing Run**: [45701338813](https://github.com/andy-steeltoad/cgep-app-starter/actions/runs/45701338813)

This PR shows the validation pipeline working and rejecting new infrastructure that doesn't pass the rego tests:

**Failing Run**: [45698028094](https://github.com/andy-steeltoad/cgep-app-starter/actions/runs/45698028094)

## Verification

The `verify-evidence.sh` script can be used to pull evidence from the vault, using a run id, and verify it is intact and has not been altered.

```
./scripts/verify-evidence.sh "45701338813-1" --vault "grc-evidence-vault-966e7172"
```

Output will verify the evidence passes validation:

```
Verifying s3://grc-evidence-vault-966e7172/runs/45701338813-1/
[0] Inventory
  PASS  receipt.json (original version woLuWZbTFFGN8Pw5JDMkAK86l6mkntnT)
[1] Integrity
  PASS  bundle.tar.gz sha256 matches receipt (79b5b938f22f28d9307a6735524ce00d8b5dda9a6cfc4f0e3609636bd62bde98)
  PASS  all 8 files match manifest.json
[2] Authenticity
  PASS  Cosign signature on bundle.tar.gz from ^https://github\.com/andy-steeltoad/cgep-app-starter/\.github/workflows/grc-gate\.yml@refs/(pull/[0-9]+/merge|heads/.+)$
[3] Preservation
  PASS  receipt.json: GOVERNANCE until 2026-12-25T21:07:50.656000+00:00
  PASS  bundle.tar.gz: GOVERNANCE until 2026-12-25T21:07:48.596000+00:00
  PASS  bundle.tar.gz.sigstore.json: GOVERNANCE until 2026-12-25T21:07:49.704000+00:00

CHAIN INTACT for runs/45701338813-1 (0 warning(s))
```
