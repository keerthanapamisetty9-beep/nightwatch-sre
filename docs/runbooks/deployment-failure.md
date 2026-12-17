# Production Deployment Failure Runbook

## Purpose
Investigate failed production deployments using safe, evidence-based steps.

## Step 1: Establish Scope
- Identify the affected service and environment.
- Record the deployment ID and release version.
- Record when the failure began.
- Identify the user-visible impact.

## Step 2: Gather Evidence
- Inspect deployment logs.
- Review application error rates.
- Check latency and availability metrics.
- Inspect container and service health.
- Compare the current release with the previous stable release.

## Step 3: Identify Failure Category
Consider:
- Application startup failure.
- Database migration failure.
- Configuration mismatch.
- Dependency or network failure.
- Resource exhaustion.
- Failed health checks.

## Step 4: Assess Risk
- Do not modify production systems during investigation.
- Do not restart services or roll back deployments without explicit approval.
- Preserve relevant logs and evidence.

## Step 5: Recommend Remediation
Document:
- Observed symptoms.
- Supporting evidence.
- Likely root cause.
- Proposed remediation.
- Risks and expected impact.
- Verification steps.

## Step 6: Verify Recovery
After approved remediation:
- Confirm service health.
- Check error rates and latency.
- Verify deployment status.
- Record the outcome.

## Escalation
Escalate to a human operator when evidence is insufficient or remediation is high risk.
