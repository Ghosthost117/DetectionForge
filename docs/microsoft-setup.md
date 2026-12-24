# Microsoft setup

**Use an isolated lab.** No Azure or Graph cloud operations are exercised by the included unit tests. These adapters target the Microsoft global cloud only. Workspaces, connectors, licenses and permissions must already be available.

## Target profiles

For local operation from the repository root, use `forge setup sentinel` or `forge setup xdr`. The command prompts for the fields below and writes only validated identifiers to git-ignored `forge.local.yml`. The CLI merges these targets over `forge.yml`. Use `--target my-lab` to name a separate profile, `--replace` to intentionally replace an existing profile, and `forge doctor` to check local configuration. It does not provision resources or verify access.

For noninteractive setup, supply the corresponding options shown by `forge setup --help`. For credentialed GitHub Actions, configure `forge.yml` in your private deployment repo; the workflow rejects local overrides. Tenant/resource identifiers can be sensitive. Never commit local overrides, tokens, imported workplace rules or workplace configurations to a public fork; Git ignore does not untrack files that were previously committed.

| Parameter | Sentinel | XDR |
| --- | --- | --- |
| tenant_id | Entra tenant ID | Entra tenant ID |
| subscription_id | Subscription ID | Not used |
| resource_group | Workspace's resource group | Not used |
| workspace | Workspace's resource name | Not used |
| workspace_id | Log Analytics workspace GUID, required for apply and live checks | Not used |

The ARM workspace ID is verified against its Log Analytics customer GUID. XDR operations use the configured tenant (global Graph service and its default hunting workspace); workspace-scoped XDR customization is not implemented.

## Authentication and roles

DetectionForge uses `az account get-access-token` with the target tenant. If you already have a dedicated authorized application token, pass it as a secret environment variable using your secret manager:
- `FORGE_ARM_TOKEN`: ARM resource (`https://management.azure.com`)
- `FORGE_LOGS_TOKEN`: Log Analytics resource (`https://api.loganalytics.azure.com`)
- `FORGE_GRAPH_TOKEN`: Microsoft Graph resource (`https://graph.microsoft.com`)

No token is passed through a command-line argument or saved by Forge. It reads the token's tenant claim as an accidental-target guard; Microsoft does the real authentication and authorization. Some access tokens may not expose that claim; Forge rejects them. Azure CLI's own token cache is outside Forge's control.

### Sentinel

For interactive lab setup, install Azure CLI then authenticate:

```bash
az login --tenant <lab-tenant-guid>
az account set --subscription <lab-subscription-guid>
forge plan --target sentinel-lab --online
forge check --target sentinel-lab --live
```

Use Azure RBAC at the intended workspace/resource scope:
- **Plan:** workspace read and `Microsoft.SecurityInsights/alertRules/read` (e.g. Microsoft Sentinel Reader plus workspace read if required).
- **Apply:** analytics-rule read/write (e.g. Microsoft Sentinel Contributor scoped to the workspace, or a narrower custom role).
- **Live KQL:** Log Analytics workspace query/read permission for the relevant tables. Apply includes a live query check, so the identity also needs these permissions.

Avoid subscription-wide Owner/Contributor. Use separate read-only and deploy identities if possible. Check actual role assignments and data access modes in your tenant.

### Defender XDR

Use an Entra application/service principal dedicated to the lab. Request Microsoft Graph:
- `CustomDetection.Read.All` for online plan.
- `CustomDetection.ReadWrite.All` for create/update (application or delegated).
- `ThreatHunting.Read.All` for live schema checks (including apply).

Get administrator consent and any workload-specific or Defender RBAC assignment needed. For interactive delegated access, an ordinary Azure CLI user login might not have these Graph scopes; obtain an authorized application token or use the OIDC workflow below. The identity must be licensed/authorized to access applicable Defender telemetry and custom detections.

No automated response permissions should be needed by Forge itself. XDR custom detection permission grants are broad within the tenant: use a dedicated lab service principal.

## GitHub Actions (recommended for teams)

1. Fork or use a **private** deployment repo. Restrict `main` with required CI and reviewer approval. Create protected environments named `sentinel-lab` and/or `xdr-lab`, with required reviewers and deployment branch rules permitting only `main`.
2. Create a dedicated Entra application/service principal for each target. Add a federated credential restricted to your exact repository + GitHub environment (subject `repo:OWNER/REPO:environment:ENVIRONMENT`). Grant only the required Azure RBAC/Graph scopes above.
3. Set GitHub **environment variables** `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` for each environment; also set `AZURE_SUBSCRIPTION_ID` for Sentinel. These are IDs, not client secrets. Make sure the environment tenant matches `forge.yml`.
4. Merge reviewed KQL into `main`. Run **Deploy Microsoft detections** manually from the Actions tab. Select the target, leave apply unchecked for a remote plan. After reviewing output, run again with apply checked. If you intentionally changed a rule to enabled, also check allow_enable.

GitHub's OIDC exchange uses the Entra workload identity and doesn't require long-lived client secrets. The workflow will fail closed if login, permissions, validation, or target check fails. Environment approval behavior depends on GitHub plan and repository settings; configure and verify it yourself. The demo uses versioned upstream Actions tags; organizations should pin vetted action commit SHAs and control package dependencies before enabling production credentials.

Only trusted reviewed code may run with these cloud permissions. PR CI is credential-free. Do not let untrusted authors edit credentialed workflows or KQL deployed with privileged identities.

See [onboarding](onboarding.md) for the read-only list/import and explicit adoption flow. The deployment workflow also offers optional rule, adopt_only and allow_adopt inputs.

## Verification and recovery

Follow the [lab acceptance checklist](lab-validation.md) before approving production use.

1. Run an online plan; it should report create/update/unchanged, not claim live deployment.
2. Run a live check; it only checks output schema. A single bounded returned row does not bound query scan cost or validate true positives. Check the portal and tune using representative benign/malicious events.
3. Apply *disabled* rules, inspect the actual portal, then run online plan again to check convergence.
4. If a write fails or API normalization produces a mismatch, re-run an online plan and inspect the portal. Prior writes may already have succeeded. The previous rule snapshots under `forge-out/backups/` are for **manual** recovery only. They may contain sensitive rule definitions; restrict access and retention.
5. After review and approval, intentionally set enabled to true and use the explicit enable guard.

Removing a file never deletes a cloud rule. Existing portal rules are not automatically adopted. Use the read-only importer and explicit compatible-rule onboarding flow in [onboarding](onboarding.md). Never create duplicates of existing production rules. External portal edits to unmanaged settings and simultaneous changes by other clients are not fully protected; for preview usage, keep rules exclusively managed by Forge and serialize changes. Sentinel uses an ETag for updates; Graph updates have no guaranteed transactional compare-and-swap in Forge.

## Microsoft documentation

- [Sentinel scheduled analytics rule API](https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/create-or-update?view=rest-securityinsights-2025-09-01)
- [Log Analytics query API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/request-format)
- [XDR custom detection KQL requirements](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Microsoft Graph create detectionRule v1.0](https://learn.microsoft.com/en-us/graph/api/security-rulesroot-post-detectionrules?view=graph-rest-1.0)
- [Microsoft Graph update detectionRule v1.0](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-update?view=graph-rest-1.0)
- [Microsoft Graph hunting API v1.0](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)
