// Sourced background for `testreach explain`. Facts are stated with
// their caveats; the December 2026 disclosure is summarized only as far
// as the public statement goes.

export type ExplainTopic = "incident" | "reach" | "limits";

const INCIDENT = `The incident behind this tool (checked 2026-12-30)

Google disclosed on 2026-12-29 that an attacker entered a standalone
cloud testing environment on 2026-12-24/25 through a vulnerability
involving an employee credential, and copied code from versions of
Gemini 4 Hydrogen and Gemini 4 Carbon. Alphabet filed a Form 8-K the
same day. The disclosure was posted by Heather Adkins and Chris Betz.

What was NOT stated: exactly what code was taken, whether model weights
were included, and how the credential was obtained. testreach cannot
say anything about that incident beyond this public disclosure, and it
does not claim the environments involved shared credentials or endpoints
with production. The lesson it takes is narrower and general: a
"testing" label lowers the bar for segmentation, egress monitoring and
holiday cover, even when the environment holds production-grade assets.

The operator question testreach answers from your own repo: which
non-prod environments can actually reach production - shared
credentials, shared database or object endpoints, public exposure, host
networking - and which of those hold sensitive assets?`;

const REACH = `How testreach judges reachability

testreach scans definitions already in the repo - docker-compose YAML,
Kubernetes YAML (multi-doc), Terraform .tf and .tfvars files (subset
parser) and .env files - and classifies each service or resource as
prod, non-prod or unknown from name/path tokens (prod/production/live/
prd and numbered variants such as prod2, versus test/testing/staging/
stage/dev/qa/sandbox/preview/non-prod/preprod/uat/sit/integration/
demo/beta/canary), namespace and environment labels. Classification
evidence is reported per item. Unknown items are judged by the same
rules as non-prod; unknown is never a silent pass.

DENY (exit 2):
- a non-prod or unknown item shares a credential fingerprint with a
  prod item (values are SHA-256 fingerprinted and truncated; the value
  itself is never printed, logged or receipted);
- a non-prod or unknown item references an endpoint host that a prod
  item also references (a shared database or object endpoint);
- a non-prod or unknown item is publicly exposed and holds a
  credential or a sensitive-asset hint (model weights, checkpoint,
  dataset, bucket);
- a non-prod or unknown item uses host networking or privileged mode
  and has a prod edge (shared endpoint or credential).

REVIEW (exit 1):
- public exposure on its own, in non-prod or unknown;
- a plaintext secret-like value in a non-prod definition (key name and
  truncated fingerprint only);
- a floating image tag (latest or untagged) in non-prod;
- unknown environment classification for an item holding credentials,
  or conflicting prod/non-prod tokens;
- an unparseable definition file or an unsupported construct
  (symlinked tree, YAML merge key or alias value, unreadable block
  scalar) - a finding, never a silent skip;
- an empty scan with no definition items under the root.

PASS (exit 0) means no reachability edge was found in the scanned
definitions. A prod item with no non-prod counterpart is not a finding:
absence is not reachability.`;

const LIMITS = `Honest limits

Definitions are not reality. testreach sees compose, Kubernetes,
Terraform and .env definitions in the scanned tree - not cloud IAM, VPC
peering, security groups defined outside the tree, or runtime state. A
PASS means no reachability edge was found in those definitions, not
that staging cannot reach prod.

Credential fingerprinting detects identical values, not equivalent
access granted through different credentials. Endpoint matching is
hostname-based; aliases, CNAMEs and bare IPs can hide sharing, and two
different hostnames can resolve to the same database. Environment
classification is token-based, so a badly named environment can be
classified unknown or wrong - that is why the evidence is printed.

testreach does not verify egress policy or logging in the live cloud,
does not execute scanned code, and makes no network calls. It is a
complement to a general IaC scanner such as Checkov or Trivy, which
judge single resources against a policy catalog; testreach judges the
edges between your non-prod and prod definitions.`;

export function explain(topic?: string): string {
  switch ((topic ?? "incident").toLowerCase()) {
    case "incident":
      return INCIDENT;
    case "reach":
      return REACH;
    case "limits":
      return LIMITS;
    default:
      throw new Error(`unknown explain topic "${topic}"; use incident, reach or limits`);
  }
}
