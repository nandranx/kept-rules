# Kept rule feed

The daily job checks the public DuckDuckGo Autoconsent repository at 09:23 UTC. GitHub may delay the job. The job lists candidate selector and adapter changes in its log. Only a verified site report can add or change a signed rule. It makes no requests to the catalogue websites.

Kept 1.4 and later checks `v2/head.json` for the signed revision and SHA-256 digest. A client with cached rules downloads the missing revisions from `v2/diffs/<revision>.json`. Each diff includes new or changed records and references to records in the previous revision. This also represents removals and changes in order.

A fresh install or a client missing a published diff can use `v2/snapshots/<revision>.json`. The reconstructed rules must pass signature, schema and digest checks before the client replaces its active copy. The publisher commits the head, diffs and snapshot together and continues serving `patch-v1.json` to Kept 1.3. Correct a bad rule by publishing a higher revision.

The importer compares upstream selectors and named test routes with the signed feed. It also checks proposed edits in `adapters.json` and `site-rules.json`. These comparisons run without a signing key. Existing revisions keep their published records. For a changed selector to qualify, the report scanner must independently identify the paired controls and verify the site’s saved minimum after reload. Unsupported workflows and receipt formats stay in review.

The November 2026 site-rule review used [Tranco list PY22J](https://tranco-list.eu/list/PY22J), anonymous browser observations, [Common Crawl CC-MAIN-2026-47](https://commoncrawl.org/) and the [Convex Works cookie banner dataset](https://huggingface.co/datasets/convexworks/cookie-banners/tree/744a274a275285f12d7eb5603594fe836f5c9252). Convex Works licenses its data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kept extracted selectors and reduced the captured markup to regression fixtures. Each added rule selected the observed minimum and accept controls in separate offline Chrome tests. A fixture click establishes which control Kept selected. Site storage and live closure require a live observation.

Kept 1.6 reads the scoped feed on the `scoped-feed` branch once the offline root has certified the AWS KMS public key. Each new report rule specifies the exact HTTPS host and path, the verified mode and the shipped consent reader. The scanner checks minimum only. The client checks the top-level route again before acting. Unscoped entries must match an entry identified in the root certificate. The offline root retains authority over legacy releases.

To withdraw an entry, add its `source`, `host`, `path` and `reason` to `withdrawals.json` in a reviewed pull request. Keep the entry there to prevent stale reports from restoring it. If the rule exists in the legacy snapshot, include the signed removal in the same pull request. Run `KEPT_OFFLINE_KEY_FILE=<private-key-path> node build.cjs --withdraw-legacy withdrawals.json patch-v1.json` on the custodian machine. Review the new head, snapshot and diff. After merge, the scoped publisher applies withdrawals even when the queue is empty. Clients receive removals on their next successful update.

Upstream selector data is distributed under the Mozilla Public License 2.0. Each patch identifies its upstream Git revision. See `NOTICE.txt` and `MPL-2.0.txt`.

## Reports from Kept

The report workflow checks the private queue every 10 minutes and on demand. Each submission gets a receipt. One worker claims eligible sites in arrival order until the queue is empty, including arrivals during the run. Duplicate reports share their issue’s outcome. Known broken domains stay blocked. An empty check skips the browser and publisher. Candidate discovery runs separately each day. A separate signing job accepts a rule only when the scan identifies the two consent buttons, selects the minimum, and confirms the saved refusal after reload. Only generated domain rules enter this repository. The queue and unresolved issue evidence stay private.

Each main-branch environment holds its own queue credential. The poller can read work status, the scanner can claim and finish scans, and the publisher can read verified reports and acknowledge or hold them. The signer uses a temporary AWS role and an AWS-generated signing key. The job runs reviewed code from main and writes data to the separate feed branch. Its browser container has no network interface or database credentials.

The scanner inspects author-created open and closed shadow roots in the main frame through an isolated Chromium context. Its offline test serves a delayed closed-root fixture, checks a fresh minimum receipt after reload and signs a test diff with a temporary key. The test runs on scanner changes or manual dispatch and has no production signing or queue credentials.
