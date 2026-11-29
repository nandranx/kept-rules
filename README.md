# Kept rule feed

The daily job checks the public DuckDuckGo Autoconsent repository at 09:23 UTC. GitHub may delay the job. The publisher reads JSON data from that checkout and publishes a revision when the eligible choices or maintained adapter fields change. It makes no requests to the catalogue websites.

Kept 1.4 and later checks `v2/head.json` for the signed revision and SHA-256 digest. A client with cached rules downloads the missing revisions from `v2/diffs/<revision>.json`. Each diff includes new or changed records and references to records in the previous revision. This also represents removals and changes in order.

A fresh install or a client missing a published diff can use `v2/snapshots/<revision>.json`. The reconstructed rules must pass signature, schema and digest checks before the client replaces its active copy. The publisher commits the head, diffs and snapshot together and continues serving `patch-v1.json` to Kept 1.3. Correct a bad rule by publishing a higher revision.

The importer accepts a site when its upstream fixture names the host, its notice can be identified with CSS, and its opt-in and opt-out actions are distinct, single clicks with recognizable consent selectors. It excludes conditional workflows, region-restricted fixtures and unsupported selector shapes. Imported records are upstream mappings. They carry no claim of live verification.

For bundled providers, edit `adapters.json` to replace selector or label fields in an existing adapter. The client fixes its domain scope, action order and number of steps. Run the publisher’s test and dispatch the workflow to apply a change before its next scheduled run.

For a banner observed on a specific host, add its root, identifying selector and both button selectors to `site-rules.json`. The publisher includes these records in each revision. On www.gamestop.com, the observed U.S. TrustArc banner offers “Opt-Out” for advertising data sharing and “Accept” to allow it.

The November 2026 site-rule review used [Tranco list PY22J](https://tranco-list.eu/list/PY22J), anonymous browser observations, [Common Crawl CC-MAIN-2026-47](https://commoncrawl.org/) and the [Convex Works cookie banner dataset](https://huggingface.co/datasets/convexworks/cookie-banners/tree/744a274a275285f12d7eb5603594fe836f5c9252). Convex Works licenses its data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Kept extracted selectors and reduced the captured markup to regression fixtures. Each added rule selected the observed minimum and accept controls in separate offline Chrome tests. A fixture click establishes which control Kept selected. Site storage and live closure require a live observation.

The signing secret is an ECDSA P-256 private key stored as the repository Actions secret `KEPT_SIGNING_KEY`. Only the matching public key ships in Kept. The workflow requires write access to the feed branch. A key change requires a trusted extension update.

Upstream selector data is distributed under the Mozilla Public License 2.0. Each patch identifies its upstream Git revision. See `NOTICE.txt` and `MPL-2.0.txt`.

## Reports from Kept

The report workflow checks the private queue every 10 minutes and on demand. Each submission gets a receipt. One worker claims eligible sites in arrival order until the queue is empty, including arrivals during the run. Duplicate reports share their issue’s outcome. Known broken domains stay blocked. An empty check skips the browser and publisher. Verified rules can publish while the scanner is busy. The upstream import runs separately each day. A separate signing job accepts a rule only when the scan identifies the two consent buttons, selects the minimum, and confirms the saved refusal after reload. Only generated domain rules enter this repository. The queue and unresolved issue evidence stay private.

The publisher owns `reported-rules.json`. Keep it when staging a new feed implementation. The scan job uses the repository secret `KEPT_QUEUE_URL` for the private queue. Its browser container has no network interface or database credentials.

The scanner inspects author-created open and closed shadow roots in the main frame through an isolated Chromium context. Its offline test serves a delayed closed-root fixture, checks a fresh minimum receipt after reload and signs a test diff with a temporary key. The test runs on scanner changes or manual dispatch and has no production signing or queue credentials.
