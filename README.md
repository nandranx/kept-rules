# Kept rule feed

The daily job checks the public DuckDuckGo Autoconsent repository at 09:23 UTC. GitHub may delay the job. The publisher reads JSON data from that checkout and publishes a revision when the eligible choices or maintained adapter fields change. It makes no requests to the catalogue websites.

The signed payload in `patch-v1.json` contains cumulative changes relative to Kept’s bundled v1 adapters. A client can skip revisions and install the latest patch directly. Removed entries disappear on the next update. To revert a bad rule, publish the correction at a higher revision.

The importer accepts a site when its upstream fixture names the host, its notice can be identified with CSS, and its opt-in and opt-out actions are distinct, single clicks with recognizable consent selectors. It excludes conditional workflows, region-restricted fixtures and unsupported selector shapes. Imported records are upstream mappings. They carry no claim of live verification.

For bundled providers, edit `adapters.json` to replace selector or label fields in an existing adapter. The client fixes its domain scope, action order and number of steps. Run the publisher’s test and dispatch the workflow to apply a change before its next scheduled run.

The signing secret is an ECDSA P-256 private key stored as the repository Actions secret `KEPT_SIGNING_KEY`. Only the matching public key ships in Kept. The workflow requires write access to the feed branch. A key change requires a trusted extension update.

Upstream selector data is distributed under the Mozilla Public License 2.0. Each patch identifies its upstream Git revision. See `NOTICE.txt` and `MPL-2.0.txt`.
