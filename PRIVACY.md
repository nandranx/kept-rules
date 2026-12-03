# Kept privacy policy

Kept is a Chrome extension that applies your cookie choices on supported websites. You can use it without an account.

## In your browser

Kept reads the address of the page and looks for consent banners and their controls. Where a site supports it, Kept reads the site's consent status to check the choice. This work takes place in your browser. Kept stores your default, any choices you save for individual hostnames, and its rule update data in Chrome's local extension storage. You can edit or remove site choices in Kept's settings. Removing Kept clears its local extension data. Websites control the consent records they store.

## Rule updates

Kept checks GitHub for signed rule updates. The request identifies the rule file it needs. It omits cookies and the referring page. GitHub receives the connection information needed to serve the file, including your IP address. Kept does not send the address of the site you are visiting with an update request.

## When you report a website

If you select the report button, Kept sends the site's hostname and your installed rule revision to its reporting service, hosted by Neon. The service receives normal connection information, including your IP address. The report excludes the rest of the page URL, its contents, your cookies and your saved choice. Kept stores reports and processing results in a private queue to investigate missed banners. A separate browser visits the reported website. If a fix is verified, the public rule can identify the site, the tested route and the consent controls.

Kept uses this information to apply cookie choices, deliver updates and investigate reports. Kept does not sell user data or use it for advertising.

For questions about this policy, use the **Support** tab on Kept's Chrome Web Store listing or open an issue in the [Kept rules repository](https://github.com/nandranx/kept-rules/issues). GitHub issues are public. Please omit private browsing details.
