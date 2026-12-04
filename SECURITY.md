# Security policy

agent-keybroker holds API keys, so a bug here can leak them. Please report vulnerabilities privately, not in a public issue.

## Reporting

Use GitHub's private reporting: the Security tab, then "Report a vulnerability". Include the version or commit, the grant config if relevant (with keys removed), and the steps or request that trigger it.

I'll reply within a week. Fixes go out as a patch release with a CHANGELOG entry, and the report is credited unless you ask otherwise.

## Scope

In scope: anything that gets a key out of the broker, lets a token do more than its grant, outlive its `max_ttl` or budget, or reach an upstream other than its grant's, and anything that writes a key to the audit log or a response.

Out of scope: an agent misusing what its grant allows (that is the confused deputy problem described in the README's Limits), attacks that need root or the `_keybroker` user, and the Linux and Windows recipes until they are marked tested.

## Supported versions

Only the latest release gets fixes.
