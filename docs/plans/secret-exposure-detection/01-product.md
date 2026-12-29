# Product: Secret exposure detection

## Problem

A site under test is often handing out its own credentials to anyone who loads a page — an API key
baked into a JavaScript bundle, a token left in a configuration response, a service password in a
JSON body. Today this scanner walks all of that content and says nothing about it. The operator only
finds those keys by grepping bundles by hand, which means in practice they usually don't.

When a key *is* found, the job is not "note that a secret exists". The job is to get it revoked
before someone else uses it. That takes three things the operator must have in front of them: which
provider it belongs to, exactly where it was served from, and **the credential itself** — because
revoking it means pasting it into a provider console or an incident ticket, and confirming it is
real means using it. A finding that describes a secret without carrying it sends the operator back
to fetch the page again by hand, which is the same manual work this feature exists to remove.

There is a second, quieter failure. If the scan cannot examine a page's content — because it is
being run over previously-saved results rather than a live crawl — it must say **"I could not
check"**, not "I found nothing". Those are different claims, and reporting the second when the
first is true is how a team concludes a site is clean when nobody looked.

## Success metric

**Of the credentials a target actually exposes, the share this scan reports with everything needed
to revoke them without any further manual step: 0% today → 100%.**

"Everything needed" means provider, exact serving location, and the credential value, present in the
machine-readable report the operator already consumes. Measured against a fixture site that plants a
known set of credentials of each supported class.

Second, supporting number: **zero findings that say "nothing found" when content was never
examined.** A scan that could not look reports itself unavailable.

## Non-goals

- **Not using the credentials it finds.** The scan stays passive and read-only and sends no request
  of its own — it reads only what the crawl already fetched. It will not try a key to see if it
  works, so findings say "this is exposed", never "this is live".
- **Not scanning the operator's own machine or repository.** This looks at what a target serves.
- **Not a general-purpose linting or code-quality pass** over site JavaScript.
- **Not redacting the value by default.** That is now the explicit product decision below, and it
  reverses what the requirements previously said.
- **Not changing the default build.** With the feature off, the shipped binary is byte-unchanged.

## The reversal, stated plainly

The written requirements currently forbid what this feature will do. They say the credential must
never appear in any output, and they require a test proving the report contains only a fingerprint
and *not* the credential. **That is reversed by decision of the product owner on 2026-09-07:** the
value is carried, it appears in the report, and the test inverts with it — a planted credential must
produce a finding whose serialized output *contains* that credential at the right location.

The consequence is worth stating once, because it changes who has to be careful: **the report itself
becomes sensitive.** Anywhere those findings travel — an artifact store, a code-scanning upload, a
pasted ticket — now holds live credentials with whatever access controls that place has. The
credential was already public on the target; what is new is a durable second copy somewhere with
different access rules. Operators need to know that, so it belongs in the announcement rather than a
footnote.

## Announcement — the blog post before the feature

EvoCrawl now tells you when a site is leaking its own credentials.

While crawling, it inspects the JavaScript bundles, inline scripts, and JSON and configuration
responses a target serves, and reports the API keys, tokens, and passwords it finds there — with the
provider they belong to, the exact URL they came from, and the credential itself, so you can confirm
it and revoke it without going back to fetch the page by hand. Known providers are matched by
signature and confirmed by a structural check before being reported as firm; unrecognised
high-entropy values are reported too, but always as weaker evidence, because randomness is not
secrecy.

It stays passive throughout: it reads only what the crawl already retrieved and never sends a
request of its own, so it will tell you a key is exposed but never that it is live.

**Your findings now contain live credentials.** Treat the report as you would the keys themselves —
it is not a document to attach to a public ticket.

And when it cannot look — a scan run over previously-saved results, where page content is no longer
present — it says so, instead of reporting a clean bill of health nobody earned.

## Screens

No UI.
