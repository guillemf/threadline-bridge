# Security policy

## Reporting a vulnerability

Write to **support@tline.tools** with "Security" in the subject. Please do not open a public issue.

Tell us what you found, how to reproduce it, the commit or image you run, and whether you believe
it is already being exploited. Do not send real user data, access keys or licence keys.

We aim to answer within 7 days and to keep you informed until the problem is fixed or explained.

## Disclosure

Please give us a reasonable time to publish a fix before you make the details public. We will agree a
date with you and credit you in the release notes, unless you prefer otherwise.

## Supported versions

Only the latest commit on `main` gets security fixes. If you run your own bridge, keep it up to date:
we cannot update it for you.

## Scope

This repository: the bridge server, the hosted Cloudflare Worker and the token issuer. Report problems in
the Threadline app to the same address.

The bridge holds only ciphertext it cannot read, plus the technical records described in the
[README](README.md).
