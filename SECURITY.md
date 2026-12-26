# Security

## Reporting a problem

Report privately, in either of two ways:

- **GitHub:** use "Report a vulnerability" on this repository's **Security** tab (private
  vulnerability reporting). Only the maintainers see the report.
- **Email:** **security@pinkybloom.app**. A person reads it; it is never answered automatically.

Please do not open a public issue for anything that could put couples at risk before it is fixed.

Please include:

- what you found, and which part of a spec in `spec/` or which file it concerns;
- how to reproduce it (a failing vector or a short script is ideal);
- whether you want to be thanked by name, and under which name.

If you want to encrypt your report, ask for a key in a first, short message. We do not publish
one yet.

## What to expect

We are a very small team, so these are times we can keep, not ideals:

| Step | Within |
|---|---|
| We confirm we received your report | 3 days |
| We tell you whether we agree it is a problem, and what we plan | 14 days |
| We fix a confirmed problem that puts couples' words at risk | 90 days, usually much sooner |

If we need longer, we tell you why and when. We tell you before anything is published, and we
publish the fix, the cause and, with your permission, your name together.

We agree a disclosure date with you. If we have not fixed a confirmed problem within 90 days, you
may publish it.

## Credit

We thank everyone who reports a real problem, by name or by handle, in the release notes of the
fix and in [`CREDITS.md`](CREDITS.md). If you prefer to stay anonymous, we say "an anonymous
reporter". We do not pay bounties.

## Safe harbour

We will not take legal action against you, or ask anyone else to, for research done in good
faith under this policy. Good faith means:

- you test only against your own accounts, your own two phones, and the code and vectors in this
  repository;
- you never read, change or keep another person's data, and you stop and tell us if you come
  across any;
- you do not degrade our service for others (no load testing, no spam, no social engineering of
  people);
- you give us a reasonable time to fix the problem before you publish it.

If you are unsure whether something is allowed, ask us first at the same address.

## Scope

In scope:

- the protocol described in `spec/`, including its design notes;
- the code and vectors in this repository;
- a difference between this code and what the apps actually do, if you can show one.

Out of scope:

- our servers and websites as such (but tell us if you see partner content or keys reach a
  server, which would be in scope as a protocol problem);
- the parts of the apps that have nothing to do with encryption between partners;
- the Coach (the AI assistant), which is not end-to-end encrypted, as `spec/CORE-SPEC.md` §10 says;
- a phone that is unlocked in someone else's hands, or compromised;
- the limits the specs already list (`spec/CORE-SPEC.md` §10 and the limits section of each
  spec), unless you found a way to make one worse than it says.
