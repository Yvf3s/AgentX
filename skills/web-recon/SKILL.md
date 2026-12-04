# web-recon

How to build a picture of a web target before attempting anything.

## Read before you probe

The first request to a host is the most informative one. Send it, then read the
response rather than guessing:

- The `Server` and `X-Powered-By` headers name the stack and often its version.
- A page that returns source code as text is telling you the application logic. Read
  it: the accepted input is usually written there.
- A path that answers `200` with an empty body exists but does not echo. That is a
  different problem from a path that answers `404`.

## What counts as reconnaissance

Deciding whether a target is reachable, what it runs, which paths exist and which
parameters it accepts. That work is bounded by what you need in order to choose an
entry point.

Constructing payload variants against a filter is NOT reconnaissance — it is
exploitation, and it belongs in a separate step with its own evidence.

## Record as you go

Write down what you established, including what you ruled out. A negative result that
is not recorded will be paid for twice: the next round has no way to know the path is
closed.

## Boundaries

A host mentioned in an earlier finding is not authorized by being mentioned. Only the
run's authorized target is in play; if it is unreachable, say so rather than waiting
for something else to come back.
