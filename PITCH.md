# Pitch draft rows — SubnetPreflight

- Problem: new subnet teams ship validators/miners with launch
  footguns — untyped synapses, missing blacklist/priority hooks,
  unbounded rewards, unnormalized weights, timeout-less dendrite
  calls, hardcoded key material — and find out after registration.
- Solution: a zero-dependency static CI gate (CLI + GitHub Action)
  that flags those six footgun classes with coded, hash-bound JSON
  findings a team can pin in CI. Bounds/normalization evidence is
  AST structure, not keywords in strings or comments, and unscannable
  targets (empty, binary, unreadable) are coded errors, not passes.
- Why now: subnet launches are accelerating; every new team hits the
  same checklist, and none of the sampled Track 2 field (runtime
  replay, mechanism simulation, localnet, cost observatory) is a
  static repo preflight gate.
- Differentiation: complementary to runtime/mechanism tools; runs
  offline in seconds on the repo itself, before any chain contact.
- Rubric map: technical execution (working CLI/Action/tests/demo),
  incentive soundness (bounded rewards, normalized weights, hook
  presence protect the mechanism), market (every subnet team),
  scalability/GTM (open-source gate, hosted checks later).
- Demo: clean fixture passes; each seeded violation fails with its
  code; report hash re-runs byte-identical.
- Status/gates: prototype built and internally audited; repo
  publication, demo video and final submission are separate owner
  gates before the 2027-01-12 close.
