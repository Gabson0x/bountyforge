# Proof Discipline

Execution-first evidence rigor. The trust-first loop ([[Methodology]], [[3rd Eye]])
decides *what* to test; this page decides whether a result is **proof** or
**theater**. It is the difference between "I found a bug" and "I can prove it,
you can rerun it, and I tried my hardest to kill it."

See also: [[BountyForge]], [[Methodology]], [[Lead Ledger]], [[Triage]],
[[Web3 Audit]], [[Smart Contract Audit]], [[A→B Chains]]

---

## The failure mode this fixes

Two sentences end hunts that were never real:

- **"The code looks right."** Comments, docs, and plausible readings are not
  evidence of behavior. Executors, assemblers, and decoders are.
- **"The test passed."** A green run with no positive control proves nothing —
  a broken harness that rejects everything looks identical to a working one.

Every rule below exists to kill one of those two sentences in your own output.

---

## The eleven rules

1. **Freeze & pin.** Quote scope verbatim, hash it (SHA-256), and pin every
   repo to a commit hash. Unpinned code is not evidence — you cannot reproduce a
   finding against "whatever was on master Tuesday."

2. **Map before hunting.** Inventory the attack surface (entry points, codecs,
   validators, trust transitions) so coverage is explicit. A gap you never
   mapped is a gap you will call "clean" by accident.

3. **Trace to the machine, not the comment.** For any arithmetic / operand /
   codec / permission claim, follow the literal source: macro → executor →
   register write, schema → decoder → field. The comment says one thing; the
   executor does another. Read the executor. (Example: `sub.uc a,b` — does the
   result land in `a` or `b`? Open `exec.rs`, don't trust the docstring.)

4. **Execute everything, with a positive control.** Build a real PoC against the
   actual crate/VM/binary and run it. Every "must-revert / must-hold / must-fail"
   harness gets a **positive control**: inject the bug, watch the test fail. A
   control-free green is not proof.

5. **Explicit proof states.** Tag every claim exactly one of:
   - `PROVEN` — artifact exists **and** was rerun by you.
   - `DISPROVEN` — a counter-test refutes it.
   - `UNPROVEN` — name the blocker that stopped you.
   Never imply a state. "Probably safe" is `UNPROVEN` with a blocker, full stop.

6. **Derive invariants for cap / conservation claims.** For "no inflation / no
   double-spend / no overflow" write the invariant (e.g. `supply + rights =
   maxSupply`), then verify **each link** against source. Anchor the weakest
   link with an executed test. An invariant you did not derive is a hope.

7. **Name the trust boundary.** When verification is delegated to a caller
   (bridge-lock resolvers, witness resolution, "the integrator must check X"),
   separate *in-scope bugs* from *integrator responsibility*. A documented
   boundary is not a vuln; a boundary the code pretends to enforce is.

8. **Adversarial pass on your own verdict.** Before recording KILL or FINDING,
   argue the opposite. Write the strongest case against your verdict and name
   the artifact that answers it. Three outcomes: counter-case wins → change the
   verdict; counter-case loses → record it + the artifact that killed it;
   unanswered → the claim is `UNPROVEN`, not "probably true."

9. **Honest severity: bounty-eligible ≠ technical.** Report two severities:
   what the *program pays for* (e.g. Critical-only = inflation / double-spend /
   consensus break) and the *technical* severity (Low/Med/High). Never inflate a
   Low into a bounty claim. State the **escalation condition** that would make
   it real.

10. **Chain escalations.** A Low is not a dead end — ask "what consumer,
    context, or chain upgrades this?" and go *find* that thing. Two Lows that
    chain = one High ([[A→B Chains]]). A Low with a named escalating consumer is
    a research object, not a kill ([[Lead Ledger]]).

11. **Clean & preserve.** Keep evidence (`poc/`, logs, request/response, hashes).
    Delete rebuildable build artifacts (target dirs, caches) — disk quota is a
    real constraint on long hunts.

---

## Proof states — use these exact words

| State | Required | Forbidden |
|---|---|---|
| `PROVEN` | artifact + your own rerun | "should be", "in theory" |
| `DISPROVEN` | a counter-test that refutes it | "couldn't reproduce" (= that's `UNPROVEN`) |
| `UNPROVEN` | the named blocker | a verdict, a severity, a bounty claim |

"Cannot reproduce" is **not** "false positive." They are different states with
different evidence.

---

## Code & protocol audit addendum

For smart-contract / codec / VM / consensus work, the web checklist is not
enough. Add:

- **Differential vs the reference.** Where a canonical implementation exists
  (the spec, a second version, mainnet vs local math), diff against it.
- **Footgun sweep.** Unchecked arithmetic, lossy casts, `serde` defaults,
  ignored unknown fields, off-by-one bounds, panic-on-external-input,
  signature/nonce replay, cross-space/cross-chain replay.
- **Blindspot measurement.** Enumerate what you did *not* cover and how that
  bounds the verdict. "I read the validator" ≠ "I tested the validator."
- **Economic & ops pass.** Oracle staleness, MEV/ordering, governance/upgrade
  authority, key management, bridge finality depth — the bugs that are not code
  defects but are still critical.

---

## The 30-second gate (run before any FINDING)

1. What exactly is claimed? (one sentence)
2. Is it in scope, and does the program pay for this class?
3. What artifact proves it — and did **I** rerun it?
4. Did I try to kill it, and what answered the counter-case?
5. What does the victim lose (not what does the attacker gain)?
6. Bounty-eligible severity + technical severity, both stated?

Any blank line = next action, not a reason to stop.

Next: [[Triage]] → [[Report Writing]]