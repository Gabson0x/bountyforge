# Mature Target Hunting

How to find the one real bug in an **audited, mature codebase** — the target
where coverage and fuzzing come back clean and the payout bar is High/Critical
only. This is the companion to [[Proof Discipline]]: that page decides whether a
result is *proof*; this page decides *what is worth testing at all* when the
low-hanging fruit has already been picked by five prior audits.

Proven the hard way on Babylon Genesis (v5): ~17M fuzz execs clean, 59 repos of
consensus/money paths mostly "no", and **one Critical** that came from the
techniques below — not from coverage, not from fuzzing.

See also: [[Methodology]], [[Proof Discipline]], [[Web3 Audit]],
[[Smart Contract Audit]], [[Vuln Classes]], [[A→B Chains]], [[Lead Ledger]],
`references/attack-vectors/external-pattern-sources.md`

---

## The doctrine: a rigorous "no" is a result

On a mature target, most hypotheses die. That is the *correct* outcome, not a
failure. Record them `DISPROVEN`/`UNPROVEN` and move on. **A padded or fabricated
finding is the only unforgivable failure** — it costs the credibility you need
for the one finding that is real. Every clean "no" you log honestly is what makes
the eventual Critical believable.

Corollary: do not inflate severity to reach a headline. Grade from *demonstrated*
impact only ([[Proof Discipline]] rule 9). On Babylon the reward-farming lead was
downgraded Medium→Low-Med after self-triage (unverified payout link); the DoS was
held at "High, credible Critical" — not stamped Critical — because the live-halt
step was not demonstrated offline. That restraint is why the Critical landed.

---

## Technique 1 — Import vuln *classes* before you read code

Blind reading of audited code finds little, because there are no obvious bugs
left. The wins live in the **gaps where a known class does not fit the target's
specific shape**. So load the shapes first.

1. Pull High/Critical findings for the target's stack from public audit corpora
   and writeups — see `references/attack-vectors/external-pattern-sources.md`.
2. Extract the *classes* (e.g. Cosmos `consensus_node.*`, `dos.unbounded_work`,
   "unbounded recursion + caller-controlled gas → consensus crash").
3. Map each class onto this codebase's shapes and hunt *those*.

Worked example: the corpus + one Hyperlane writeup ("a route back to itself +
unmetered dry-run gas → fatal Go stack overflow → consensus halt") pointed straight
at an EndBlocker that iterated an uncapped queue. Pure line-reading had missed it;
the imported class found it.

---

## Technique 2 — Atom-level consistency scoping (the core technique)

Enumerate every **math/compute atom** on the consensus- or money-critical path:
divisors, denominators, accumulators, ratios, caps, share↔asset conversions, fee
portions, reward weights. For *each* atom, run the four consistency questions:

| # | Question | Failure it catches | Babylon example |
|---|----------|--------------------|----------------|
| 1 | **Validation** — can it take a degenerate value? | divisor 0, cap 0, negative | `reward_interval % 0` (no zero-check) → EndBlock panic |
| 2 | **Equality invariant** — is `A == B` where it must be? | denominator ≠ the thing it assumes | "stake cap **==** reward denominator" (an uncapped shared variable) |
| 3 | **Complexity consistency** — does cost scale with input as it should? | O(n²) hiding in a "cheap" op | lifecycle list re-marshalled per update → quadratic EndBlock |
| 4 | **Bounds / overflow** — does it wrap at *realistic* input? | u64/u128 overflow, truncation | power-summation vs BTC supply (bounded → safe) |

This operationalizes [[Proof Discipline]] rule 6 (derive the invariant) into a
**scoping pass**: you do not wait for a hunch, you sweep every atom and ask the
four questions. An atom that fails one is a lead; an atom where `A == B` is *assumed*
but never *enforced* is the most common Critical shape (technique 2's equality row).

> ERC-4626 / staking-vault shortcut: the reward denominator, the stake cap, and
> `totalSupply` are frequently the *same* variable. Check whether it is bounded and
> attacker-movable. Unbounded denominator = dilution/inflation/theft vector.

---

## Technique 3 — Calibrate the fuzzing role

Fuzzing finds **parser / decoder / edge-input** crashes. It does **not** find
logic, accounting, or consensus bugs — those are *invariant* failures, not input
crashes. Babylon: ~17M fuzz execs, zero crashes, and the Critical was an accounting/
complexity bug fuzzing would never surface.

- **Fuzz** the codecs, decoders, signature/verification paths, untrusted-input parsers.
- **Invariant-test** the math: conservation (`assets == shares × price`),
  monotonicity (share price never decreases for a non-withdrawal), denominator
  consistency, cap enforcement. Property-based, not random-input.
- **Atom-scope** what neither fuzzing nor invariants reach (complexity, equality
  assumptions). That is where Technique 2 earns its keep.

---

## Technique 4 — Measure on a real harness; isolate the root cause

Two rules borrowed from [[Proof Discipline]] but decisive here:

- **No mocks for the verdict.** Meter the *real* component (gas, wall-time, state)
  on the real harness. A mocked number is an opinion. (Babylon: real EndBlocker +
  real msg server + gas meter → 88B gas at n=4,000, ~quadratic.)
- **Isolate to kill "it's an artifact."** When you see surprising scaling, pull the
  suspected component out and measure it directly against its input. (Babylon:
  isolated `RecordNewDelegationState`, showed gas-per-call grows 1,104× with list
  length → proved the quadratic was real, not a harness artifact.) This single
  diagnostic is what retires the false-positive objection a maintainer will raise.

---

## The mature-target loop (summary)

1. **Import** classes from corpora/writeups → map to this target's shapes.
2. **Atom-scope** consensus/money paths — the four consistency questions per atom.
3. For each candidate: **real-harness PoC + positive control**.
4. **Isolate** the root cause of anything surprising.
5. **Adversarial self-triage** ([[Proof Discipline]] rule 8) + **honest severity** (rule 9).
6. Log `PROVEN`/`DISPROVEN`/`UNPROVEN`. A rigorous "no" is a result.

Chaining still applies ([[A→B Chains]]): test whether two findings compose — but
only report a chain you can *demonstrate*. On Babylon the DoS and the reward-farm
were different chains/layers/roles with no shared primitive (and an anti-synergy:
a hub halt freezes the IBC reward path), so the honest verdict was "sum, not product"
— stated plainly instead of forced into a bigger number.

---

## When NOT to use this

Greenfield / unaudited targets: standard coverage + checklists
([[Methodology]], [[Web3 Audit]], [[Smart Contract Audit]]) are faster and the
low-hanging fruit is real. Mature-target hunting is for when the surface is picked
clean and only the gaps remain.

Next: `references/attack-vectors/external-pattern-sources.md` → [[Web3 Audit]]