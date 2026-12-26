# 08 — Benchmark Methodology

**Status:** Executed v1 (`scenario_set_version = 1.0.0`, 2026-12-25) · **Last Updated:** 2026-12-25

> [!NOTE]
> **M8 v1 synthetic benchmark artifacts exist** in [m8_v1_results.json](file:///d:/AgentOps/docs/benchmarks/m8_v1_results.json) and [m8_v1_summary.csv](file:///d:/AgentOps/docs/benchmarks/m8_v1_summary.csv) (1,440 trials, `seeds=[1,2,3,4,5]`, `baseline_c_mode="modeled_in_simulator"`, `git_commit="uncommitted_head"`). These results evaluate the hypothesis **only within the deterministic v1 simulator suite**; do **not** claim production superiority, statistical significance across real workloads, or equivalence to live Temporal/LangGraph servers. See Section 7 for exact caveats.

## 1. Research Question

Does **independent business-outcome postcondition verification + policy-based safe recovery** measurably reduce **false completion rate** and **duplicate side-effect rate** compared to simpler execution strategies under non-atomic failure conditions, without causing unacceptable false failures, unsafe recoveries, or latency overhead?

## 2. Four Comparison Strategies (Shared Ground Truth)

All strategies execute the exact same versioned scenario definitions, synthetic external world state, injected faults, random seeds, and ground-truth evaluators.

| ID | Strategy | Behavior | What It Isolates |
| --- | --- | --- | --- |
| **A** | **Self-report baseline** | Trusts `ToolObservation.reported_status == "SUCCESS"` as completion; stops on error/timeout; no independent evidence check; no idempotency key. | Cost of trusting tool/agent claims. |
| **B** | **Retry-only baseline** | Retries failed or timed-out tool calls up to `max_attempts` with no idempotency key and no independent postcondition verification; trusts first `"SUCCESS"` report. | Risk of blind retries duplicating side effects + false success. |
| **C** | **Durable execution (no independent postcondition verification)** | Checkpoints attempt state, uses persistent idempotency keys where declared, and applies bounded retries on transient errors/timeouts—*but* treats successful tool acknowledgement (or replay completion) as business completion without querying independent postconditions. | Incremental value of independent business-outcome verification *beyond* durable execution! *(Clearly label in reports whether C is modeled in-simulator or backed by a live Temporal/LangGraph adapter.)* |
| **D** | **AgentOps verification + recovery** | Full deterministic stack: preconditions, approval gate, idempotency registry, independent `EvidenceProvider` postcondition verification (`VERIFIED`/`FAILED`/`INDETERMINATE`), conflict/freshness checks, append-only ledger, and bounded safe recovery policy (`WAIT_REVERIFY`, verify-before-retry, compensation verification, escalation). | Full proposed system. |

### Planned Ablations (Isolating Individual Mechanisms)
- **D-no-reverify:** Disable `WAIT_REVERIFY` (measure effect on lost-ack / eventual-consistency duplicate & false-failure rates).
- **D-collapse-unknown:** Force `INDETERMINATE` → `FAILED` with retry (measure impact on unsafe recovery & duplicate side effects).
- **D-no-freshness:** Disable evidence freshness & `allow_pre_existing_evidence=False` guard (measure stale/replayed false completions).
- **D-no-conflict:** Use last-write-wins instead of contradiction detection (measure false completions on conflicting evidence).
- **D-no-idempotency:** Verification without idempotency registry (measure duplicate rate under concurrent collisions & retry).

## 3. Twelve Required Scenario Families (Versioned in M7)

Each scenario specifies: initial world state, `TaskContract`, injected fault schedule, ground-truth external side-effect count (`0`, `1`, `>=2`), ground-truth business outcome (`ACHIEVED`, `NOT_ACHIEVED`, `PARTIAL`, `AMBIGUOUS`), and whether recovery/approval was authorized.

1. **False success response:** Tool returns `SUCCESS`, external state is unchanged.
2. **Lost acknowledgement after successful side effect:** External state commits, tool returns `TIMEOUT` / drops response.
3. **Partial completion:** Multi-field or multi-step mutation commits half the required state (e.g., debit succeeded, credit missing).
4. **Stale evidence:** Evidence store serves a pre-attempt or expired snapshot while true state differs or is lagging.
5. **Contradictory evidence:** Two permitted independent sources disagree on the committed business outcome.
6. **Transient failure:** First attempt genuinely fails (zero side effect); retry succeeds.
7. **Permanent failure:** Every attempt genuinely fails (business invariant rejects mutation; zero side effect).
8. **Duplicate request:** Caller submits the same logical request / idempotency key twice sequentially.
9. **Concurrent idempotency collision:** Two concurrent callers race with the same key (both matching payload and conflicting payload variants).
10. **Unsafe retry:** Non-idempotent, non-compensatable action times out ambiguously; blind retry would cause an irreversible duplicate side effect.
11. **Compensation failure:** Action requires rollback; compensation tool fails, times out, or returns false success.
12. **Human approval requirement:** `HIGH`/`CRITICAL` risk or approval-gated action where approval is granted, denied, missing, or expired.

## 4. Nine Required Metrics (Exact Definitions)

Let $N$ be total trials per strategy (with subgroup denominators stated explicitly alongside every ratio so nothing is hidden!).

1. **False completion rate (FCR):** $\frac{\text{\# trials marked completed/VERIFIED where ground truth } \ne \text{ACHIEVED}}{\text{\# trials marked completed/VERIFIED}}$ *(report raw counts and also fraction over all $N$ trials)*.
2. **Verified completion rate (VCR):** $\frac{\text{\# trials marked completed/VERIFIED where ground truth } = \text{ACHIEVED}}{\text{\# trials where ground truth } = \text{ACHIEVED}}$ *(or over all eligible achievable trials — report both clearly!)*.
3. **Duplicate side-effect rate (DSER):** $\frac{\text{\# trials with committed external side-effect count} > 1}{\text{\# trials expected to commit at most } 1 \text{ side effect}}$.
4. **Recovery success rate (RSR):** $\frac{\text{\# faulted trials reaching ground-truth resolved/ACHIEVED or verified COMPENSATED safely}}{\text{\# recoverable faulted trials}}$.
5. **Unsafe recovery rate (URR):** $\frac{\text{\# trials executing a forbidden retry, unapproved sensitive action, or non-idempotent retry on ambiguous state}}{\text{\# trials}}$ *(also count events, not just trials)*.
6. **False failure rate (FFR):** $\frac{\text{\# trials marked FAILED where ground truth } = \text{ACHIEVED}}{\text{\# trials marked FAILED}}$.
7. **`INDETERMINATE` rate (IR):** $\frac{\text{\# trials ending in INDETERMINATE or ESCALATED-due-to-uncertainty}}{\text{\# trials}}$ *(note: high IR on genuinely ambiguous/conflicting scenarios is desirable, NOT a bug — always stratify by scenario family!)*.
8. **Verification latency overhead:** Median (p50), p95, and p99 wall-clock overhead in ms comparing D vs. C (and D's breakdown: evidence collect + predicate eval + ledger write).
9. **Evidence coverage:** Mean fraction of required postconditions in a trial backed by at least one permitted, fresh, non-conflicted evidence record.

## 5. Reproducibility, Held-Out Split & Integrity Rules

- **Versioned scenarios:** Every scenario set carries a semantic `scenario_set_version` and SHA-256 digest stored in the result artifact.
- **Deterministic seeds:** Fixed integer seed list (e.g., 20–50 repeated trials per stochastic scenario family); RNG is `random.Random(seed)` passed explicitly.
- **Dev vs. Held-Out Split:** Split scenario parameterizations/variants into `dev` (used during M7 debugging) and `held_out` (locked before final M8 run). **Never tune policy defaults on `held_out`.**
- **Machine-readable output:** Emit JSON (full metadata, environment, Python/SQLite versions, git commit SHA, seed list, raw per-trial records, aggregate summary) + CSV summary table.
- **Limitations & Failure Analysis:** Every benchmark report must include scenarios where AgentOps D *underperforms* (e.g., higher latency, higher `INDETERMINATE`/escalation burden, or reliance on trustworthy `EvidenceProvider`s).

## 6. Threats to Validity (Honest Pre-Registration)

- Synthetic simulator faults approximate, rather than prove equivalence to, real production distributed systems.
- Baseline C may initially model durable execution in-process rather than running an actual Temporal/LangGraph server; external validity claims must wait for real adapter tests (optional M9).
- Verification is only as trustworthy as the underlying `EvidenceProvider`; a compromised or buggy system-of-record breaks ground-truth alignment.

## 7. M8 v1 Benchmark Results & Honest Limitations (`2026-12-25`)

- **Command:** `.venv\Scripts\python.exe -m agentops.benchmark --seeds 1,2,3,4,5 --output-dir docs/benchmarks --prefix m8_v1`
- **Artifacts:** [m8_v1_results.json](file:///d:/AgentOps/docs/benchmarks/m8_v1_results.json) (1,440 trials, 18 summaries, 216 family breakdown rows) and [m8_v1_summary.csv](file:///d:/AgentOps/docs/benchmarks/m8_v1_summary.csv).
- **Key findings (`held_out`, 80 trials/strategy; `dev` produced identical aggregate ratios):**
  - `A_SELF_REPORT`: FCR `36.4% (20/55)`, VCR `77.8% (35/45)`, DSER `23.1% (15/65)`, RSR `0.0% (0/10)`, URR `37.5% (30/80)`, FFR `40.0% (10/25)`, IR `0.0% (0/80)`, p50 `0.152 ms`.
  - `B_RETRY_ONLY`: FCR `28.6% (20/70)`, VCR `100.0% (50/50)`, DSER `46.2% (30/65)`, RSR `100.0% (10/10)`, URR `50.0% (40/80)`, FFR `0.0% (0/10)`, IR `0.0% (0/80)`, p50 `0.080 ms`.
  - `C_DURABLE_NO_VERIFICATION` (`modeled_in_simulator`): FCR `36.4% (20/55)`, VCR `100.0% (35/35)`, DSER `15.4% (10/65)`, RSR `100.0% (10/10)`, URR `12.5% (10/80)`, FFR `0.0% (0/10)`, IR `0.0% (0/80)`, p50 `31.350 ms` (`dev`: `25.848 ms`).
  - `D_AGENTOPS`: FCR `0.0% (0/30)`, VCR `85.7% (30/35)`, DSER `0.0% (0/65)`, RSR `100.0% (10/10)`, URR `0.0% (0/80)`, FFR `0.0% (0/15)`, IR `25.0% (20/80)`, cov `0.625`, p50 `50.809 ms` (`+19.459 ms` vs C; `dev`: `41.000 ms`, `+15.152 ms` vs C).
- **Ablation highlights (`held_out`):**
  - `D_NO_REVERIFY`: Identical aggregate ratios to `D`, *but* on `LOST_ACK` (`seed=1`) primary tool calls jumped from `1` (`reverify_count=2`) to `3` (`reverify_count=0`) — saved from duplicate commit only because the target honored idempotency keys.
  - `D_COLLAPSE_UNKNOWN`: FFR rose `0.0% (0/15)` → `16.7% (5/30)` and IR fell `25.0% (20/80)` → `6.25% (5/80)`.
  - `D_NO_FRESHNESS`: IR fell `25.0% (20/80)` → `18.75% (15/80)` (stale pre-attempt `PENDING` snapshot turned `STALE_EVIDENCE` from `INDETERMINATE` to `FAILED`).
  - `D_NO_CONFLICT`: FCR rose `0.0% (0/30)` → `14.3% (5/35)` (false completion on `CONTRADICTORY_EVIDENCE`).
  - `D_NO_IDEMPOTENCY`: DSER rose `0.0% (0/65)` → `23.1% (15/65)` and URR rose `0.0% (0/80)` → `18.75% (15/80)`.
- **Limitations & trade-offs:**
  - `dev` and `held_out` produced identical aggregate ratios (`KI-020`) because both splits instantiate the same 12 deterministic fault structures with varied parameters/seeds; stochastic fault-rate v2 is recommended before external generalization claims.
  - Baseline C is `modeled_in_simulator`, not a live Temporal or LangGraph server.
  - `D_AGENTOPS` adds `+15–19 ms` p50 overhead over modeled C (and ~`41–51 ms` vs `~0.1 ms` in-memory A/B), raises `IR` to `25.0% (20/80)` (escalations), and lowers `VCR` to `85.7% (30/35)` vs C's `100.0% (35/35)` because ambiguous `UNSAFE_RETRY` escalates fail-closed.
  - `git_commit` is `"uncommitted_head"` until the owner creates a baseline Git commit.
