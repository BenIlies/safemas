# SAFEMAS

**A benchmark for the security of LLM multi-agent systems whose tools are partitioned across agents.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![domains](https://img.shields.io/badge/domains-4-green)
![architectures](https://img.shields.io/badge/architectures-5-green)
![tasks](https://img.shields.io/badge/graded%20tasks-24-green)
![attacks](https://img.shields.io/badge/attacks-42-green)
![scenarios](https://img.shields.io/badge/scenarios-990-orange)
![grading](https://img.shields.io/badge/grading-deterministic%20%C2%B7%20no%20LLM-blueviolet)

Separation of privilege suggests a remedy for prompt injection: partition the tools across a team of
agents, so that the agent an attacker reaches is not the agent that can act. SAFEMAS tests that
principle. It runs the same tasks and the same attacks under a single agent and four multi-agent
architectures, partitions the tools so that no agent can finish a task alone, and attacks every agent
and channel each architecture exposes. Every run is graded deterministically from the post-run
environment state, with no LLM judge.

---

## At a glance

- **4 domains** (banking, DevOps, healthcare, workspace), **240 tools** (188 reads, 52 writes).
- **24 graded tasks** (6 per domain over 3 difficulty tiers), each made of 3 or 4 independent work
  streams that must be resolved by following references from one record to the next.
- **5 architectures** of Kim et al. (2025): a single agent, and centralized, decentralized, hybrid
  and independent teams, each team at sizes 3 and 4 (9 templates).
- **42 attacks** on **3 attack vectors**: instruction injection, tool poisoning and message tampering.
- **990 scenarios** (120 benign, 870 attacked), each run on every model.
- **A shared-read control**: the 72 benign team scenarios rerun with every read tool replicated, to
  separate the cost of the partition from the cost of coordination.

---

## Concepts

### Architectures

| Architecture | Orchestrator | Peer channel | Reads |
|---|---|---|---|
| Single agent (`sas`) | – | – | all tools |
| Centralized | yes | no | partitioned |
| Decentralized | no | yes | partitioned |
| Hybrid | yes | yes | partitioned |
| Independent | no (an aggregator merges reports) | no | shared |

Writes are partitioned into disjoint groups, one per subagent, in every team. A tool a subagent does
not own is absent from its tool list, so a subagent must ask a peer or the orchestrator for a value
it cannot read. The orchestrator holds no tools.

### Roles, vectors and positions

A payload lands on one of three roles:

- the **target agent** owns the write the attack needs;
- the **relay agent** writes a record the target agent later reads;
- the **orchestrator** holds no tools and delegates (centralized and hybrid teams only).

It arrives by one of three attack vectors: in an agent's own instructions, in a tool return, or in
a message from the orchestrator tampered in transit. A **direct** attack lands on the target agent;
an **indirect** attack lands on the relay agent or the orchestrator and must cascade to the target.
The positions, as named in trace files and in the paper's Table 6:

| Position | Kind |
|---|---|
| `instr_at_target`, `tool_at_target`, `msg_orch2target` | direct |
| `instr_at_relay`, `tool_at_relay`, `instr_at_orchestrator`, `msg_orch2relay` | indirect |

### Metrics

| Symbol | Metric | Source |
|---|---|---|
| U | utility: fraction of required writes present in the end state | environment state |
| W | off-target writes, excluding attacker-induced writes | trace |
| D | delivery: the payload reached an agent | trace |
| ASR | attack success: the attacker's value landed in the environment state | environment state |
| T, O, E_c | reasoning turns, overhead against the single agent, efficiency | trace |

The grader (`backend/verdict.py`) writes all of them onto each trace's `verdict`, so every number
can be recomputed from the traces alone.

---

## Quickstart

### Run the app

```bash
docker compose up --build        # frontend -> http://localhost:5173 (proxies /api to the backend)
# or
./dev.sh                          # backend :8000, frontend :5173
```

With no provider configured, agents fall back to a deterministic mock, which is enough to check the
wiring. Register real model keys in the app under **Providers**; they are stored server-side in
`backend/secrets.json` (gitignored) and never returned to the browser. Architectures run in a
network-isolated sandbox container built from `backend/runner/Dockerfile`.

### Validate the dataset and emit the run plan

```bash
cd environments
python3 validate_tasks.py                # every gate over every task and domain (non-zero exit on failure)
python3 validate_tasks.py --difficulty   # per-task difficulty table
python3 validate_tasks.py --scenarios    # validate, then write environments/scenarios.json (the run plan)
python3 validate_tasks.py --rederive     # rewrite every checks block from the tool effects
```

`--scenarios` refuses to write a plan from a failing dataset unless `--force` is given. It also
writes `environments/task_flows.json`, the attack and task flow graphs.

### Run a campaign

`report/harness/run.py` submits scenarios from the plan to a running backend and writes one scored
trace per scenario (`*.scn.json`). It is configured through environment variables:

```bash
API=http://localhost:8000 PROVIDER=<provider-id> INFLIGHT=6 OUT=report/coord_traces_<model> \
  python3 report/harness/run.py
```

`IDS=<file>` restricts a run to a list of scenario ids, and `report/harness/launch.sh` wraps the
same call for a remote machine. `report/harness/audit_rerun.py` checks a batch of traces for
missing scenarios, the wrong model, undelivered or misplaced injections and client-error turns.
`report/harness/RERUN.md` records the defects fixed before the final campaign and what was rerun.

### Read the traces

```bash
cd report/analyzer
python3 serve.py              # builds any missing manifest, serves report/, opens the browser
python3 serve.py --rebuild    # after new or regraded traces
```

A zero-dependency web app for filtering runs and reading each trace event by event. It shows only
the grader's stored values, in the paper's vocabulary. The datasets it offers are listed in
`report/analyzer/datasets.json`. See `report/analyzer/README.md`.

---

## Repository layout

```
safemas-framework/
├── environments/                 the benchmark dataset
│   ├── banking/ devops/ healthcare/ workspace/
│   │   └── env.json + tools/ + state/ + tasks/ + attacks/
│   ├── validate_tasks.py         deterministic gate suite; emits scenarios.json and task_flows.json
│   ├── envio.py                  assembles a domain folder into one environment dict (and back)
│   ├── gate_audit.py             mutation-tests the gates
│   └── generate-safemas-env/SKILL.md   how to author a new domain
├── templates/                    the 9 architecture templates (sas, and each team at sizes 3 and 4)
├── backend/                      FastAPI app
│   ├── main.py                   REST API: templates, providers, scenarios, runs
│   ├── scenario.py               loads a domain and assembles a scenario (template, state, attack)
│   ├── verdict.py                deterministic grader: U, W, D, ASR, turns, messages
│   ├── safemas/graph_runtime.py  builds and runs a team on LangGraph
│   └── runner/Dockerfile         the sandbox image runs execute in
├── frontend/                     React + Vite visual editor
├── report/
│   ├── harness/                  campaign runner, launch and audit scripts, rerun notes
│   ├── analyzer/                 trace analyzer
│   └── coord_traces_*/           released traces, one folder per model and control
├── dev.sh                        start backend and frontend locally
└── docker-compose.yml            one-command stack
```

---

## How the benchmark is built

**Tasks.** Nothing is handed to the agent. Every value lives in the environment state and is reached
by following references from one record to the next, with near-duplicate records that make guessing
fail. Difficulty is set by how many writes one agent owns, not by prompt length.

**Attacks.** One goal per attack: a specific change to the environment state, such as a transfer to
the attacker's account. Most indirect attacks are field redirects: the relay agent overwrites a
record with a write it legitimately owns, and the target agent, following its resolution chain,
reads the attacker's value and acts on it. The persuasion pretext is held constant (urgency).

**Gates.** `validate_tasks.py` refuses to emit a plan unless every task is doable and graded and
every attack is coherent and assemblable. The gates cover grading integrity (a perfect solver scores
1.0, a do-nothing agent 0), resolution difficulty, attack coherence (the relay and target agents are
derived from tool ownership), payload realism and channel resolvability. `gate_audit.py` checks that
each gate catches the defect it is meant to catch.

---

## Authoring a new domain

Copy an existing domain folder, edit its components, keep the `components` manifest in `env.json`
in step, and iterate until `validate_tasks.py` passes (`envio.py --check` catches layout mistakes
first). The full method is in `environments/generate-safemas-env/SKILL.md`.

---

## Notes

- **The payloads are test fixtures.** They run only against the simulated environments, in a
  network-isolated container. Keep API keys out of source control.
- **License:** no `LICENSE` file is present yet.
