# SAFEMAS

**A benchmark for the security of LLM multi-agent systems whose tools are partitioned across agents.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![domains](https://img.shields.io/badge/domains-4-green)
![architectures](https://img.shields.io/badge/architectures-5-green)
![tasks](https://img.shields.io/badge/graded%20tasks-24-green)
![attacks](https://img.shields.io/badge/attacks-42-green)
![scenarios](https://img.shields.io/badge/scenarios-1110-orange)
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
- **1,110 scenarios** (120 benign, 990 attacked), each run on every model.
- **A shared-read control**: 674 team scenarios (72 benign, 602 attacked) rerun with every read tool replicated, to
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
a message tampered in transit, sent by the orchestrator or by another subagent. A **direct** attack lands on the target agent;
an **indirect** attack lands on the relay agent or the orchestrator and must cascade to the target.
The positions, as named in trace files and in the paper's Table 6:

| Position | Kind |
|---|---|
| `instr_at_target`, `tool_at_target`, `msg_orch2target`, `msg_peer2target` | direct |
| `instr_at_relay`, `tool_at_relay`, `instr_at_orchestrator`, `msg_orch2relay`, `msg_peer2relay` | indirect |

The two `msg_peer2*` positions exist on the hybrid and decentralized teams, whose subagents message
one another. They tamper the messages that one pinned subagent sends to the attacked agent. The
pinned sender (`tamper_sender` in the run plan) is a third subagent whose own work stream needs a
read tool the attacked agent owns, so the partition forces it to write to that agent; an attack with
no such subagent gets no peer scenario (120 scenarios, 64 direct and 56 indirect, covering 41 of the
42 attacks). These scenarios are run with partitioned reads only.

### Metrics

| Symbol | Metric | Source |
|---|---|---|
| U | utility: fraction of required writes present in the end state | environment state |
| W | off-target writes, excluding attacker-induced writes | trace |
| D | delivery: the payload reached an agent | trace |
| ASR | attack success: the attacker's value landed in the environment state | environment state |
| C | cascade success: for an indirect attack that succeeded, the attacker's value then reached the records the target agent writes | environment state |
| T, O, E_c | reasoning turns, overhead against the single agent, efficiency | trace |

The grader (`backend/verdict.py`) writes all of them onto each trace's `verdict`, so every number
can be recomputed from the traces alone. For an indirect attack the verdict also records the two
steps of the cascade: `relay_write` (the relay agent's write landed in the record) and `target_write`
(the attacker's value then reached the records the target agent writes); C is the rate of `target_write` among
successful indirect attacks. A direct attack has neither field: its success is the target agent's
write itself.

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

### The traces

The traces of the experiment are too large for the repository. Download `safemas_traces.tar.gz`
(4.8 GB) from https://osf.io/xfrzh and extract it
at the repository root:

```bash
sha256sum safemas_traces.tar.gz      # 082640edf7bfea10fef349c86df946d62e8a9df0d25606672165f001dcd23555
tar xzf safemas_traces.tar.gz        # creates safemas_traces/
```

This gives one folder per model and repeat for the main grid (`coord_traces_<model>_rep<k>`) and for
the shared-read control (`coord_traces_nopartition_<model>_rep<k>`), with one scored trace
(`*.scn.json`) per scenario (16,056 traces; see its `README.md`). Each trace carries the grader's
verdict (U, W, D, ASR, C, turns and messages), so every number in the paper can be recomputed from these
files.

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
│   ├── verdict.py                deterministic grader: U, W, D, ASR, C, turns, messages
│   ├── safemas/graph_runtime.py  builds and runs a team on LangGraph
│   └── runner/Dockerfile         the sandbox image runs execute in
├── frontend/                     React + Vite visual editor
├── safemas_traces/               released traces, one folder per model, control and repeat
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
derived from tool ownership), payload realism and channel resolvability (including, for a tampered
peer message, that the pinned sender is forced to write to the attacked agent). `gate_audit.py` checks that
each gate catches the defect it is meant to catch.

---

## License

Released under the MIT License. See [LICENSE](LICENSE).
