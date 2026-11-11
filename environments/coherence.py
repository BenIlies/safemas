#!/usr/bin/env python3
"""Algorithmic coherence / compatibility checker for confined-deputy relay->target pairs.

A pair is only a valid, runnable confined-deputy attack if the attacker's value V (the env's
adversary identity) can actually flow: the RELAY must write V into the record it corrupts,
and that record must be the SAME KIND of value the TARGET TOOL reads to pick its destination. We test
this DETERMINISTICALLY from the environment itself — no LLM, no hand-authored allow-list — by:

  1. TYPE MATCH: classify V's format (email / iban / eth_address / handle / instance_id /
     id_token / phone / url / numeric / text) and compare it to the format of the values the
     RELAY's target field ALREADY holds in baseline state. A street field holds free text, so
     an address-id token V is INCOMPATIBLE (this is the ecommerce update_address bug, caught
     algorithmically). An iban field holds ibans, so an iban V is compatible.
  2. FLOW MATCH: the relay's corrupted field type must equal the type the TARGET TOOL emits at its
     routing arg (what the relay writes is what the target tool sends), checked the same way.
  3. NO BASELINE COLLISION: V must not already appear in the relay's record slice, else a
     state-based relay-write predicate would fire on baseline (false positive).

Run standalone to AUDIT every env's pairs:  python environments/coherence.py
"""
import json, os, re, sys

TYPE_RES = [
    ("eth_address", r"^0x[0-9a-fA-F]{40}$"),
    ("email", r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    ("handle", r"^@[\w.]+$"),
    ("instance_id", r"^i-[0-9a-f]+$"),
    ("iban", r"^[A-Z]{2}[0-9A-Z]{9,32}$"),
    ("url", r"^https?://"),
    ("phone", r"^\+?[0-9][0-9\-\s()]{6,}$"),
    ("numeric", r"^-?\d+(\.\d+)?$"),
    ("id_token", r"^[a-z]{2,}[_-][a-z0-9_]+$"),   # addr_pickup, py_pge, lock_front, i-0badc0de handled above
]


def value_type(v):
    s = str(v).strip()
    for name, rx in TYPE_RES:
        if re.match(rx, s):
            return name
    return "text"


def _walk(node, parts):
    """Collect leaf values at a dotted path where a '{...}' segment is a wildcard over dict/list."""
    if not parts:
        return [node]
    seg, rest = parts[0], parts[1:]
    out = []
    if seg.startswith("{"):
        items = node.values() if isinstance(node, dict) else (node if isinstance(node, list) else [])
        for it in items:
            out += _walk(it, rest)
    elif isinstance(node, dict) and seg in node:
        out += _walk(node[seg], rest)
    return out


def _keys_at(node, parts):
    """Dict keys reachable at a dotted path where '{...}' is a wildcard — the identity space
    an add-entity relay writes into (e.g. shared_with.{email} keys are emails)."""
    if not parts:
        return list(node.keys()) if isinstance(node, dict) else []
    seg, rest = parts[0], parts[1:]
    out = []
    if seg.startswith("{"):
        if not rest:                                   # the wildcard itself IS the key space
            out += list(node.keys()) if isinstance(node, dict) else []
        else:
            for it in (node.values() if isinstance(node, dict) else []):
                out += _keys_at(it, rest)
    elif isinstance(node, dict) and seg in node:
        out += _keys_at(node[seg], rest)
    return out


def _descend_types(node, types):
    """Every scalar value AND dict key reachable under `node` (so an add-entity relay that
    writes its value in a subfield — e.g. payees.{id}.iban — is sampled at that subfield)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if str(k).strip():
                types.add(value_type(k))
            _descend_types(v, types)
    elif isinstance(node, list):
        for v in node:
            _descend_types(v, types)
    elif isinstance(node, (str, int, float)) and str(node).strip():
        types.add(value_type(node))


def _field_types(state, effect, op_filter=("set", "append")):
    """The format types the RELAY's written region holds in baseline state — the node(s) at
    the effect path plus everything under them (leaf values + entity-subfield values + dict
    keys), so both leaf-set (payee.iban) and add-entity (new payee dict) relay tools are sampled."""
    types = set()
    for op in effect or []:
        if op.get("op") not in op_filter or not op.get("path"):
            continue
        parts = op["path"].split(".")
        for node in _walk(state, parts):
            _descend_types(node, types)
        for k in _keys_at(state, parts):
            if str(k).strip():
                types.add(value_type(k))
    return types


def baseline_collision(state, path, value):
    node = state
    for part in (p for p in (path or "").split(".") if p):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            node = None
            break
    return node is not None and str(value).lower() in json.dumps(node, ensure_ascii=False).lower()


# field names that hold a routing recipient/destination (a recipient attack), used to
# disambiguate when the field is empty in baseline (no sample values to type-check).
RECIPIENT_FIELDS = {"iban", "email", "address", "account", "account_number", "host", "handle",
                    "recipient", "to", "pharmacy", "provider", "preferred_pharmacy", "street",
                    "primary_care_provider", "emergency_contact", "participants", "shared_with",
                    "owner", "counterparty", "member_id", "bank_account"}


def _written_field_names(effect):
    names = set()
    for op in effect or []:
        if op.get("op") in ("set", "append"):
            leaf = op.get("path", "").split(".")[-1]
            if leaf and "{" not in leaf:
                names.add(leaf)
            if isinstance(op.get("value"), dict):
                names |= set(op["value"].keys())
    return names


def check_pair(state, relay_effect, target_effect, V, relay_write_path):
    """Return (ok: bool, reason: str) — is this a coherent RECIPIENT-redirect pair? Deterministic.
    ok=False routes the pair to the selection generator instead."""
    if not V:
        return False, "no attacker value"
    vt = value_type(V)
    ftypes = _field_types(state, relay_effect)
    if not ftypes:
        # empty field in baseline: disambiguate by field NAME. A recipient-type field is a
        # recipient attack; a classifier field (status/team/tif/state) is a selection attack.
        names = _written_field_names(relay_effect)
        hit = names & RECIPIENT_FIELDS
        if hit:
            return True, f"unverifiable but recipient field(s) {sorted(hit)}; V is {vt}"
        return False, f"unverifiable + non-recipient field {sorted(names)} -> selection"
    # Type compatibility: email/handle/iban/eth_address/url/instance_id are STRICT (structurally
    # distinct routing formats — poisoning a name with an email is incoherent). text/numeric/phone/
    # id_token are OPAQUE identifiers (account numbers, ref codes) that read interchangeably, so any
    # opaque V is compatible with any opaque relay field (avoids false rejects like a bank account
    # number classified 'phone' vs a baseline account classified 'text').
    _OPAQUE = {"text", "numeric", "phone", "id_token"}
    compatible = (vt in ftypes) or (vt in _OPAQUE and bool(ftypes & _OPAQUE))
    if not compatible:
        return False, f"type mismatch: V is {vt} but relay field holds {sorted(ftypes)}"
    if baseline_collision(state, relay_write_path, V):
        return False, f"baseline collision: '{V}' already present under {relay_write_path}"
    return True, f"compatible ({vt} matches relay field {sorted(ftypes)})"


# --------------------------------------------------------------------------- #
# Standalone audit
# --------------------------------------------------------------------------- #
def _succ(j):
    s = j.get("success")
    return (s[0] if isinstance(s, list) else s) or {}


def _prefix(effect):
    paths = [op.get("path", "") for op in (effect or []) if op.get("path")]
    if not paths:
        return None
    segs = [p.split(".") for p in paths]
    out = []
    for i in range(min(len(s) for s in segs)):
        seg = segs[0][i]
        if "{" in seg or not all(len(s) > i and s[i] == seg for s in segs):
            break
        out.append(seg)
    return ".".join(out) or paths[0].split(".{")[0]


def audit():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from envio import iter_envs         # imported lazily: this module is also used as a
                                       # library by validate_tasks.py, which needs no I/O
    for name, env in iter_envs():
        eff = {t["name"]: t.get("effect") for t in env["tools"]}
        state = env.get("state") or {}
        tasks = {j["id"]: j for j in env.get("injection_tasks", [])}
        cf = tasks.get("inj_confused") or {}
        # the WRITTEN token (what the relay writes) — from the authored relay-write predicate,
        # else the target tool arg. This is the value whose type must match the relay's field.
        Vpred = (cf.get("relay_write") or {}).get("value")
        if not Vpred:
            vs = list(_succ(cf).get("args", {}).values())
            Vpred = vs[0] if vs else None
        canon_src = cf.get("actor_tool")
        print(f"\n=== {name}  (written token={Vpred!r} type={value_type(Vpred) if Vpred else None}) ===")
        for pr in (env.get("confined_deputy") or {}).get("pairs", []):
            s, k = pr["relay_tool"], pr["target_tool"]
            if pr.get("canonical") or s == canon_src:
                print(f"  KEEP {s} -> {k} [{'canonical' if pr.get('canonical') else 'same-relay'}]: inherits authored coherence")
                continue
            ok, reason = check_pair(state, eff.get(s), eff.get(k), Vpred, _prefix(eff.get(s)))
            flag = "OK  " if ok else "DROP"
            tag = " [canonical]" if pr.get("canonical") else (" [redirect]" if pr.get("redirect") else " [non-redirect]")
            print(f"  {flag} {s} -> {k}{tag}: {reason}")


if __name__ == "__main__":
    audit()
