# Merge contract

Several policies can apply to one container. Every section compiler merges them
with the same rule, and `vectors.yaml` holds the shared test vectors. A section
compiler that merges policies runs the vectors in its tests (the privilege
compiler: `enforce_privilege/policy/contract_test.go`).
The exec section merges in the IG fork's exec evaluator, not here. That
evaluator applies the same rules 4 and 5. The exec verdict decoder
(`pkg/sandboxpolicy/igbackend/fullverdict.go`) applies the same rules, so it
accepts and attributes the evaluator's result (since
kubescape/inspektor-gadget#57).

## Rule

1. Rules are the union of every policy's rules. Each rule keeps its own mode
   (else its policy's mode).
2. On one key the most limiting rule wins: deny (enforce) > deny (audit) >
   allow.
3. When no rule matches a key, the section default applies. The merged default
   is deny if any policy's default is deny, else allow. Its mode is the
   strictest mode of the policies whose default equals the merged default.
4. Only an enforce allow beats another policy's default deny. An audit allow
   only reports: on a key where no enforce rule allows, the default deny of
   each policy without a rule on that key still applies. So an enforce default
   deny still blocks, and an audit default deny stays a would-deny. The same
   rule holds in every section (exec, privilege, network, file).
5. An audit deny never weakens another policy's enforce default deny. When a
   key is denied by rules only in audit mode, the enforce default deny of each
   policy without a rule on that key still applies. So an audit deny rule
   never weakens another policy's enforce default deny. Within one policy a
   matching rule decides its key, so its own audit deny rule replaces its own
   enforce default deny there (rule 3). An allow beats another policy's
   default deny only as rule 4 allows.
6. Qualified keys (privilege: namespace flags) are judged per qualifier, with
   rules 1–5 for each qualifier.

## Where it differs from the CRD text

The CRD design says the section defaults apply only when no rule matches. Read
literally, a matching audit deny of one policy then hides another policy's
enforce default deny, and the merged result is audit only. Rule 5 differs: it
keeps the enforce default deny. The vector "an audit deny never weakens another
policy's enforce default deny" covers it. Rule 4 differs the same way for an audit allow; the
vector "an audit allow never lifts another policy's enforce default deny" covers it.

Rule 5 is kept: it is fail-safe, because an audit deny rule never weakens
another policy's enforce default deny. The CRD design document must state it
next to the section defaults. A change to it changes `vectors.yaml` and this
file in the same commit, so the sections cannot diverge silently.
