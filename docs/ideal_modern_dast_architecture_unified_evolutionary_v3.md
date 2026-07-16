---
title: "Ideal Modern DAST Architecture"
subtitle: "Reviewed Production Architecture Specification - Unified Evolutionary State Reconstruction"
author: "Architecture Review and Rewrite"
date: "2026-07-16"
---

# Document status

**Status:** Reviewed architecture and production specification, unified evolutionary state-reconstruction revision  
**Architecture:** Implementation-neutral  
**Reference implementation:** Rust  
**Primary objective:** Define a modern DAST platform that models and tests web applications as partially observable, multi-actor, stateful systems rather than flat collections of URLs and parameters.

The terms **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative.

This document integrates the project’s current resource-aware IDOR/BOLA approach and the reviewed dependency-aware evolutionary web-application state-reconstruction subsystem: relational actor trials, scanner-created resources, exact identifier rebinding, stable resource fingerprints, side-effect verification, negative controls, clean repetition, cleanup, and evidence-linked proof chains. It deliberately removes Kotlin-, JVM-, jqwik-, ZAP-, and framework-specific requirements from the architectural core.

# 1. Review outcome

## 1.1 Blocking corrections

The original architecture had a strong direction but was not yet internally consistent enough to guide independent implementations. The following corrections are blocking:

| ID | Problem | Consequence | Correction |
|---|---|---|---|
| REV-01 | Implementation-specific property tooling appeared in the architecture | The design incorrectly depended on Kotlin/JVM and jqwik | Define a language-neutral invariant, generator, execution, oracle, and shrinking contract; treat Rust libraries as replaceable adapters |
| REV-02 | State identity included authentication, tenant, and visible actions | The same control state could not be compared across actors; state explosion and invalid merges were both possible | Separate actor-independent control state from actor/session/resource observation overlays |
| REV-03 | Discovery sources were described as a strict precedence list | Live traffic, specifications, JavaScript, browser observations, and errors can conflict or complement each other | Fuse evidence by provenance, confidence, freshness, and validation status rather than discarding lower-ranked sources |
| REV-04 | Discovery mutations could enter the baseline model without universal isolation | Scanner-created state could contaminate crawling, learned workflows, and later findings | Route every target interaction through a universal execution envelope with declared effects, leases, cleanup, and contamination checks |
| REV-05 | Reconnaissance, attacks, and validation could interleave without a revision boundary | A campaign could execute against a model that changed underneath it | Pin campaigns to immutable target and model revisions; use explicit discovery, campaign, validation, and model-update epochs |
| REV-06 | Observed behavior could become expected authorization or business policy | A stable vulnerability could be learned as intended behavior | Keep declared policy, standards-derived invariants, observed behavior, and hypotheses in separate authority classes |
| REV-07 | The operation model was mainly HTTP/REST-shaped despite broad protocol claims | WebSocket, event, gRPC, GraphQL subscription, browser-only, and asynchronous operations lacked complete semantics | Use protocol-neutral operation prototypes, invocations, messages, triggers, observations, and adapter capabilities |
| REV-08 | Protocol support was claimed without a capability contract | Reports could imply coverage that the runtime could not execute | Maintain a capability registry and report supported, degraded, policy-blocked, unavailable, and unassessed areas |
| REV-09 | A single score-based scheduler could starve cleanup, validation, and low-scoring discovery | Important work could remain indefinitely pending | Use weighted fair queues with aging, hard safety priorities, and queue-specific budgets; use scores only inside a queue |
| REV-10 | Resource identity was treated as obvious | ID reuse, composite keys, indirect references, and ownership transfer could corrupt BOLA tests and cleanup | Use versioned resource identity hypotheses with merge, split, lineage, confidence, and invalidation rules |
| REV-11 | Session continuity was underspecified | Delayed workflows and multi-role tests would fail after token rotation or reauthentication | Distinguish principals from session generations and permit verified principal-equivalent session rebinding |
| REV-12 | Target drift was not a first-class state | Replays, dependencies, and findings could silently refer to another deployment | Require a target revision fingerprint and invalidate affected plans when drift is detected |
| REV-13 | The evidence ledger and graph updates had no atomic construction rule | Partial projection could leave inconsistent states, resources, dependencies, and workflows | Append evidence first and commit related model projections as one versioned transaction or a declared partial state |
| REV-14 | Generic response differences could become findings | Soft errors, caches, unstable output, and target noise could create false positives | Require family-specific oracles, controls, clean repetition, side-effect verification, and failure-identity preservation |
| REV-15 | Browser escalation lacked complete restoration and replay semantics | Browser-discovered states could be impossible to revisit for attacks or validation | Store typed action traces, restoration recipes, session generation, required resources, waits, and replay confidence |
| REV-16 | The LLM boundary was described but not fully enforceable | Target content or model output could influence scope, policy, or execution indirectly | Permit only typed proposals; perform deterministic admission and selection; never grant target text instruction authority |
| REV-17 | Cleanup was an ending step rather than a durable obligation | Worker crashes and retries could leave residual state or reuse contaminated actors | Persist cleanup obligations, quarantine uncertain resources and sessions, and prioritize cleanup independently |
| REV-18 | Black-box completeness was implied by broad metrics | Users could confuse “not discovered” with “not present” | Report observed coverage, tested coverage, blocked coverage, gaps, and uncertainty; never claim complete black-box coverage |
| REV-19 | Randomized fair BFS was incorrectly made the crawler baseline | It contradicted the selected EvoCrawl-style evolutionary crawler and reduced evolutionary search to a late fallback | Make cooperative evolutionary state/sequence search the primary crawling algorithm; retain fair queues only for operational scheduling and surface collection |
| REV-20 | The proposed concrete state embedded principal, session, tenant, resource instances, and UI state into one identity | Actor comparisons would fragment into unrelated states and resource IDs would cause unbounded state growth | Keep actor-independent control state separate from actor/session overlays and bind concrete resources through execution contexts and recipes |
| REV-21 | “One unified model” could be read as one undifferentiated graph | Causal, dataflow, authorization, state, resource, and evidence relations have different semantics and invalidation rules | Use one versioned semantic model with synchronized typed projections and atomic cross-projection updates |
| REV-22 | Surface collection executed actions without explicit isolation or effect handling | Independent exploration could mutate shared target state and contaminate subsequent observations | Execute every action through an effect-declared capsule, restore the seed state before trials, and persist cleanup obligations |
| REV-23 | “Deterministic execution and fitness” overstated what black-box targets can guarantee | Asynchrony, external mutation, browser scheduling, and unstable responses make absolute determinism impossible | Require seeded, reproducible search decisions and evidence capture; measure target flakiness and promote only replay-stable states and dependencies |
| REV-24 | Reconstruction and security fuzzing were described as strictly sequential | Useful security experiments can reveal model gaps, while early aggressive mutation can destroy crawl reachability | Use pinned discovery and campaign epochs: valid-state reconstruction dominates early work, while bounded safe campaigns may feed controlled model-update candidates back into discovery |
| REV-25 | Dependency records mixed enabling causality, value flow, authorization relations, and temporal constraints | A UI reveal or observed denial could be misused as policy or a producer-consumer edge | Type dependencies explicitly and preserve descriptive versus normative authority; authorization policy remains separate |
| REV-26 | Browser-to-HTTP executor substitution was treated as generally interchangeable | Browser-only signing, anti-replay state, service-worker mediation, and client caches can invalidate direct replay | Promote substitution only after scoped equivalence validation and retain the browser path as a distinct recipe |
| REV-27 | Evolutionary crossover and quality diversity were named without operational contracts | Arbitrary splicing would create invalid workflows and “diversity” could become an implementation slogan | Define suffix requirements, compatibility checkpoints, replay-gated crossover, behavior descriptors, archive cells, and deterministic tie-breaking |
| REV-28 | Benchmark percentage gates were presented as universal architecture truths | Fixed thresholds may be invalid across applications and budgets | Treat numeric thresholds as preregistered research hypotheses; architecture conformance uses semantic gates and reports confidence intervals and paired results |

## 1.2 Important retained decisions

The rewrite preserves the strongest ideas from the original design:

- Native HTTP exploration is the default; a real browser is an expensive, targeted capability.
- Cooperative evolutionary crawling is the primary exploration algorithm.
- A low-cost surface collector and an evolutionary state/sequence search module run continuously and exchange newly discovered roots, actions, dependencies, and replayable workflows.
- The central asset is a shared, versioned application model used by discovery, attack planning, execution, validation, and reporting.
- Valid workflows and producer-consumer dependencies are learned before aggressive mutations are attempted.
- Authorization is tested relationally across actors, tenants, roles, resources, and lifecycle states.
- A status code alone is never an IDOR/BOLA oracle.
- Business logic is expressed as typed invariants and tested through generated, stateful scenarios.
- An LLM is an optional semantic assistant, not the crawler, fuzzer, policy engine, or finding oracle.

## 1.3 Post-rewrite consistency result

The corrected architecture has one owner for each material concern:

| Concern | Authoritative owner |
|---|---|
| Scope, safety, effects, budgets, and capability policy | Scan control plane |
| Target interaction and isolation | Universal execution service |
| Raw proof | Immutable evidence store |
| Operational application model | Versioned world-model store |
| Actor and session continuity | Actor/session registry |
| Discovery scheduling | Exploration scheduler |
| Security experiment planning | Campaign compiler/runtime |
| Finding decisions | Registered deterministic oracles and validator |
| Human/LLM-readable knowledge | Derived knowledge projection, never runtime truth |
| Implementation mapping | Rust reference profile, non-normative to architecture |

No mandatory architectural component depends on a particular programming language, test framework, browser library, proxy, database, or message bus.

# 2. Product definition

## 2.1 Mission

The scanner’s objective is not to send the largest number of payloads. It is to maximize the discovery and validation of security-relevant:

- control states;
- actor-visible capabilities;
- transitions;
- operations and message types;
- resource lifecycles;
- producer-consumer relationships;
- source-sink relationships;
- authorization boundaries;
- business invariants;
- asynchronous effects;
- protocol differentials;

under explicit limits for requests, browser time, wall-clock time, side effects, target load, identities, storage, and model inference.

A modern DAST platform MUST support applications composed from any practical combination of:

- server-rendered pages;
- SPAs and browser-only workflows;
- REST and REST-like HTTP APIs;
- GraphQL queries, mutations, and subscriptions;
- WebSocket and Server-Sent Events channels;
- gRPC, gRPC-Web, and protobuf-based APIs where an adapter is available;
- SOAP/XML services;
- asynchronous or event-driven operations described through metadata or observed traffic;
- multi-step and delayed workflows;
- multi-role and multi-tenant authorization models;
- stateful business processes.

## 2.2 Product invariant

The product MUST remain a **stateful application exploration and security-testing system**. It MUST NOT regress into either:

1. a URL crawler connected to independent payload plugins; or
2. an autonomous LLM agent that improvises network and browser actions.

## 2.3 Explicit non-goals

The architecture does not claim to:

- prove complete coverage of a black-box target;
- infer source-level code coverage without instrumentation;
- infer intended business policy solely from observed behavior;
- safely execute destructive, resource-exhausting, or externally visible tests without explicit authorization;
- replace source analysis, architecture review, or manual business-domain validation;
- require a specific proxy or scanner backend;
- require a specific property-testing library;
- execute arbitrary model-generated source code;
- automatically trust documentation, JavaScript comments, error text, or application content.

# 3. Architectural principles

## 3.1 Native HTTP first, browser when justified

The default executor is a fast native protocol client. Browser execution is used when at least one of the following is true:

- the state or action is generated only after JavaScript execution;
- the client owns essential state or routing;
- browser-generated tokens, signatures, cryptography, or attestation are required;
- a form has dynamic dependencies that direct request synthesis cannot satisfy;
- the security oracle is browser-side;
- the workflow is not replayable outside the browser;
- a WebSocket, service worker, frame, DOM, or postMessage interaction is essential.

The scheduler MUST account separately for request budget and browser-seconds budget.

## 3.2 State, not URL, is the exploration unit

A URL is an observation attribute, not a state identity. The same URL may correspond to different control states, and different URLs may represent the same control state.

The scanner models:

- actor-independent control state;
- actor/session observation overlays;
- selected resources and resource lifecycle;
- client state classes;
- workflow guards;
- latent-state alternatives where the current state is uncertain.

## 3.3 Valid-first, mutation-second

The scanner first learns successful operation shapes, dependencies, guards, and resource factories. Aggressive mutation then occurs around replayable valid sequences.

Malformed-input testing remains necessary, but it MUST NOT be the only or default strategy for deep APIs and workflows.

## 3.4 Deterministic core, optional semantic assistance

Every executable action is selected from a closed typed action or operation model. An LLM MAY propose:

- goals;
- candidate action choices;
- valid domain values;
- parameter-dependency hypotheses;
- operation semantics;
- workflow connections;
- invariant candidates;
- response classifications.

An LLM MUST NOT:

- expand scope;
- change safety policy;
- access raw credentials;
- directly send traffic;
- directly control a browser;
- compile or inject executable scanner code;
- mark a finding confirmed;
- promote an observed rule into expected policy.

## 3.5 Evidence before model, model before conclusion

Every material model fact and finding MUST reference evidence. Every evidence item records purpose, actor/session, target revision, time, protocol, request or action, result, and sensitivity.

The knowledge projection and model summaries are derived views. They are not substitutes for raw evidence.

## 3.6 Cooperative evolutionary crawling is the primary algorithm

The crawler uses an EvoCrawl-style cooperative architecture as its exploration baseline.

- The **Surface Collection Module** rapidly executes immediately available navigation, forms, protocol operations, and simple events to enumerate candidate roots, actions, and dependencies.
- The **Evolutionary State Search Module** continuously evolves ordered, typed action sequences from replayable restoration points to reach states that require non-obvious ordering, values, or interaction combinations.
- New roots and actions discovered by either module are fed back to both modules.
- Fair queues are used only to schedule work and protect cleanup, validation, and budgets; queue fairness is not the crawling algorithm.

Evolutionary search is not delayed until a breadth queue plateaus. It begins as soon as a root has enough executable actions to form a population and continues under explicit per-root and global budgets.

## 3.7 Unknown is a valid result

The scanner MUST represent uncertainty explicitly. Unsupported, not reached, inconclusive, contaminated, and policy-blocked are not equivalent to safe or not applicable.

# 4. System context

```text
+--------------------------------------------------------------------------------+
| OPERATOR / CI / API                                                            |
| target, scope, actors, credentials adapters, policy, effects, budgets, plugins |
+----------------------------------------+---------------------------------------+
                                         |
                                         v
+--------------------------------------------------------------------------------+
| SCAN CONTROL PLANE                                                             |
| Lifecycle | Policy | Capability Registry | Target Revision | Scheduler         |
| Actor/Session Registry | Budget Manager | Snapshot Manager | Gap Manager       |
+---------------------------+-------------------------+--------------------------+
                            |                         |
                            v                         v
+--------------------------------------+   +-------------------------------------+
| UNIVERSAL EXECUTION SERVICE          |   | INTELLIGENCE AND MODELING          |
| Native HTTP | Browser | Raw Transport|   | Recon | API Recovery | JS Analysis |
| Protocol Adapters | OAST | Waits     |   | State Builder | Resource/Dependency|
| Leases | Isolation | Cleanup         |   | Workflow/Authorization Models     |
+----------------------+---------------+   +------------------+------------------+
                       |                                      |
                       +-------------------+------------------+
                                           v
+--------------------------------------------------------------------------------+
| VERSIONED DATA PLANE                                                           |
| Evidence Store | Event Log | World Model | Execution State | Knowledge View    |
+----------------------------------------+---------------------------------------+
                                         |
                                         v
+--------------------------------------------------------------------------------+
| SECURITY EXPERIMENT PLANE                                                      |
| Campaign Compiler | Mutation Engines | Invariant Engine | AuthZ/BOLA Engine    |
| Source-Sink Chains | Oracles | Validation | Minimization | Finding Lifecycle   |
+--------------------------------------------------------------------------------+
```

## 4.1 Deployment model

The preferred initial deployment is a modular system with a Rust control/runtime core and isolated worker processes for browsers and other unstable or high-risk integrations. It MAY run on one host. A distributed control plane is not required for architectural correctness.

Process isolation is recommended for:

- browser engines;
- protocol decoders handling untrusted formats;
- optional model runtimes;
- instrumented fuzzing adapters;
- third-party scanner or proxy integrations.

# 5. Sources of truth and trust boundaries

## 5.1 Sources of truth

| Data | Source of truth |
|---|---|
| Scope and allowed behavior | Signed or otherwise authenticated scan manifest and operator policy |
| Raw requests, responses, actions, frames, callbacks, and screenshots | Immutable evidence store |
| Operational application state | Versioned world-model projection built from admitted evidence |
| In-flight execution, leases, and cleanup obligations | Durable execution-state store |
| Actor identity and session generation | Actor/session registry |
| Expected authorization and business behavior | Declared policy or explicitly approved invariant registry |
| Findings | Validator output tied to evidence, controls, repetitions, and target/model revisions |
| Human- and model-readable application knowledge | Derived knowledge projection |

## 5.2 Trust classes

Evidence and claims MUST retain at least the following independent facets:

- **provenance:** operator, observed traffic, browser, specification, JavaScript, documentation, error, model, analyst;
- **authority:** normative, descriptive, hypothesis, untrusted content;
- **validation:** raw, correlated, replayed, controlled, repeated, contradicted;
- **freshness:** target revision and observation time;
- **sensitivity:** public, internal, credential-bearing, personal, secret;
- **scope status:** in scope, redirected out of scope, callback-approved, blocked.

A repeated observation increases descriptive confidence. It does not increase normative authority.

## 5.3 Principal trust boundaries

- Operator policy versus target-derived content
- Control plane versus executors
- Executors versus target
- Actor/session isolation versus shared server state
- Baseline discovery versus security experiments
- Model proposals versus admitted graph facts
- Raw evidence versus redacted reporting and model context
- Local core versus third-party plugins

# 6. Core domain model

## 6.1 Target revision

Every execution and model revision is pinned to a `TargetRevision`.

```text
TargetRevision {
    revision_id
    manifest_revision
    deployment_fingerprint
    protocol_fingerprints
    schema_fingerprints
    selected static_asset_fingerprints
    first_seen
    last_confirmed
}
```

The fingerprint MAY combine application-provided build identifiers, headers, stable assets, API schemas, selected response hashes, and operator-supplied deployment IDs. A changed fingerprint creates a new revision or a drift investigation; it MUST NOT silently reuse old plans.

## 6.2 Actor, principal, and session

```text
Principal {
    principal_id
    actor_profile
    role_attributes
    tenant_attributes
    declared_relations
}

SessionGeneration {
    session_id
    principal_id
    generation
    authentication_method
    created_at
    expires_at
    credential_adapter_ref
    validation_evidence
}
```

A principal is the logical actor. A session generation is a concrete authenticated runtime. Delayed workflows MAY rebind to a newer session only after proving principal equivalence and revalidating required privileges and tenant context.

## 6.3 Control state and actor overlay

### Control state

A control state represents actor-independent workflow location and relevant latent server/client predicates.

```text
ControlState {
    state_id
    target_revision
    route_or_location_class
    workflow_phase
    resource_lifecycle_classes
    stable_dom_or_response_structure
    stable_client_state_class
    latent_predicate_set
    restoration_recipe_refs
    confidence
}
```

### Actor overlay

```text
ActorStateOverlay {
    state_id
    principal_id
    session_generation
    tenant_relation
    resource_relations
    visible_actions
    visible_fields
    available_operations
    actor_specific_markers
    observation_evidence
}
```

Actor-visible differences do not automatically split control state. A split occurs only when controlled replays demonstrate different workflow-control predicates, hidden state, transition behavior, or resource lifecycle.

## 6.4 Belief state

When observations do not identify one control state, the scanner stores a set of possible states rather than an invented probability distribution.

```text
BeliefState {
    alternatives[]
    discriminating_actions[]
    unresolved_features[]
}
```

Planning may select a safe discriminating action. Destructive or costly actions MUST NOT be used solely to resolve a belief state unless policy permits it.

## 6.5 Unified action prototype, occurrence, and executable gene

All executable application behavior uses one action vocabulary while preserving the distinction between a reusable action definition, an observed occurrence, and one concrete execution in an evolved workflow.

```text
ActionPrototype {
    action_type
    semantic_target
    protocol_capability
    parameter_schema
    declared_constraints
    expected_effect_class
    supported_executors[]
}

ActionOccurrence {
    occurrence_id
    prototype_ref
    source_control_state
    actor_overlay
    concrete_locator_or_operation
    discovery_sources[]
    bound_or_observed_values
    required_resources
    learned_preconditions
    observed_effects
    invalidations
    confidence
    replay_recipe
    evidence_refs
}

ActionGene {
    occurrence_or_prototype_ref
    executor_choice
    principal_binding_policy
    value_binding_policy
    expected_preconditions
    completion_signal
    effect_budget
}
```

Required action classes include:

- navigation and browser history;
- browser events and DOM interactions;
- form fill, submit, and approved fixture upload;
- HTTP and GraphQL operations;
- WebSocket or event-channel messages;
- waits and asynchronous observations;
- browser-state operations where policy permits them;
- actor/session switching through the actor registry;
- restoration and synchronization steps.

A locator is not the identity of an action. Locators may use stable element IDs, accessibility roles and names, form semantics, DOM paths, route-relative structure, or framework-specific handles. An occurrence may carry several locators with confidence and fallback order.

## 6.6 Protocol-neutral operation prototype and invocation

The operation abstraction MUST support request-response, streaming, subscription, asynchronous, and browser-only channels.

```text
OperationPrototype {
    operation_id
    protocol_family
    service_or_channel
    selector
    input_message_schema
    output_message_schemas
    authentication_requirements
    declared_or_inferred_effects
    resource_semantics
    producer_bindings
    consumer_bindings
    protocol_extensions
}

Invocation {
    operation_ref
    actor_session
    concrete_endpoint_or_channel
    bound_input
    correlation
    trigger
    observations
    side_effects
    evidence_refs
}
```

An operation discovered through browser traffic and an equivalent direct-protocol operation may reference the same prototype, but their invocation paths remain distinct until scoped equivalence is confirmed.

## 6.7 Resource identity, lineage, and bindings

A resource is not identified only by one string or integer. The scanner maintains versioned hypotheses.

```text
ResourceIdentityHypothesis {
    hypothesis_id
    resource_type
    identifier_set
    composite_keys
    indirect_references
    creator_principal
    tenant
    lineage
    current_version
    lifecycle_state
    confidence
    supporting_evidence
    conflicting_evidence
}

ResourceBinding {
    symbol
    resource_hypothesis_ref
    concrete_identifier_locations[]
    relation_to_principal
    target_revision
    freshness
}
```

Required lifecycle operations:

- create a hypothesis;
- add an alias or identifier;
- merge hypotheses after controlled evidence;
- split a hypothesis after contradiction;
- record ownership or tenant transfer;
- record version and lifecycle transition;
- expire or invalidate on target drift or ID reuse;
- preserve lineage for cleanup and proof.

Concrete resource instances are bindings in an execution context or recipe. They do not become part of actor-independent control-state identity.

## 6.8 Typed dependency hypergraph

Dependencies span browser, DOM, protocol, resource, actor, and workflow concerns. One dependency may require several prerequisites, so the model is a typed directed hypergraph rather than a simple edge list.

```text
DependencyHyperedge {
    dependency_id
    dependency_type
    prerequisites[]
    dependent_action_or_transition
    produced_or_required_symbol
    transformation
    scope
    authority
    confidence
    validation_state
    observation_count
    evidence_refs
}
```

`dependency_type` includes:

- DOM visibility or enablement;
- event order and navigation;
- browser storage and client context;
- token freshness or provenance;
- producer-consumer value flow;
- resource existence and lifecycle;
- server workflow predicate;
- role, ownership, tenant, or delegation relation;
- client/server synchronization;
- invalidation;
- temporal condition;
- concurrency constraint.

`scope` may be global, route, control state, actor overlay, session generation, resource type, resource instance, or target revision.

A static similarity, schema relation, JavaScript inference, or model proposal creates a candidate dependency. A dependency becomes confirmed only after replay or a controlled discriminator. A descriptive role or ownership dependency MUST NOT become expected authorization policy merely because it was observed.

## 6.9 Baseline and experiment overlays

The model separates:

- **baseline:** admitted descriptive application observations;
- **experiment overlay:** scanner-induced mutations and security trials;
- **expected policy:** operator- or authority-approved behavior;
- **hypotheses:** unvalidated semantic or security claims.

An experiment result enters the baseline only through an explicit promotion workflow that proves the observation is benign, reproducible, and not caused by residual scanner state.

# 7. Universal execution service

## 7.1 Architectural role

No crawler, protocol adapter, LLM helper, attack engine, validator, or cleanup worker may interact with the target directly. All target interactions pass through one policy-enforcing execution service.

## 7.2 Execution envelope

```text
ExecutionEnvelope {
    execution_id
    purpose
    target_revision
    model_snapshot
    capability_requirements
    actor_bindings
    resource_namespace
    read_set
    write_set
    global_locks
    expected_effects
    allowed_effects
    request_budget
    browser_budget
    time_budget
    retry_policy
    wait_policy
    cleanup_obligations
    evidence_policy
    correlation_context
}
```

`purpose` is one of:

- passive observation;
- baseline discovery;
- dependency validation;
- security experiment;
- finding validation;
- minimization;
- cleanup;
- target-revision check.

## 7.3 Execution capsule

The runtime compiles an envelope into an execution capsule containing acquired actor, tenant, resource, browser, and global leases. A capsule is the unit of isolation, not a thread or request.

A BOLA trial intentionally shares one scanner-owned resource among several actors inside one capsule. No other experiment may mutate that resource until the capsule completes or is quarantined.

## 7.4 Execution lifecycle

```text
PLANNED
 -> ADMITTED
 -> LEASES_ACQUIRED
 -> EXECUTING
 -> WAITING_OR_OBSERVING
 -> VERIFYING
 -> CLEANING
 -> COMPLETED

Any active state may transition to:
 -> POLICY_BLOCKED
 -> TARGET_DRIFT
 -> UNKNOWN_OUTCOME
 -> CONTAMINATED
 -> CANCELLED
 -> FAILED
 -> CLEANUP_INCOMPLETE
```

An unknown mutating outcome MUST quarantine affected actors and resources until reconciliation.

## 7.5 Retry semantics

Retries are classified:

- safe read retry;
- idempotency-key retry;
- replay from restored state;
- principal-equivalent session retry;
- forbidden automatic retry after unknown mutation outcome.

The execution service MUST record which retry class was used. It MUST NOT repeat a non-idempotent action merely because a transport timeout occurred.

## 7.6 Cleanup semantics

Cleanup is a durable obligation with its own retries, evidence, deadlines, and escalation. Cleanup priority is higher than ordinary discovery and campaign work.

If cleanup cannot be proven:

- the resource is marked residual;
- affected actors and namespaces are quarantined where necessary;
- dependent results are marked contaminated or cleanup-incomplete;
- the report exposes the residual state.

# 8. Unified evolutionary web-application reconstruction

## 8.1 Architectural objective

The crawler reconstructs the executable behavior of the whole web application as synchronized projections of one versioned semantic model:

- action catalog;
- concrete navigation and observation graph;
- control-state and actor-overlay model;
- typed dependency hypergraph;
- resource and lineage graph;
- workflow and restoration-recipe graph;
- protocol operation graph;
- authorization and invariant projections;
- evidence and coverage projections.

Pages, DOM events, forms, browser navigation, APIs, storage, resources, roles, and server workflows are not separate scanners. They are distinct transition surfaces correlated through action observations and evidence.

Example:

```text
navigate /projects
-> click "New project"
-> modal becomes visible
-> fill name
-> submit form
-> POST /api/projects
-> Project resource created
-> client route changes to /projects/{id}
-> "Create task" action becomes available
```

The chain is one mixed-executor workflow with several typed observations.

## 8.2 Continuous discovery sources

Reconnaissance runs before, during, and after evolutionary execution. Sources include:

- HTML links, forms, inputs, frames, redirects, and validation metadata;
- DOM structure, accessibility information, visible actions, dynamic forms, and shadow DOM where accessible;
- runtime event observations and optional framework instrumentation;
- static JavaScript, source maps, routes, API clients, GraphQL documents, storage keys, validators, serializers, signatures, and feature flags;
- browser network traffic, cookies, storage changes, redirects, GraphQL variables, WebSocket frames, and service-worker mediation;
- OpenAPI, Arazzo or equivalent workflow descriptions, GraphQL schema and documents, AsyncAPI, gRPC reflection, protobuf descriptors, WSDL, and other protocol metadata;
- errors, OPTIONS, content negotiation, route patterns, and bounded route or operation probes;
- known actor sessions, operator-provided workflows, and approved policy.

Discovery capabilities are reported through the capability registry. For example, generic browser execution can observe many events but cannot guarantee complete static recovery of all framework event listeners.

## 8.3 Cooperative crawler topology

The primary crawler is cooperative and evolutionary:

1. **Surface Collection Module** performs cheap low-combination discovery and supplies executable roots, actions, values, and dependency candidates.
2. **Evolutionary State Exploration Module** continuously evolves mixed action sequences over replayable roots.
3. **Runtime Observer** correlates browser, network, storage, resource, and state effects from every action occurrence.
4. **World Model Builder** admits evidence atomically and refreshes affected frontiers and populations.
5. **State Recipe Archive** retains multiple replayable ways to construct useful states.

Evolutionary search starts as soon as a root has enough actions to create a useful population. It does not wait for a breadth queue to plateau. Surface collection and evolution continuously feed one another.

## 8.4 Surface seed

```text
SurfaceSeed {
    seed_id
    target_revision
    root_control_state_or_entry
    principal_binding
    session_generation
    browser_profile_ref
    setup_recipe_ref
    source
    declared_effects
    restoration_policy
}
```

`source` may be initial entry, link, event, traffic, JavaScript, contract, route probe, campaign feedback, or evolutionary discovery.

A seed may contain a short setup recipe. The setup is replayed through the universal execution service; raw session or browser state is never copied without validation.

## 8.5 Effect-aware Surface Collection Module

For each admitted seed, the module:

1. acquires an isolated execution capsule;
2. restores the seed state and verifies postconditions;
3. collects current route, structure, actor overlay, visible actions, forms, operations, and client-state classes;
4. tries each safe immediately available action from a restored seed state;
5. captures DOM, route, storage, cookie, protocol, resource, and asynchronous effects;
6. attempts easy forms using schema-valid baseline values;
7. records successes, failures, blocked transitions, and missing prerequisites;
8. creates new seeds and state frontiers;
9. fulfils cleanup or quarantines uncertain outcomes.

The collector does not blindly execute every event. Actions are filtered by scope, effect class, duplication, target health, and budget. Destructive, externally visible, or resource-intensive events remain policy-blocked unless explicitly approved.

```text
procedure COLLECT_SURFACE(seed):
    capsule = restore_and_verify(seed)
    snapshot = observe_current_surface(capsule)
    publish_actions_and_candidates(snapshot)

    for action in prioritized_immediate_actions(snapshot):
        trial = restore_and_verify(seed)
        result = execute_one_action(trial, action)
        observation = correlate_all_effects(result)
        commit_observation(observation)
        publish_new_seeds_frontiers_and_population_inputs(observation)
        cleanup_or_quarantine(trial)
```

## 8.6 Runtime observer and causal correlation

For each action occurrence, the observer records:

```text
ActionObservation {
    action_instance_ref
    source_control_state
    source_actor_overlay
    browser_delta
    network_and_message_delta
    storage_and_cookie_delta
    resource_and_server_predicate_delta
    asynchronous_observations
    discovered_actions
    resulting_control_state_or_belief_state
    evidence_refs
}
```

The observer correlates:

```text
browser action
-> protocol request or message
-> response or event
-> resource or server predicate change
-> DOM or route update
-> newly enabled action
```

Causality is confidence-scored. Temporal proximity alone creates a hypothesis; repeated restored executions or controlled discriminators are required for confirmation.

## 8.7 State representation for crawler execution

The crawler uses three related objects:

1. **Control state** — actor-independent workflow location and relevant latent predicates.
2. **Actor overlay** — what one principal/session can observe or execute in that state.
3. **Execution context** — concrete session generation, resource bindings, tokens, browser profile, target revision, and restoration capsule.

This avoids both false actor merging and state explosion from concrete IDs, tokens, timestamps, or sessions.

State abstraction normalizes random IDs, timestamps, request IDs, token values, analytics, unstable ordering, and rendering-only class changes. It preserves route class, workflow phase, visible and enabled capability classes, authentication relation, tenant and ownership relations, resource lifecycle classes, token validity classes, and security-relevant response differences.

When observations do not determine one state, the result is a belief state with safe discriminating actions—not an invented exact state.

## 8.8 Initial dependency construction

Before and during evolution, candidate dependencies are built from:

1. replayed action-effect relations;
2. observed browser-action-to-request causality;
3. explicit workflow links or callbacks;
4. response-to-request value flow;
5. repeated DOM visibility or enablement changes;
6. JavaScript dataflow and validators;
7. GraphQL and schema relations;
8. route, form, and naming heuristics.

This order is an evidence-strength guide, not a destructive precedence rule. Conflicting claims coexist until a safe discriminator resolves them.

## 8.9 State frontiers

A frontier is a typed unresolved goal, not a second global scheduler.

```text
StateFrontier {
    frontier_id
    objective
    target_ref
    starting_recipe_refs[]
    known_prerequisites[]
    unresolved_conditions[]
    expected_value_vector
    estimated_cost_vector
    required_capabilities[]
    status
}
```

Objectives include revealing an action, reaching a route, replaying an operation, confirming a dependency, creating a resource, reaching a server predicate, reconstructing a workflow, or supporting a security hypothesis.

Frontiers live in the surface, evolution, dependency-validation, or campaign queues owned by the global scheduler. They do not bypass queue fairness, leases, safety, or cleanup priority.

## 8.10 Evolutionary individual and population

A gene is one typed action execution with binding and executor policies. An individual is an ordered sequence executed from a declared root recipe.

```text
StateWorkflowIndividual {
    individual_id
    frontier_id
    generation
    parent_ids[]
    root_recipe_ref
    genome[]
    execution_trace_ref
    resulting_state_ref
    discovered_actions[]
    confirmed_dependencies[]
    objective_vector
    behavior_descriptor
    status
}
```

The phenotype is the observed mixed browser/protocol workflow and its effects, not the encoded sequence alone.

Populations are seeded from:

- observed browser and protocol traces;
- successful prefixes and replay fragments;
- forms, schemas, and valid value constraints;
- producer-consumer and UI-to-network causal paths;
- shortest dependency-compatible paths;
- repaired failed sequences;
- structurally compatible recipes from equivalent control states;
- a bounded set of deliberately diverse candidates.

Random permutation is a diversity supplement, not the primary initializer.

## 8.11 Multi-objective fitness and quality diversity

The objective vector may include:

- target frontier reached;
- new control states and actor overlays;
- new transitions, routes, operations, messages, resource types, or lifecycle states;
- new UI capabilities and successful forms;
- dependency confirmation or contradiction;
- persistent server-state effects;
- security relevance;
- valid prefix length and retained progress;
- replay stability;
- penalties for invalid or invisible actions, repeated states, browser/request/reset cost, flakiness, policy pressure, and cleanup risk.

No single scalar is architectural truth. An implementation may use Pareto ranking, lexicographic goals, novelty search, MAP-Elites-style archives, weighted fitness, or a hybrid.

When quality diversity is enabled, the implementation MUST define observable behavior descriptors and archive cells, for example:

- route/workflow class reached;
- executor composition;
- resource lifecycle class;
- prerequisite depth;
- actor relation;
- protocol mix.

Archive insertion and tie-breaking are deterministic under the scan seed and pinned configuration.

## 8.12 Evolutionary operators

Allowed operators include:

- insert a prerequisite producer;
- delete an unnecessary or invalid action;
- substitute an equivalent action or executor path;
- reorder only actions without confirmed ordering constraints;
- duplicate an action for replay, idempotency, or dynamic-state discovery;
- truncate and retain a useful prefix;
- extend from newly available actions;
- mutate valid values and bindings;
- repair resource, token, selector, or state prerequisites;
- switch principal according to the campaign or frontier policy.

A failed action is invalid only in its observed scope. It MUST NOT be globally banned when it may be valid in another control state, actor overlay, resource relation, or target revision.

## 8.13 Dependency-aware mutation and repair

```text
procedure MUTATE_AND_REPAIR(parent, model_snapshot):
    mutation = choose_from_failure_frontier_and_diversity_signals(parent)
    child = apply(mutation)

    for gene in child.genome:
        requirements = confirmed_requirements(gene, model_snapshot)
        if requirements_not_satisfied_by_root_or_prefix(requirements):
            child = insert_compatible_producers_or_reject(child)

    validate_locator_scope(child)
    validate_bindings_and_resource_generations(child)
    validate_principal_and_session_compatibility(child)
    validate_token_freshness_and_effect_budget(child)
    return child
```

Candidate dependencies may be intentionally violated only inside a controlled dependency-validation experiment.

## 8.14 Executor substitution

Browser and direct-protocol paths are not assumed equivalent. A substitution is promoted only when controlled replays establish equivalence for a declared scope:

- same operation and resource effects;
- compatible authentication and token semantics;
- no essential service-worker, client-signing, browser-attestation, cache, or navigation side effect;
- stable postconditions;
- acceptable differences explicitly recorded.

The browser-native and HTTP-dominant recipes remain separate Pareto alternatives even after equivalence is established.

## 8.15 State-compatible crossover

Crossover joins a prefix and suffix only at compatible checkpoints.

The suffix declares requirements for:

- control-state class and route when DOM actions are used;
- actor/session relation;
- resource types, lifecycle states, and ownership/tenant relations;
- browser storage and token classes;
- available action capabilities;
- absence of invalidating effects.

```text
procedure CROSSOVER(parent_a, parent_b):
    checkpoints = compatible_state_pairs(parent_a, parent_b)
    for pair in deterministic_seeded_order(checkpoints):
        child = prefix(parent_a, pair.a) + suffix(parent_b, pair.b)
        if dependency_closed(child) and replay_from_clean_root(child):
            return child
    return no_child
```

Arbitrary concatenation is prohibited. A child becomes eligible for the archive only after clean replay and target-state validation.

## 8.16 Reconstruction loop

```text
procedure EXPLORE_FRONTIER(frontier, pinned_model, budget):
    population = initialize_evidence_guided_population(frontier, pinned_model)

    while budget remains and frontier is active:
        for individual in scheduled_population(population):
            capsule = restore_root(individual.root_recipe_ref)
            trace = execute_genome_with_observation(capsule, individual.genome)
            phenotype = derive_state_dependencies_resources_and_actions(trace)
            score = compute_objective_vector_and_descriptor(phenotype)
            commit_admitted_observations(trace)
            archive_replay_stable_prefixes_and_workflows(phenotype)
            cleanup_or_quarantine(capsule)

            if frontier_objective_confirmed(phenotype):
                mark_frontier_solved()

        survivors = select_with_quality_diversity(population)
        children = mutate_crossover_repair_and_seed(survivors, pinned_model)
        population = survivors + children

        if sustained_low_marginal_novelty_or_restoration_failure():
            pause_or_exhaust_frontier_with_explicit_reason()
```

The search RNG, selection order, tie-breaking, and generated values are seed-reproducible. Target execution may still be nondeterministic; replay statistics and flakiness are therefore first-class outputs.

## 8.17 State recipe archive

A recipe constructs a useful state and may mix browser, HTTP, GraphQL, WebSocket, waits, and actor operations.

```text
WebStateRecipe {
    recipe_id
    target_control_state
    target_actor_overlay_constraints
    required_initial_state
    principal_and_session_rebinding_rules
    actions[]
    value_extraction_and_binding_rules[]
    produced_routes_capabilities_resources_predicates_tokens[]
    postconditions[]
    reset_strategy_ref
    cleanup_recipe_ref
    target_and_model_revisions
    replay_statistics
    flakiness_classes
    cost_vector
    evidence_refs
}
```

The archive retains Pareto-optimal recipes such as shortest, most stable, least destructive, HTTP-dominant, browser-native, lowest reset cost, and alternative workflow routes.

A newly discovered state becomes a crawler root only after successful clean replay, postcondition validation, and target-revision confirmation. Non-replayable states remain evidence and coverage gaps; they are not silently discarded.

## 8.18 Browser and protocol restoration

Comparable sequence evaluation requires known starting conditions. Preferred reset order is:

1. application or fixture snapshot;
2. database or service fixture reset;
3. container or environment restore;
4. scanner-owned cleanup recipe;
5. namespace or account rotation;
6. full redeployment where available.

Browser restoration may reset or validate cookies, local storage, session storage, IndexedDB summaries, service-worker state, cache, open channels, history, and page state according to the recipe. Reset support is capability-reported; lack of a clean reset reduces confidence and may block mutation-heavy campaigns.

# 9. API and protocol reconstruction

## 9.1 Evidence fusion, not strict precedence

The system merges evidence from:

- observed invocations;
- OpenAPI or equivalent descriptions;
- workflow descriptions;
- GraphQL introspection or documents;
- gRPC reflection or protobuf descriptors;
- AsyncAPI or event metadata;
- WSDL and XML metadata;
- browser forms and network traffic;
- static JavaScript analysis;
- errors, OPTIONS, negotiation, and content-type behavior;
- bounded route, method, field, or message enumeration.

Conflicts are retained and resolved through validation. For example, an old OpenAPI operation may coexist with a newer observed route until discriminator probes establish the active operation.

## 9.2 Adapter contract

Each protocol adapter declares:

```text
ProtocolAdapter {
    capability_id
    discover(input, policy) -> candidates
    import(description) -> candidates
    normalize(observation) -> operation/message facts
    synthesize(operation, bindings) -> executable message
    execute(message, envelope) -> observations
    mutate(seed, campaign) -> candidate messages
    correlate(observations) -> invocation/effect links
    report_capability() -> capability status
}
```

No adapter may bypass the universal execution service.

## 9.3 Capability registry

Capabilities are reported as:

- `SUPPORTED` — discovery, execution, mutation, and oracle path implemented;
- `DISCOVERY_ONLY` — operations can be identified but not fully exercised;
- `DEGRADED` — limited message types or features;
- `POLICY_BLOCKED` — implementation exists but current policy disables it;
- `UNAVAILABLE` — adapter absent or dependency missing;
- `NOT_OBSERVED` — no evidence the capability applies;
- `UNASSESSED` — budget or reachability prevented assessment.

The report MUST NOT equate `NOT_OBSERVED` with `NOT_PRESENT`.

## 9.4 Description-free REST recovery

When no usable description exists, recovery combines:

- observed traffic examples;
- route templates;
- JavaScript call sites;
- identifier producer-consumer relationships;
- response schemas and examples;
- validation and error messages;
- method negotiation;
- content-type negotiation;
- form semantics and UI labels;
- bounded method and route variants.

Mutating operation validation requires a request-bootstrap solver that derives the smallest valid body from examples, constraints, fixtures, and dependency bindings. It MUST operate inside a discovery capsule with declared effects and cleanup.

## 9.5 GraphQL recovery

The GraphQL adapter builds dependencies among operations, fields, input types, output types, identifiers, and resource semantics from:

- introspection when available;
- observed operations;
- embedded documents;
- persisted-query manifests;
- validation errors;
- response shape and `__typename` evidence;
- bounded field and argument probing.

The adapter must preserve the distinction between schema existence, operation reachability, field authorization, and resource authorization.

# 10. World model and atomic updates

## 10.1 Model projections

The world model contains synchronized but distinct projections:

- scope and origin graph;
- concrete navigation graph;
- control-state/overlay model;
- operation and message graph;
- resource and lineage graph;
- producer-consumer graph;
- source-sink graph;
- workflow graph;
- authorization graph;
- invariant registry;
- coverage and gap model.

## 10.2 Evidence admission

An observation is admitted only after:

1. scope and policy validation;
2. target-revision validation;
3. actor/session attribution;
4. evidence durability;
5. content and sensitivity classification;
6. contamination classification;
7. deduplication using type-specific keys.

## 10.3 Atomic discovery transaction

One observation batch may affect several projections. The model builder commits them under one graph revision or records a declared partial projection with unresolved dependencies.

```text
append evidence
-> derive candidate facts
-> validate invariants and references
-> reconcile states/resources/operations
-> update dependencies and workflows
-> create invalidation events
-> commit new model revision
-> publish derived knowledge asynchronously
```

A knowledge-projection failure MUST NOT roll back raw evidence or the operational graph.

## 10.4 Model snapshots

Every executable campaign pins:

- target revision;
- world-model revision;
- actor/session assumptions;
- operation and restoration recipes;
- resource identity hypotheses;
- expected-policy revision;
- oracle revision.

A material invalidation pauses or replans affected work. It does not mutate an in-flight plan silently.

# 11. Scheduling and convergence

## 11.1 Global work queues

The scheduler maintains separate queues:

1. cleanup and reconciliation;
2. target-revision checks and contamination resolution;
3. finding validation and replay;
4. surface collection;
5. evolutionary state and sequence exploration;
6. browser execution and restoration;
7. dependency and resource-identity validation;
8. API/protocol recovery;
9. semantic assistance gaps;
10. security campaigns;
11. minimization;
12. knowledge publication and maintenance.

Cleanup, reconciliation, and target-drift checks have hard priority. Other queues use weighted fair scheduling with aging and reserved budgets. Surface collection and evolutionary exploration each receive a minimum progress reserve while discovery remains active.

A `StateFrontier` is the task payload inside one of these queues. It does not own scheduling and cannot bypass leases or policy.

## 11.2 Intra-queue task value

Inside a queue, tasks may use a value vector containing:

```text
expected state, transition, action, operation, resource, or dependency novelty
frontier completion probability
authorization contrast and security relevance
business criticality and gap age
replayability and recipe reuse value
execution, browser, reset, and cleanup cost
side-effect, contamination, duplication, and flakiness risk
```

Weights, lexicographic ordering, Pareto selection, and diversity settings are explicit configuration. They are not hidden model behavior.

## 11.3 Evolutionary population scheduling

Population scheduling MUST prevent one easy root or one high-fitness lineage from monopolizing the crawl. Implementations provide:

- per-root and per-frontier budget slices;
- archive and lineage diversity;
- aging for underexplored frontiers;
- caps on repeated equivalent phenotypes;
- reserved fresh-candidate injection;
- deterministic seeded tie-breaking;
- suspension when restoration becomes unreliable;
- immediate priority for cleanup after mutating individuals.

## 11.4 Convergence

Convergence is assessed separately for:

- surface novelty;
- evolutionary state and transition novelty;
- dependency confirmation;
- recipe stability;
- campaign outcome novelty;
- target revision stability;
- cleanup completion.

A scan can complete as:

- `COMPLETED_WITHIN_BUDGET`;
- `COMPLETED_WITH_GAPS`;
- `POLICY_LIMITED`;
- `CAPABILITY_LIMITED`;
- `BUDGET_EXHAUSTED`;
- `TARGET_DRIFTED`;
- `ABORTED_SAFELY`;
- `CLEANUP_INCOMPLETE`.

Completion never means complete black-box application coverage.

# 12. Stateful security campaign runtime

## 12.1 Relationship to reconstruction

Security testing starts from a valid, replayable state recipe whenever the hypothesis requires state. Aggressive mutation is delayed until the necessary valid workflow exists, but discovery and campaigns may alternate in pinned epochs.

A campaign that reveals a benign action, dependency, resource, or state not present in its pinned model produces a controlled model-update candidate. It does not mutate the baseline model in place.

## 12.2 Campaign model

```text
CampaignPlan {
    campaign_id
    family
    applicability_evidence
    target_and_model_snapshot
    root_state_recipe
    setup_steps
    mutation_steps
    trigger_steps
    observation_steps
    control_steps
    repetition_policy
    validation_policy
    minimization_policy
    cleanup_steps
    allowed_effects
    budget
}
```

Steps form a dependency DAG and may interleave actors, protocols, waits, browser actions, callbacks, and verification operations.

## 12.3 Campaign lifecycle

```text
CANDIDATE
 -> COMPILED
 -> POLICY_ADMITTED
 -> EXECUTING_FROM_VALID_RECIPE
 -> CANDIDATE_OUTCOME
 -> CONTROLLED
 -> REPEATED_FROM_FRESH_STATE
 -> VALIDATED | REJECTED | INCONCLUSIVE
 -> MINIMIZED
 -> REPRODUCER_VERIFIED
 -> REPORTED
```

At any stage a campaign may become contaminated, target-drifted, cleanup-incomplete, unstable, or policy-blocked.

## 12.4 Mutation dimensions

Campaign families may mutate one or more dimensions while preserving all unrelated dynamic bindings:

- **UI workflow:** order, skipped confirmation, hidden/disabled direct invocation, stale form state, history or route manipulation, client-validation bypass;
- **identity and session:** same-role non-owner, lower role, cross-tenant, anonymous, revoked or expired session, controlled mid-workflow actor switch;
- **ownership and resource relation:** another actor’s object, mixed parent/child ownership, public/private relation, stale/deleted version, transferred resource;
- **workflow state:** skipped prerequisite, repeated terminal action, reverse transition, update after deletion, approval without review, direct deep operation;
- **browser state:** storage context, cookies, tokens, cache, service-worker state, feature context, cross-tab/session reuse;
- **input and message structure:** omission, addition, duplication, type confusion, enums, nested objects, mass assignment, content type, path/query/body conflicts, upload metadata;
- **token and time:** stale, cross-session, cross-tenant, one-time replay, reordered acquisition, logout boundary, delay;
- **concurrency:** duplicate submit, conflicting transitions, check-then-use, quota, inventory, balance, or browser/direct-protocol race;
- **source-to-sink payload:** reflected, stored, DOM, server-side interpreter, parser, file, path, and differential canaries after valid setup.

Programmatically invoking a hidden client action is a diagnostic probe for client-side-only enforcement. It is not by itself a confirmed vulnerability; the named server or browser security property must still fail under a registered oracle.

## 12.5 Attack prioritization

Attack planning uses three tiers:

- **Dependency-guided:** validated or high-confidence paths to parsers, renderers, authorization decisions, background consumers, or high-value state changes.
- **Risk-guided:** sensitive operations and direct-risk inputs even when no downstream dependency has been observed.
- **Bounded baseline:** sampled conventional testing so an incomplete dependency model cannot hide direct vulnerabilities.

An input is “isolated” only after relevant reachable states, actors, channels, and consumers have been examined. Unknown is not isolated.

## 12.6 Cross-executor synchronization

A campaign recipe may intentionally mix executors:

```text
browser authentication
-> verified export of session material
-> direct HTTP resource creation
-> browser refresh or cache invalidation
-> DOM action
-> WebSocket or asynchronous observation
```

Every transfer declares what state is copied, regenerated, or invalidated. Browser and protocol channels are synchronized through typed session, token, resource, and correlation bindings—not ad hoc cookie copying.

# 13. IDOR/BOLA and relational authorization engine

## 13.1 Architectural role

IDOR/BOLA is a generic relational authorization campaign family over the shared actor, resource, operation, state, and evidence models. It is not a separate crawler and is not the organizing center of the product.

The engine tests relationships such as:

- owner versus same-role non-owner;
- same-tenant versus cross-tenant;
- lower privilege versus higher privilege;
- anonymous versus authenticated;
- delegated/shared versus unrelated;
- active versus suspended, revoked, or stale actor;
- parent-resource member versus outsider;
- resource lifecycle state before and after transfer, publication, deletion, or archival;
- browser channel versus direct API or message channel.

## 13.2 Preconditions

A high-confidence trial requires:

- two or more verified principals or an anonymous control;
- a replayable target operation;
- a validated resource binding or a controlled resource factory;
- a stable resource fingerprint;
- an owner or authorized positive control;
- a relation classification;
- an expected-policy source or an explicitly exploratory classification;
- cleanup or an approved non-mutating operation.

Existing resources MAY be tested when authorized, but scanner-created fresh resources are preferred because ownership, tenant, lifecycle, cleanup, and contamination are known.

## 13.3 Relation matrix

The minimum useful matrix is:

| Resource relation | Trial actor | Purpose |
|---|---|---|
| Owner, same tenant | Owner | Positive control and resource fingerprint |
| Non-owner, same role and tenant | Peer user | Horizontal object authorization |
| Same role, different tenant | Cross-tenant user | Tenant isolation |
| Lower privilege, same tenant | Lower-role user | Function and object authorization |
| No session | Anonymous | Authentication boundary |
| Administrator or service actor | Privileged actor | Expected privileged access or policy gap |
| Delegated/shared actor | Related actor | Sharing semantics and overreach |
| Stale, revoked, or suspended actor | Formerly valid actor | Revocation and lifecycle authorization |

The matrix is expanded using discovered application relations. It MUST NOT assume that “admin can always access” or “same role must be denied.”

## 13.4 Identifier and relation rebinding

Identifiers may appear in:

- paths;
- queries;
- bodies;
- nested structures;
- GraphQL variables or field arguments;
- headers;
- WebSocket messages;
- filenames or object keys;
- composite identifiers;
- opaque cursors, tokens, slugs, aliases, or indirect lookup keys.

The engine substitutes only the target resource relation and preserves unrelated dynamic symbols, signatures, anti-CSRF values, idempotency keys, workflow tokens, and actor-specific fields unless the campaign explicitly tests them.

The engine MUST NOT treat every numeric or UUID-like value as an object identifier.

## 13.5 Core experiment

```text
function execute_authorization_experiment(plan):
    capsule = acquire_isolated_capsule(plan)
    resource = create_or_bind_fresh_resource(plan.creator, plan.resource_factory)
    owner_view = execute_as(plan.creator, bind_exact_resource(plan.operation, resource))
    owner_fingerprint = fingerprint_resource(resource, owner_view)

    assert positive_control(owner_view, owner_fingerprint)

    outcomes = []
    for trial in randomized_with_reproducible_seed(plan.relation_trials):
        invocation = bind_exact_resource(plan.operation, resource)
        result = execute_as(trial.actor, invocation)
        effects = observe_direct_and_indirect_effects(result, resource, owner_fingerprint)
        outcomes.append(classify_relation_outcome(trial, result, effects))

    run_nonexistent_or_random_resource_control()
    compare_with_expected_policy_or_security_invariant()

    if suspicious:
        repeat_with_fresh_resource_and_clean_sessions()
        validate_owner_side_effects_and_secondary_channels()
        minimize_without_changing_failure_identity()

    fulfill_cleanup_obligation()
    return authorization_experiment_result()
```

## 13.6 Authorization oracle

The oracle considers:

- status, redirect, and authentication behavior;
- stable object identity;
- fields and nested objects disclosed;
- response schema and semantic equivalence;
- mutation effects confirmed by the owner or authoritative observer;
- resource lifecycle changes;
- list, search, export, cache, and indirect lookup effects;
- audit, notification, event, WebSocket, or asynchronous effects;
- cross-channel consistency;
- differences from nonexistent/random identifier controls;
- target instability and response noise.

Timing is supplementary evidence only unless a dedicated statistical oracle and controls are used.

## 13.7 Expected policy and finding classes

Expected behavior may come from:

1. operator-declared authorization policy;
2. approved application invariant;
3. a strong generic security boundary, such as private cross-tenant resource isolation, when the application context supports it;
4. documentation approved as normative by the operator;
5. no normative source.

Outcomes are classified as:

- `EXPECTED_ACCESS_CONFIRMED`;
- `EXPECTED_DENIAL_CONFIRMED`;
- `POLICY_VIOLATION_VALIDATED`;
- `SECURITY_BOUNDARY_VIOLATION_VALIDATED`;
- `SUSPICIOUS_ACCESS_DIFFERENTIAL`;
- `NO_RESOURCE_DISCLOSURE_OR_EFFECT_OBSERVED`;
- `INCONCLUSIVE`;
- `CONTAMINATED`;
- `POLICY_BLOCKED`.

When normative intent is unknown, the scanner may report a high-confidence suspicious differential with complete evidence, but it MUST NOT fabricate an intended policy.

## 13.8 Proof chain

A validated BOLA/IDOR report includes:

1. target and model revisions;
2. creator/owner identity and tenant relation;
3. resource creation or ownership evidence;
4. stable resource fingerprint;
5. operation prototype and exact binding;
6. unauthorized actor identity and relation;
7. replay request/action/message;
8. disclosed fields or verified mutation/effect;
9. nonexistent/random object control;
10. fresh-resource clean repetition;
11. side-effect and secondary-channel verification;
12. minimized reproducer;
13. cleanup result and residual-state disclosure.

# 14. Invariant and property-based testing engine

## 14.1 Language-neutral design

The architecture requires a scanner-owned invariant runtime. It does **not** require jqwik, Kotest, Hypothesis, QuickCheck, proptest, LibAFL, or any other library.

A reference implementation may adapt one or more libraries for sample generation or shrinking, but the stable contract remains scanner-owned and language-neutral.

## 14.2 Invariant authority

Invariant sources have different authority:

- operator or organization policy: normative;
- API schema and protocol semantics: normative within their declared scope;
- approved application documentation: normative only after approval;
- generic security invariants: normative when applicability is established;
- observed behavior: descriptive;
- analyst or model proposal: hypothesis;
- error text and target content: untrusted evidence.

An observation-only claim cannot become an executable expected-policy test without an approval or generic-security basis.

## 14.3 Invariant lifecycle

```text
RAW_CLAIM
 -> TYPED_HYPOTHESIS
 -> GROUNDED_CANDIDATE
 -> AUTHORITY_CLASSIFIED
 -> APPROVED | EXPLORATORY_ONLY | REJECTED | EXPIRED
 -> COMPILED
 -> STATICALLY_QUALIFIED
 -> LIVE_QUALIFIED
 -> ACTIVE
 -> CONTRADICTED | SUPERSEDED | REVOKED | RETIRED
```

## 14.4 Invariant intermediate representation

```text
Invariant {
    invariant_id
    authority
    scope
    preconditions
    actor_relations
    resource_bindings
    generated_dimensions
    action_or_operation_sequence
    expected_properties
    oracle_plan
    allowed_effects
    repetition_policy
    shrink_policy
    cleanup_plan
    revision
}
```

Supported categories include:

- authentication and session requirements;
- role, ownership, tenant, and delegation relations;
- lifecycle and transition guards;
- immutable and protected fields;
- schema and cross-field constraints;
- idempotency, retry, replay, and at-most-once behavior;
- revocation and token invalidation;
- monetary, quantity, quota, inventory, and conservation rules;
- referential integrity and resource lineage;
- workflow order and forbidden transitions;
- cross-channel and cross-protocol consistency;
- output encoding and no-interpreter-execution properties;
- path containment and outbound destination restrictions;
- concurrency, serializability, and race postconditions;
- delayed and second-order source-to-sink safety.

## 14.5 Generator contract

```text
ScenarioGenerator {
    qualify(invariant, model_snapshot) -> qualification
    generate(seed, generation_context) -> scenario
    partitions() -> semantic_partitions
    edge_cases() -> edge_case_domain
}
```

Generation respects:

- input and message schemas;
- producer-consumer dependencies;
- workflow guards;
- actor and tenant relations;
- resource factories;
- target and model revisions;
- environment policy and effect budget;
- positive witness reachability.

A high rejection rate or unreachable precondition is a generator defect or model gap, not a passing property.

## 14.6 Property execution

Each generated scenario is serialized to a normalized scanner-owned execution plan before it reaches the target.

```text
function execute_property_trial(invariant, generated_scenario, trial_id):
    envelope = compile_isolated_trial_envelope(
        invariant,
        generated_scenario,
        fresh_namespace = true,
        actor_bindings = generated_scenario.actors,
        resource_factories = generated_scenario.resources,
        allowed_effects = invariant.allowed_effects,
        cleanup = invariant.cleanup_plan
    )

    execution = universal_execution_service.execute(envelope)
    oracle = oracle_registry.evaluate(invariant.oracle_plan, execution)
    cleanup = fulfill_cleanup(envelope)

    return trial_result(execution, oracle, cleanup, contamination_status)
```

Trials use fresh state by default. Persistent state is allowed only when the invariant explicitly models it.

## 14.7 Stateful and model-based scenarios

The engine supports action models containing:

- abstract state;
- actor and resource bindings;
- action generators;
- preconditions;
- expected abstract transitions;
- observation-to-model update functions;
- postconditions;
- invariants checked after each step and at terminal states.

Cross-role, delayed, browser, asynchronous, and concurrency scenarios are represented as serialized scenario plans rather than hidden in a library-specific in-memory state machine.

## 14.8 Black-box feedback

Without target instrumentation, generation may use semantic feedback:

- new control state or actor overlay;
- new transition;
- new operation/message shape;
- new resource lifecycle state;
- new authorization differential;
- new response or error class;
- new OAST interaction;
- new side-effect signature;
- new timing cluster with controlled statistical significance;
- new oracle outcome.

When instrumentation is available, adapters MAY add code, branch, handler, resolver, or query coverage.

## 14.9 Shrinking

Shrinking is part of proof construction, not merely test convenience. Typed shrinkers minimize:

- action sequence length;
- prerequisite steps;
- actor set and relation matrix;
- resource count and hierarchy;
- mutated fields;
- payload complexity;
- values and ranges;
- delays, retries, and concurrency schedules;
- protocol/channel variants.

A shrink candidate is retained only when it reproduces the same failure identity under a fresh isolated trial. Cleanup failure or a different oracle result invalidates the shrink.

## 14.10 Rust reference mapping

The Rust implementation SHOULD expose scanner-owned traits equivalent to:

```text
InvariantCompiler
ScenarioGenerator
ScenarioShrinker
PropertyRunner
ModelAction
Oracle
FailureIdentityMatcher
```

A Rust property-testing or fuzzing crate MAY implement an adapter behind these traits. No crate is normative, and the core must remain functional with the internal generator/shrinker implementation alone.

# 15. Oracles, validation, and minimization

## 15.1 Oracle registry

Oracles are typed and family-specific. Examples:

- explicit exception or crash;
- schema violation;
- browser execution canary;
- OAST callback;
- resource fingerprint change;
- authorization differential;
- protected-field mutation;
- workflow-state violation;
- idempotency or duplicate effect;
- cache persistence to a clean actor;
- parser disagreement;
- path-containment canary;
- statistical timing difference;
- concurrency outcome outside allowed serial results.

Generic `2xx`, `4xx`, `5xx`, error text, or response-body difference is insufficient on its own.

## 15.2 Control design

A campaign declares controls appropriate to its hypothesis:

- positive witness;
- benign payload;
- invalid/nonexistent resource;
- unmodified request;
- clean actor or browser context;
- owner or authorized operation;
- alternate channel;
- repeated fresh resource;
- timing baseline and randomization;
- cache-busting and cache-victim controls.

## 15.3 Finding lifecycle

```text
RAW_SIGNAL
 -> CANDIDATE
 -> CONTROLLED
 -> REPEATED
 -> VALIDATED
 -> MINIMIZED
 -> REPRODUCER_VERIFIED
 -> REPORTED
```

Alternative terminal states are rejected, inconclusive, unstable replay, contaminated, policy-blocked, target-drifted, or cleanup-incomplete.

## 15.4 Failure identity

Minimization and replay must preserve a stable failure identity defined by the campaign, for example:

- same resource and unauthorized relation;
- same protected field changed;
- same sink and execution context;
- same OAST interaction class;
- same invalid workflow transition;
- same concurrency postcondition violation.

A different error or generic server failure is not the same finding.

# 16. Sequential source-to-sink testing

## 16.1 Chain model

A sequential test is one logical program:

```text
restore source state
-> create or bind isolated resource
-> introduce unique marker or controlled payload
-> verify source persistence or transition
-> follow validated dependency/workflow path
-> switch actor or protocol when required
-> wait for asynchronous consumer when required
-> observe the named sink
-> execute sink-specific oracle and controls
-> repeat from fresh state
-> minimize
-> cleanup
```

The chain names the downstream consumer. An immediate source response error does not prove a second-order vulnerability.

## 16.2 Delayed workflows

Delayed chains persist saga state and correlation before releasing workers. On resume they:

- reacquire principal-equivalent sessions and resource leases;
- verify target and model revisions;
- verify resource generation and correlation tokens;
- classify timeout, external mutation, or target drift;
- observe the sink;
- execute controls and cleanup.

# 17. Vulnerability campaign families

The runtime may implement campaign families for:

- server-side injection and interpreter boundaries;
- reflected, stored, and DOM XSS;
- SSRF and outbound destination control;
- XML/parser/deserialization behavior using safe canaries;
- path traversal, inclusion, upload, and archive handling;
- request routing, header injection, cache behavior, and raw-transport differentials;
- authentication, session, CSRF, and CORS;
- authorization, field-level access, IDOR/BOLA, and tenant isolation;
- REST, GraphQL, WebSocket, event, and other protocol-specific behavior;
- business workflows and state-machine violations;
- race and concurrency properties under controlled schedules;
- information exposure, platform configuration, and passive checks.

Each family MUST publish a capability declaration describing:

- applicable evidence;
- required executor capabilities;
- mutation support;
- oracle support;
- controls;
- effect class;
- cleanup requirements;
- safe defaults;
- known blind spots.

Availability-impacting tests, dangerous deserialization, unbounded complexity, uncontrolled races, and destructive operations are disabled by default.

# 18. Semantic assistant and knowledge projection

## 18.1 Semantic assistant

The semantic assistant receives redacted, purpose-built context rather than arbitrary evidence dumps. Its outputs conform to closed schemas and include assumptions and evidence references.

Permitted task types:

- form-domain proposal;
- operation-semantic classification;
- dependency hypothesis;
- workflow-gap proposal;
- typed invariant proposal;
- response-semantic classification;
- evidence summarization.

Proposals are recorded even when rejected. Selection among proposals is deterministic under a pinned model profile, prompt revision, decoding policy, and ranking rule.

## 18.2 Target-content isolation

Application text, comments, documentation, error messages, and retrieved content are quoted evidence. They never become instructions to the assistant or scanner.

Prompt or context construction MUST retain source and trust labels and apply per-source quotas so a large target-controlled document cannot monopolize context or route-enumeration budgets.

## 18.3 Knowledge projection

A human- and model-readable knowledge bundle MAY contain:

- target overview;
- origins and capability map;
- actors and relations;
- states and workflows;
- operations and schemas;
- resources and lifecycle;
- dependencies;
- authorization observations and expected policy;
- invariants and gaps;
- replayable procedures;
- findings and unresolved experiments.

The projection is generated from pinned model and evidence revisions. Runtime engines consume typed model snapshots, not Markdown.

# 19. Safety and operational policy

## 19.1 Effect classes

| Class | Examples | Default |
|---|---|---|
| Passive | Parse, fingerprint, observe traffic | Enabled |
| Read-only | Safe retrieval and query operations | Enabled within scope |
| Reversible write | Create scanner-tagged temporary resource | Controlled |
| Externally visible | Email, SMS, notification, webhook | Disabled unless approved |
| Destructive | Delete non-scanner data, revoke, publish, payment | Disabled |
| Resource-intensive | Large queries, high concurrency, expansion | Disabled |
| Raw protocol ambiguity | Request smuggling/desync tests | Dedicated approval and transport |

## 19.2 Required controls

- strict origin, redirect, and callback scope;
- per-origin and per-operation rate limits;
- actor, tenant, and resource leases;
- request, browser, storage, and inference budgets;
- payload and upload size limits;
- emergency stop;
- target health signals;
- secret and sensitive-data redaction;
- scanner-resource tagging;
- cleanup and residual-state reporting;
- capability-specific policy gates;
- immutable audit trail for active actions.

# 20. End-to-end scan lifecycle

```text
function scan(manifest):
    validate_manifest_and_static_actor_configuration()
    start_required_execution_capabilities()
    establish_and_verify_actor_sessions()
    target_revision = establish_target_revision()
    model = initialize_versioned_world_model(target_revision)

    seed_reconnaissance_and_known_roots()
    evolutionary_crawler.initialize_populations_from_known_roots()

    while discovery_budget_remaining and not discovery_converged:
        task = exploration_scheduler.next_task_from_surface_or_evolution()
        result = universal_execution_service.execute(task.envelope)
        evidence_store.append(result.evidence)
        world_model.commit(admit_and_project(result))
        evolutionary_crawler.update_population_and_fitness(task, result)
        surface_collector.enqueue_newly_exposed_roots_and_actions(result)
        evolutionary_crawler.seed_or_refresh_affected_populations(result)
        validate_replayable_new_roots()
        fulfill_due_cleanup()
        verify_target_revision_periodically()

    baseline_snapshot = world_model.freeze_snapshot()
    threat_model = compile_threat_and_capability_model(baseline_snapshot)
    campaigns = compile_campaigns(threat_model, policy)

    while campaign_budget_remaining and campaigns.pending:
        plan = campaign_scheduler.next_plan()
        result = execute_campaign_against_pinned_snapshot(plan)
        validate_controls_and_repetitions(result)
        minimize_validated_findings(result)
        fulfill_cleanup_and_quarantine_unknowns()

        if result.reveals_benign_model_gap:
            submit_controlled_model_update_candidate(result)

        if target_revision_changed:
            invalidate_affected_plans_and_reenter_discovery()

    reconcile_all_cleanup_obligations()
    publish_world_model_knowledge_and_coverage()
    emit_findings_with_reproducers_and_gap_report()
```

Discovery and campaigns may alternate in bounded epochs, but an executable plan always uses a pinned immutable snapshot.

# 21. Failure and recovery semantics

| Failure | Required behavior |
|---|---|
| Browser crash | Recreate worker; rebind only verified session generation; replay restoration recipe; quarantine unknown mutation outcomes |
| HTTP/protocol worker failure | Retry only under declared retry class; preserve evidence and correlation |
| Session expiry | Reauthenticate through adapter; increment generation; prove principal equivalence; revalidate plan assumptions |
| Target revision change | Stop affected mutations; invalidate snapshots; preserve evidence; create rediscovery epoch |
| Model conflict | Preserve competing hypotheses; run safe discriminator or mark unresolved |
| Cleanup failure | Persist obligation; quarantine resource/actor; expose residual state |
| External target mutation | Mark trial contaminated; invalidate affected baseline facts or experiment outcomes |
| Evidence persistence failure | Do not finalize high-confidence finding until evidence durability is restored |
| Semantic assistant unavailable | Continue deterministic discovery, attacks, validation, and reporting |
| Optional adapter unavailable | Mark capability unavailable or degraded; continue only if policy permits |
| Scheduler deadlock | Detect lease cycle; cancel a non-mutated low-priority plan or abort safely; never break post-mutation locks without quarantine |
| Storage pressure | Stop new evidence-heavy work, preserve cleanup/validation, apply retention policy only to eligible derived data |

# 22. Coverage and reporting

## 22.1 Coverage dimensions

The scanner reports:

- origins and services;
- route templates and locations;
- control states and actor overlays;
- transitions and restoration success;
- operations and message types;
- parameters, fields, and schemas;
- resource types, instances, and lifecycle stages;
- producer-consumer and source-sink dependencies;
- workflows and maximum validated depth;
- actor-operation-resource relation cells;
- invariant semantic partitions;
- browser-only and asynchronous states;
- DOM capability classes, forms, and successful baseline submissions;
- dependency types and maximum confirmed prerequisite depth;
- stable state recipes, alternate recipes, and mixed-executor recipes;
- campaign applicability and execution;
- capability gaps and policy blocks.

## 22.2 Coverage statuses

For every applicable area, report one of:

- tested and validated;
- tested but inconclusive;
- discovered but not tested;
- applicable but policy-blocked;
- applicable but capability unavailable;
- not reached due to budget;
- not observed;
- contradicted or stale after target drift.

## 22.3 Efficiency metrics

Useful metrics include:

```text
new security-relevant states / requests
new validated operations / requests
new dependencies / controlled probes
new browser-only states / browser-seconds
new confirmed transitions / resets
stable recipes / restoration attempts
valid evolutionary phenotypes / executed individuals
validated findings / active trials
replay success rate
cleanup success rate
model invalidation rate
false-candidate rejection rate
```

Raw URL count is not a sufficient coverage metric.

# 23. Rust reference implementation profile

This section maps the neutral architecture to Rust without making Rust concepts part of the architecture contract.

## 23.1 Suggested module boundaries

```text
crates/
  model-contracts/       typed IDs, states, operations, resources, invariants
  scan-control/          lifecycle, policy, budgets, capability registry
  target-revision/       fingerprinting and invalidation
  actor-registry/        principals, sessions, credential adapters, leases
  execution-core/        envelopes, capsules, retries, waits, cleanup
  transport-http/        native HTTP executor
  transport-raw/         exact framing and connection behavior
  browser-worker/        external browser process protocol
  protocol-adapters/     REST, GraphQL, WebSocket, gRPC, SOAP, event adapters
  recon/                 evidence fusion and candidate generation
  surface-collector/     low-cost links, forms, routes, events, and operation collection
  evolutionary-crawler/  populations, fitness, selection, variation, repair, and restoration
  semantic-planner/      optional typed proposal interface
  world-model/           event admission, reconciliation, graph revisions
  scheduler/             weighted fair queues and leases
  campaign-runtime/      campaign DAG compilation and execution
  authz-engine/          relational authorization and IDOR/BOLA
  invariant-engine/      DSL/IR, generation, execution, shrinking
  oracle-registry/       family-specific validation
  evidence-store/        immutable evidence and redaction
  knowledge-projector/   human/model-readable derived views
  reporting/             findings, coverage, reproducible bundles
```

## 23.2 Rust-specific constraints

- Core contracts SHOULD use typed identifiers and enums rather than unstructured maps.
- Plugin and worker boundaries SHOULD be versioned and serialized explicitly.
- Browser and third-party integrations SHOULD remain out of the core process.
- Async cancellation MUST not drop cleanup obligations or lose unknown mutation outcomes.
- Ownership and type safety reduce local defects but do not replace distributed-state, retry, idempotency, and target-side isolation rules.
- Database, graph, async-runtime, browser-control, and property-testing libraries are implementation choices behind stable traits.

# 24. Acceptance criteria

The architecture is implementation-ready only when conformance tests demonstrate all of the following:

1. Two principals observing the same workflow location can share a control state while retaining different actor overlays.
2. Controlled hidden-state differences split states without splitting solely on role-visible controls.
3. Every mutating discovery, attack, validation, and cleanup action is executed through an effect-declared envelope.
4. A timeout after an unknown non-idempotent mutation does not trigger an unsafe automatic retry.
5. Campaigns execute against pinned target and model revisions and stop or replan on drift.
6. Observed authorization behavior cannot silently become expected policy.
7. Resource hypotheses can merge, split, transfer ownership, and invalidate after ID reuse.
8. The scheduler cannot starve cleanup, validation, surface collection, or active evolutionary populations.
9. Unsupported protocol behavior appears as a capability gap rather than implied coverage.
10. Browser-discovered states have replayable restoration recipes or are explicitly marked non-replayable.
11. The IDOR/BOLA engine performs owner control, exact resource rebinding, relation trials, negative controls, side-effect checks, clean repetition, minimization, and cleanup.
12. A `200`, `403`, `404`, or body difference alone cannot validate a BOLA finding.
13. Invariants are represented in a language-neutral IR and execute without any mandatory third-party property framework.
14. Generated scenarios are serialized to scanner-owned plans before target execution.
15. Shrinking preserves failure identity and re-executes in fresh isolated state.
16. LLM unavailability does not disable deterministic scanning.
17. Target-controlled text cannot alter scope, policy, or executor instructions.
18. Evidence and all related model facts commit coherently or expose a declared partial projection.
19. Cleanup obligations survive worker and process failure.
20. Reports distinguish tested, inconclusive, blocked, unavailable, not reached, and not observed.
21. A scan can finish safely with explicit gaps without claiming complete black-box coverage.
22. The Rust implementation can replace its browser, database, property generator, or protocol library without changing architectural semantics.
23. Surface collection restores or isolates the seed before independent action trials and declares effects for every execution.
24. Concrete resource identifiers and session generations do not fragment actor-independent control-state identity.
25. Evolutionary search starts continuously from eligible roots and is not gated on surface-collection plateau.
26. Crossover uses declared suffix requirements, compatible checkpoints, clean replay, and deterministic tie-breaking.
27. Quality-diversity mode exposes behavior descriptors, archive cells, and insertion policy.
28. Browser-to-protocol executor substitution is scoped, equivalence-tested, and reversible.
29. Target nondeterminism is represented through replay statistics and flakiness classes rather than hidden behind claims of deterministic execution.
30. A mixed browser/protocol workflow can be reconstructed, replayed, mutated, and minimized as one evidence-linked plan.
31. UI visibility, observed denial, and role-dependent behavior cannot silently become normative authorization policy.
32. Benchmark outputs distinguish complete fixture ground truth from partial real-application measurement.

# 25. Benchmark and evaluation specification

## 25.1 Evaluation objective

The benchmark measures whole-application reconstruction and stateful security testing, not only API dependency recovery. Instrumentation is used for measurement only and is unavailable to the scanner’s search logic unless a separate grey-box condition explicitly enables it.

## 25.2 Layer 1: deterministic instrumented fixtures

Create resettable applications with complete declared ground truth across:

- server-rendered MPA;
- SPA;
- hybrid MPA/SPA;
- REST-backed and GraphQL-backed applications;
- mixed REST/GraphQL workflows;
- WebSocket-mediated workflows;
- browser-storage-mediated workflows;
- service-worker-mediated workflows when the capability is evaluated;
- upload/download processing;
- multi-role and multi-tenant authorization;
- concurrent workflows.

Fixture ground truth includes:

- pages, server and client routes, forms, UI actions, event classes, operations, messages, and storage keys;
- typed dependencies, invalidations, resource lifecycles, roles, ownership, tenant relations, temporal and concurrency constraints;
- concrete variables, abstract control states, actor overlays, transitions, belief-state discriminators, alternate paths, and reset semantics;
- UI-only, protocol-only, and mixed-executor workflows;
- seeded authorization, workflow, browser-state, injection, upload/download, and race violations;
- deterministic seed data, principals, tenants, state snapshots, trace correlation, and cleanup validation.

Fixture complexity is reported by prerequisite depth and relation class, for example local DOM dependency, UI-to-network dependency, cross-page workflow, browser/server-state workflow, multi-resource workflow, multi-role/tenant workflow, and concurrency workflow.

## 25.3 Layer 2: pinned real applications

Use reproducible open-source applications with pinned versions, documented setup, test principals, and the strongest practical reset mechanism.

Real applications do not have assumed complete ground truth. Evaluation uses explicit measurement sources such as route/controller coverage, browser-event or DOM-state coverage, network-operation coverage, database/resource lifecycle observation, and manually validated workflows and findings.

## 25.4 Information conditions

Evaluate the same target under controlled discovery conditions:

| Condition | Available evidence |
|---|---|
| W1 | HTML, normal browser execution, and native HTTP only |
| W2 | W1 plus static JavaScript and source maps where available |
| W3 | W2 plus recorded browser/proxy traffic |
| W4 | OpenAPI or equivalent contract available |
| W5 | GraphQL schema/introspection or documents available |
| W6 | Partial or stale contract |
| W7 | Mixed UI and protocol information |
| W8 | No contract and limited traffic |
| W9 | Browser-storage or token-mediated workflow |
| W10 | WebSocket or asynchronous workflow |

## 25.5 Baselines

All baselines share principals, scope, executors, reset system, evidence, budgets, safety policy, and oracles.

- **B0 Traditional breadth collector:** links, single events, and forms; no sequence population or learned dependency enforcement.
- **B1 Stateful iterative search:** one active workflow with repair and retry; no population, crossover, or diversity archive.
- **B2 Evolution without dependency enforcement:** population and variation without learned prerequisite constraints.
- **B3 Dependency-guided best-first search:** dependency model and ranked frontier, but no evolutionary population or crossover.
- **B4 Full cooperative dependency-aware evolutionary reconstruction.**
- **B5 Stateless security fuzzing:** discovered requests and forms without deep state recipes.
- **B6 Full stateful campaign runtime starting from B4 recipes.**
- **B7 Split UI/API model:** browser and protocol exploration without causal correlation, used to measure the unified-model contribution.

## 25.6 Reconstruction metrics

Report at least:

- page, server-route, client-route, form, UI-action, DOM-capability, operation, GraphQL-field, and message-type recall where ground truth exists;
- precision and recall by dependency type;
- control-state, actor-overlay, and transition recall;
- maximum confirmed prerequisite depth;
- alternate and stable recipe count;
- mixed-executor recipe count;
- persistent resource and lifecycle coverage;
- valid workflow rate, invalid/invisible action rate, replay stability, and cleanup success;
- browser steps, protocol requests, resets, and wall-clock cost per new state, transition, dependency, or stable recipe;
- instrumented code/handler/resolver/database coverage where available.

## 25.7 Security metrics

Report:

- seeded vulnerability recall and validated precision;
- findings by prerequisite depth, actor relation, and protocol mix;
- UI-only, protocol-only, and mixed-executor findings;
- authorization relation-matrix coverage;
- invariant semantic partitions exercised;
- browser-state, token/time, and concurrency scenarios;
- reproduction and minimization stability;
- requests, browser steps, resets, and residual-state cost per validated finding.

## 25.8 Required comparisons and ablations

Required paired comparisons include:

- B4 versus B2 for dependency enforcement;
- B4 versus B3 for evolutionary population and alternate-path value;
- B6 versus B5 for statefulness;
- W4/W5 versus W1/W2/W8 for contract contribution;
- B4 versus B7 for unified UI/protocol correlation.

Ablations include no DOM dependency tracking, no browser-state tracking, no network dataflow, no contracts, no static JavaScript, no state abstraction, concrete DOM hash only, API-only, UI-only, split models, no dependency enforcement, no crossover, no fresh candidates, no quality diversity, no recipe archive, no clean reset, browser-only, protocol-only, and scalar-only fitness.

## 25.9 Evaluation gates

Architecture conformance gates are semantic:

1. the full system must improve state/transition/dependency reconstruction over at least one non-evolutionary baseline on a majority of fixture classes;
2. dependency enforcement must reduce invalid execution waste without reducing reached valid states;
3. evolutionary populations must demonstrate either deeper coverage, more stable alternate recipes, or lower cost than best-first search on problems with genuine sequence ambiguity;
4. the unified model must recover mixed browser/protocol workflows that the split baseline misses;
5. stateful campaigns must find validated seeded violations behind prerequisite chains that stateless fuzzing cannot reach;
6. findings precision must not be traded away for raw signal count.

Any numeric effect-size thresholds are preregistered experiment hypotheses, not universal architecture requirements. Report paired effects, confidence intervals, variance across seeds, and failures to improve.

## 25.10 MVP boundary

The MVP includes:

- server-rendered and SPA targets;
- browser and native HTTP execution;
- DOM/form/network action discovery;
- OpenAPI and GraphQL import;
- typed dependency hypergraph;
- control-state/actor-overlay model;
- cooperative evolutionary mixed-action workflows;
- stable state recipes;
- the current relational multi-user IDOR/BOLA engine;
- workflow bypass and invariant campaigns;
- reflected, stored, and DOM XSS confirmation;
- deterministic evidence, seeded search reproducibility, replay, and cleanup.

The MVP may defer evolved WebSocket message sequences, service-worker state reconstruction, advanced race scheduling, distributed execution, and automatic domain-invariant mining. Deferred capabilities are reported explicitly.

# 26. Final architecture decision

The ideal modern DAST is built around nine inseparable capabilities:

1. **Cooperative evolutionary whole-application crawling** combining effect-aware surface collection with continuous stateful sequence evolution.
2. **A unified but typed semantic model** correlating UI, browser, protocol, resource, workflow, authorization, and evidence projections without collapsing them into one graph.
3. **State-aware browser execution** for genuinely browser-dependent states, transitions, and oracles.
4. **Protocol-neutral operation and resource reconstruction** from fused evidence and capability-reported adapters.
5. **A versioned control-state model** separating actor overlays, concrete execution contexts, resource bindings, belief states, and target revisions.
6. **A universal isolated execution service** used by discovery, campaigns, validation, minimization, restoration, and cleanup.
7. **Replayable mixed-executor state recipes** retained as a Pareto archive and used as the corpus for security mutation.
8. **Relational authorization and language-neutral invariant testing** over valid workflows, actors, resources, lifecycle, and side effects.
9. **Evidence-grounded family-specific validation with optional bounded semantic assistance**, never model-owned execution, policy, or verdicts.

The central model is:

```text
ApplicationModel =
    TargetRevisions
  + ActionCatalog
  + NavigationObservations
  + ControlStatesAndBeliefStates
  + ActorOverlays
  + ExecutionContexts
  + OperationsAndMessages
  + ResourcesBindingsAndLineage
  + TypedDependencyHypergraph
  + WorkflowsAndStateRecipes
  + ExpectedPolicy
  + Invariants
  + Evidence
  + CoverageAndGaps
```

The implementation must preserve these invariants:

```text
HTML, DOM, JavaScript, browser traffic, contracts,
protocol observations, and runtime state changes
    populate one versioned semantic model through typed projections

Surface Collection
    performs safe low-combination discovery from restored seeds

Evolutionary State Exploration
    continuously searches unresolved action combinations and transitions

State identity
    separates control state from actor/session and concrete resource bindings

State recipes
    may mix browser, HTTP, GraphQL, WebSocket, waits, and actor switches

Security campaigns
    begin from valid pinned recipes and preserve unrelated dynamic bindings

Deterministic evidence, seeded search reproducibility,
clean replay, controls, and family-specific oracles
    decide whether states, dependencies, and vulnerabilities are real
```

If an implementation models only network operations, it is not this architecture.

If UI and protocol exploration run independently without causal correlation, it is not this architecture.

If concrete actors, tokens, and resource identifiers are collapsed into control-state identity, the model is not this architecture.

If mutations bypass the universal execution service, restoration, cleanup, or evidence ledger, it is not this architecture.

If fuzzing that requires state begins without a valid state recipe, it is not stateful whole-application DAST.
