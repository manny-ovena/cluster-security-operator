# Cluster Security Operator

A Kubernetes-native controller for declarative namespace security, built with Go, Kubebuilder, and controller-runtime. It applies **Pod Security Admission (PSA)** labels and **NetworkPolicies** to selected namespaces, and restores them when they drift.

> **Development status:** Work in progress (`v1alpha1`). PSA label and NetworkPolicy management work today; see [Current limitations](#current-limitations) before using it on a real cluster. Planned features are listed under [Roadmap](#roadmap).

## What works today

- Select namespaces by label with a `ClusterSecurityPolicy` custom resource.
- Set the PSA level and version independently for `enforce`, `audit`, and `warn`.
- Create default-deny and allow NetworkPolicies in each selected namespace, and delete them when the policy no longer asks for them.
- Restore PSA labels and operator-managed NetworkPolicies after they are changed or removed.
- Leave unrelated namespace labels and NetworkPolicies alone, and skip namespaces that are already compliant.
- Report matched and updated namespace counts and a `Ready` condition in the policy status.

## Architecture

```mermaid
flowchart LR
  A[ClusterSecurityPolicy CR] --> B[Cluster Security Controller]
  C[Namespace events] --> B
  I[NetworkPolicy events] --> B
  B --> D[PSA namespace labels]
  B --> E[Managed NetworkPolicies]
  B --> F[Policy status and conditions]
  D --> G[Kubernetes Pod Security Admission]
  E --> H[Network plugin enforcement]
```

The operator only manages namespace labels and NetworkPolicies. **Kubernetes Pod Security Admission** evaluates Pods against the labels, and a **NetworkPolicy-capable CNI** enforces the network rules. The operator does not mutate Pods or implement its own admission engine.

## Policy API

`ClusterSecurityPolicy` is a **cluster-scoped** resource. Its name can be at most 63 characters, because it is used as a label value.

```yaml
apiVersion: security.invariant.dev/v1alpha1
kind: ClusterSecurityPolicy
metadata:
  name: production-security
spec:
  # The policy applies only to namespaces that have all of these labels.
  namespaceSelector:
    matchLabels:
      security.invariant.dev/managed: "true"
      environment: production
  podSecurity:
    enforce:
      level: restricted
      version: latest
    audit:
      level: restricted
      version: latest
    warn:
      level: restricted
      version: latest
  networkPolicy:
    defaultDeny:
      ingress: true
      egress: true
    ingress:
      # Allow traffic from Pods in the same namespace.
      - from:
          - podSelector: {}
    egress:
      # Allow traffic to Pods in the same namespace.
      - to:
          - podSelector: {}
      # Allow DNS lookups. This is only a destination: the cluster's DNS Pods run in kube-system.
      # The policy itself is not applied to kube-system.
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: kube-system
            podSelector:
              matchLabels:
                k8s-app: kube-dns
        ports:
          - protocol: UDP
            port: 53
          - protocol: TCP
            port: 53
      # Allow PostgreSQL connections to a database outside the cluster, from every Pod in the namespace.
      # Replace this placeholder with the address or range of your database.
      - to:
          - ipBlock:
              cidr: 192.0.2.10/32
        ports:
          - protocol: TCP
            port: 5432
```

This is a baseline for every Pod in a namespace: it blocks traffic in and out, except for DNS, traffic within the namespace, and PostgreSQL connections to a database outside the cluster. Replace the placeholder address `192.0.2.10/32` with your own, or remove that rule. NetworkPolicies cannot use hostnames, so the rule must be updated if the database's address changes. Apps that need anything else add their own NetworkPolicies, as described in [App-specific rules](#app-specific-rules).

To opt a namespace in, give it the labels the policy selects:

```sh
kubectl label namespace <name> security.invariant.dev/managed=true environment=production
```

The selector alone decides which namespaces a policy manages. The `security.invariant.dev/managed` label has no special meaning to the controller, but including an opt-in label like it helps avoid selecting a namespace by accident.

### Pod Security Admission

Each mode is configured independently:

| Mode | Purpose | Levels | Default when omitted |
| --- | --- | --- | --- |
| `enforce` | Reject noncompliant Pod admission requests | `privileged`, `baseline`, `restricted` | `baseline` / `latest` |
| `audit` | Annotate audit events for policy violations | `privileged`, `baseline`, `restricted` | `restricted` / `latest` |
| `warn` | Return warnings for policy violations | `privileged`, `baseline`, `restricted` | `restricted` / `latest` |

`version` is `latest` or a Kubernetes minor version such as `v1.34`. The defaults apply to the modes that `podSecurity` leaves out. If `podSecurity` itself is omitted, the policy leaves the PSA labels alone, so a policy that only sets `networkPolicy` cannot weaken a namespace. If you specify a mode, its `level` is required.

The controller sets these labels:

| Mode | Level label | Version label |
| --- | --- | --- |
| `enforce` | `pod-security.kubernetes.io/enforce` | `pod-security.kubernetes.io/enforce-version` |
| `audit` | `pod-security.kubernetes.io/audit` | `pod-security.kubernetes.io/audit-version` |
| `warn` | `pod-security.kubernetes.io/warn` | `pod-security.kubernetes.io/warn-version` |

PSA `restricted` validates security requirements such as non-root execution, seccomp, capability restrictions, and privilege escalation. It does **not** automatically inject these settings into Pod specifications.

### Network isolation

`networkPolicy` is optional. The controller creates up to three NetworkPolicies in each selected namespace, each applying to **every Pod** in it:

| NetworkPolicy | Created when |
| --- | --- |
| `cluster-security-default-deny` | `defaultDeny.ingress` or `defaultDeny.egress` is `true` |
| `cluster-security-allow-ingress` | `ingress` has at least one rule |
| `cluster-security-allow-egress` | `egress` has at least one rule |

- `ingress` and `egress` use the standard Kubernetes NetworkPolicy rule format.
- A `podSelector` on its own under `from` or `to` matches only Pods in the same namespace. To match Pods in other namespaces, combine it with a `namespaceSelector` in the same entry.
- If `defaultDeny` is present, a direction you leave out defaults to `true`. If `defaultDeny` is omitted, no default-deny policy is created.
- Allow rules also isolate Pods: once a namespace has ingress or egress rules, any other traffic in that direction is denied, even without `defaultDeny`.
- Each NetworkPolicy is labeled `security.invariant.dev/managed-by: <policy name>` and owned by that policy. When a rule or setting is removed, only NetworkPolicies that belong to the policy are deleted.
- Default-deny is tightened only after the allow policies are applied. If one is rejected, default-deny is not created or tightened in that namespace until the problem is fixed. Relaxing or removing default-deny always happens first.
- These three names are reserved: an existing NetworkPolicy with one of them is overwritten if the policy needs it, unless another `ClusterSecurityPolicy` owns it.
- The NetworkPolicies are removed when the `ClusterSecurityPolicy` is deleted or a namespace stops matching. PSA labels are kept, unless another policy still selects the namespace. In that case, they change to match the remaining policies.

NetworkPolicies need a CNI that supports them. They are also additive, so default deny does not override an unrelated NetworkPolicy that allows traffic.

Denying egress also blocks DNS, unless a rule allows it as in the example above. That rule matches the `k8s-app: kube-dns` label, which CoreDNS and kube-dns normally have. If your cluster runs DNS differently, for example with NodeLocal DNSCache, adjust it.

### App-specific rules

Most namespaces run several kinds of Pods that need different access, so keep the `ClusterSecurityPolicy` to rules that suit all of them. For anything else, create a normal NetworkPolicy alongside the app. NetworkPolicies add together, and the operator does not touch ones it did not create.

For example, this allows an ingress controller to reach only the `web` Pods:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ingress-controller-to-web
  namespace: my-app
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
      ports:
        - protocol: TCP
          port: 8080
```

Anyone who can create NetworkPolicies in a namespace can open it up in this way, so use RBAC to control who can.

### Overlapping policies

Several policies can select the same namespace:

- **PSA labels:** each mode uses the strictest level from all matching policies (`restricted`, then `baseline`, then `privileged`). If the levels are the same, the newest version is used, and `latest` is the newest. Adding a policy can therefore never weaken a namespace that other policies manage. While any policy is invalid, existing labels are never lowered, so a mistake in one policy cannot let another one weaken its namespaces.
- **NetworkPolicies:** these are not combined, and only one policy can manage them in each namespace. The first one to create them keeps the namespace, and any other policy that sets `networkPolicy` reports `Ready=False` with reason `NetworkPolicyFailed`. If two policies ever create some at the same time, the one whose name sorts first keeps the namespace.

### Protected namespaces

Policies never apply to `kube-system` or to the namespace the operator runs in, even if they select them. Default-deny there could break the cluster or cut the operator off from the Kubernetes API. When you run the controller outside a cluster with `make run`, only `kube-system` is protected.

### Status

A failure in one namespace does not stop the others. Failures set `Ready` to `False` and are retried with backoff.

| Field | Meaning |
| --- | --- |
| `observedGeneration` | Policy generation last processed |
| `matchedNamespaces` | Namespaces matching the selector |
| `updatedNamespaces` | Namespaces patched during the most recent reconcile; returns to 0 once everything is compliant |
| `conditions` | A `Ready` condition with one of the reasons below |

| `Ready` | Reason | Meaning |
| --- | --- | --- |
| `True` | `Reconciled` | All selected namespaces are compliant and their NetworkPolicies are applied |
| `True` | `NoMatchingNamespaces` | The selector matches nothing |
| `False` | `PartiallyApplied` | Some namespace patches failed |
| `False` | `ReconciledFailed` | Every attempted namespace patch failed |
| `False` | `NetworkPolicyFailed` | Labels were applied, but NetworkPolicies could not be applied or removed in some namespaces |
| `False` | `InvalidPolicy` | The policy has an invalid or empty selector, or a mode without a level, so nothing was applied |

## How reconciliation works

A reconcile runs when a policy changes, or when a namespace matching a policy, or one of its operator-managed NetworkPolicies, changes. The controller then:

1. Lists the namespaces matching `namespaceSelector`.
2. Compares their six PSA labels with the policy, or with the strictest combination if several policies match.
3. Sends one patch per noncompliant namespace, containing only the labels that differ.
4. Creates, updates, or deletes the operator-managed NetworkPolicies in each matching namespace, skipping namespaces that are being deleted.
5. Deletes its NetworkPolicies from namespaces that no longer match.
6. Updates the policy status.

Each NetworkPolicy has an owner reference to its `ClusterSecurityPolicy`, so Kubernetes garbage-collects them when the policy is deleted.

## Current limitations

- **NetworkPolicies from overlapping policies are not combined.** See [Overlapping policies](#overlapping-policies).
- **Other system namespaces are not protected.** A broad selector can still match namespaces such as `kube-public` or those of other cluster add-ons.
- **PSA labels are never removed.** They stay in place when a policy is deleted or a namespace stops matching, and must be removed manually.
- **Policy access is powerful.** Anyone who can create a `ClusterSecurityPolicy` can change PSA labels and NetworkPolicies across the cluster. Granting that takes a ClusterRoleBinding, so limit it to cluster administrators.

## Roadmap

The remaining work for v1.0 is tracked in the [acceptance criteria](#v10-acceptance-criteria).

## Getting started

### Prerequisites

- Go 1.26 or later.
- Docker or another compatible container runtime.
- `kubectl` and access to a supported Kubernetes cluster.
- A CNI that supports NetworkPolicy, if you use `networkPolicy`.

Check the repository's `Makefile` and `go.mod` for authoritative tool and Kubernetes version requirements.

### Run tests

```sh
make test   # Unit tests, using envtest
make lint   # Linter
make test-e2e   # End-to-end tests in a temporary Kind cluster
```

The tests need Linux or macOS. On Windows, run them in WSL.

### Build and deploy

```sh
make docker-build docker-push IMG=<registry>/cluster-security-operator:<tag>
make install
make deploy IMG=<registry>/cluster-security-operator:<tag>
```

To use a local Kind cluster instead of a registry, load the image into it. Use a new tag for each build, because redeploying the same tag does not restart the controller:

```sh
make docker-build IMG=cluster-security-operator:dev
kind load docker-image cluster-security-operator:dev --name <cluster>
make deploy IMG=cluster-security-operator:dev
```

Then label a namespace and apply the sample policies:

```sh
kubectl label namespace <name> security.invariant.dev/managed=true environment=production
kubectl apply -k config/samples/
kubectl get clustersecuritypolicies
kubectl get namespaces -L pod-security.kubernetes.io/enforce
kubectl get networkpolicies -A -l security.invariant.dev/managed-by
```

[`config/samples/`](config/samples/) has one file per scenario. Each policy selects a different value of the `environment` label, and does nothing until a namespace has its labels:

- [`security_v1alpha1_clustersecuritypolicy.yaml`](config/samples/security_v1alpha1_clustersecuritypolicy.yaml) (`production`): a baseline for every Pod in a namespace.
- [`security_v1alpha1_clustersecuritypolicy_same_namespace.yaml`](config/samples/security_v1alpha1_clustersecuritypolicy_same_namespace.yaml) (`sample-same-namespace`): limits traffic within a namespace by Pod label and port.
- [`security_v1alpha1_clustersecuritypolicy_cross_namespace.yaml`](config/samples/security_v1alpha1_clustersecuritypolicy_cross_namespace.yaml) (`sample-cross-namespace`): limits traffic across namespaces by Pod label and port, in one direction.
- [`security_v1alpha1_clustersecuritypolicy_cross_namespace_exact_pair.yaml`](config/samples/security_v1alpha1_clustersecuritypolicy_cross_namespace_exact_pair.yaml) (`sample-pair-sender` and `sample-pair-receiver`): allows only one Pod to connect to one other Pod in a different namespace.

> The baseline sample blocks all traffic between the namespace and anything outside it, except DNS and the PostgreSQL address. Replace that placeholder address with your own. Before using it on a running workload, add the [app-specific rules](#app-specific-rules) that the workload needs.

### Upgrade from a namespaced version

`ClusterSecurityPolicy` used to be namespaced, and Kubernetes cannot change the scope of an existing CRD. Delete and recreate it:

1. Stop the old controller: `kubectl scale deployment -n cluster-security-operator-system cluster-security-operator-controller-manager --replicas=0`
2. Back up your policies: `kubectl get clustersecuritypolicies -A -o yaml > policies.yaml`
3. Delete the CRD, which also deletes every policy: `kubectl delete crd clustersecuritypolicies.security.invariant.dev`
4. Install the new version with `make install` and `make deploy`.
5. Edit the backup:
   - Move `spec.level` to `spec.podSecurity.enforce.level`. Without it, the new policy does not manage PSA labels.
   - Remove `metadata.namespace`, `status`, and the server-generated `metadata` fields.
   - Rename any policies that share a name.
6. Apply the backup: `kubectl apply -f policies.yaml`

PSA labels stay in place throughout.

### Uninstall

```sh
kubectl delete -k config/samples/
make undeploy
```

**Warning:** `make undeploy` also removes the CRD, which deletes every remaining `ClusterSecurityPolicy`. Delete your policies first and check that their NetworkPolicies are gone, because garbage collection may not finish once the CRD is removed. PSA labels remain and must be removed manually.

## v1.0 acceptance criteria

### API and policy configuration

- [x] CRD validates namespace selectors and all PSA modes, levels, and versions.
- [x] PSA labels match the desired policy without touching unrelated labels.
- [x] NetworkPolicy configuration supports default-deny and scoped allow rules.
- [ ] Sample manifests demonstrate an audit-first rollout and a restricted policy.

### Reconciliation and safety

- [x] Newly matching namespaces are configured automatically.
- [ ] Policy updates and selector changes reconcile correctly.
- [x] Drift is detected and corrected without unnecessary writes.
- [ ] Overlapping policies and existing configuration ownership are handled safely.
- [x] Deletion and selector-removal behavior are documented and tested.

### Status and reliability

- [ ] Observed generation and Ready/Degraded conditions reflect actual results.
- [ ] Status reports matched, configured, and failed namespaces.
- [ ] Transient errors are retried; controller restarts converge to desired state.
- [ ] Logs and metrics provide useful troubleshooting signals.

### Verification and release

- [ ] Unit tests cover policy translation, validation, and conflicts.
- [x] `envtest` covers namespace watches, reconciliation, status, and drift.
- [x] Kind integration tests verify actual PSA rejection and NetworkPolicy behavior with a compatible CNI.
- [ ] CI runs tests and validates generated manifests.
- [ ] Installation, upgrade, and removal instructions work on a clean supported cluster.
- [ ] Security limitations and operational tradeoffs are documented.

## Out of scope for v1.0

- Mutating Pod admission webhooks or automatic Pod security-context injection.
- Image signature verification and registry policies.
- Node or kubelet hardening.
- RuntimeClass or sandbox runtime provisioning.
- Service-account RBAC automation.
- ResourceQuota and LimitRange management (potential v1.1).

## Development approach

This project is developed incrementally through small Kubernetes controller labs. Each milestone should include the implementation, tests, and documentation needed to verify the behavior it introduces.

## Contributing

Issues and pull requests are welcome. For changes to the CRD or controller, include tests and document any security or compatibility implications. Run `make test` before submitting changes.

## License

Copyright 2026 Manny Ovena.

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
