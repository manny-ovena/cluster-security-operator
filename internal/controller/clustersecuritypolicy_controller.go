/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	securityv1alpha1 "github.com/invariant-solutions-ai/cluster-security-operator/api/v1alpha1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
)

const (
	// managedByLabel records which ClusterSecurityPolicy created a NetworkPolicy.
	managedByLabel = "security.invariant.dev/managed-by"

	defaultDenyName  = "cluster-security-default-deny"
	allowIngressName = "cluster-security-allow-ingress"
	allowEgressName  = "cluster-security-allow-egress"

	// staleCacheRetryDelay gives the cache time to catch up with the API server.
	staleCacheRetryDelay = time.Second
)

var (
	// managedNetworkPolicyNames lists the NetworkPolicies in the order that is safe to delete them. Default-deny goes
	// first, so that traffic is not blocked while the allow policies are being removed.
	managedNetworkPolicyNames = []string{defaultDenyName, allowIngressName, allowEgressName}

	// errStaleCache means that the cache did not match the API server yet, so the work must be retried.
	errStaleCache = errors.New("the cache is out of date")
)

// ClusterSecurityPolicyReconciler reconciles a ClusterSecurityPolicy object
type ClusterSecurityPolicyReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// OperatorNamespace is the namespace that the controller runs in. Policies never apply to it, because
	// default-deny could cut the controller off from the API server. It is empty when running outside a cluster.
	OperatorNamespace string
}

// +kubebuilder:rbac:groups=security.invariant.dev,resources=clustersecuritypolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=security.invariant.dev,resources=clustersecuritypolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=security.invariant.dev,resources=clustersecuritypolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;delete

// Reconcile applies one ClusterSecurityPolicy to every namespace that it selects, removes its NetworkPolicies
// from namespaces that it no longer selects, and reports the result in the policy's status.
func (r *ClusterSecurityPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	policy := &securityv1alpha1.ClusterSecurityPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !policy.DeletionTimestamp.IsZero() {
		// Kubernetes is garbage-collecting the policy's NetworkPolicies, so they must not be recreated.
		return ctrl.Result{}, nil
	}

	selector, err := validatePolicy(policy)
	if err != nil {
		// Retrying cannot help until the policy is edited, and an edit triggers a new reconcile.
		log.FromContext(ctx).Error(err, "Rejected invalid ClusterSecurityPolicy")
		policy.Status.MatchedNamespaces = 0
		policy.Status.UpdatedNamespaces = 0
		return ctrl.Result{}, r.updateReadyCondition(ctx, policy, metav1.ConditionFalse, "InvalidPolicy", err.Error())
	}

	namespaces := &corev1.NamespaceList{}
	if err := r.List(ctx, namespaces, &client.ListOptions{
		LabelSelector: selector,
	}); err != nil {
		return ctrl.Result{}, err
	}

	namespaces.Items = slices.DeleteFunc(namespaces.Items, func(ns corev1.Namespace) bool {
		return r.isProtectedNamespace(ns.Name)
	})

	otherRules, allKnown, err := r.otherPodSecurityRules(ctx, policy.Name)
	if err != nil {
		return ctrl.Result{}, err
	}

	nonCompliantCount, failCount, podSecurityErr := r.reconcilePodSecurity(
		ctx,
		namespaces,
		policy,
		otherRules,
		allKnown,
	)
	networkFailCount, networkErr := r.reconcileNetworkPolicies(ctx, namespaces, policy)
	cleanupFailCount, cleanupErr := r.deleteStaleNetworkPolicies(ctx, namespaces, policy)

	networkErr = errors.Join(networkErr, cleanupErr)
	if networkErr != nil && isOnlyStaleCache(networkErr) && podSecurityErr == nil {
		// Nothing failed, so do not report a problem that the next reconcile is expected to clear.
		return ctrl.Result{RequeueAfter: staleCacheRetryDelay}, nil
	}

	statusErr := r.setStatusCondition(
		ctx,
		policy,
		int32(len(namespaces.Items)),
		nonCompliantCount,
		failCount,
		networkFailCount+cleanupFailCount,
		networkErr,
	)

	// Returning an error makes the controller retry with backoff.
	return ctrl.Result{}, errors.Join(podSecurityErr, networkErr, statusErr)
}

// isProtectedNamespace reports whether policies must never apply to the namespace, even if they select it.
func (r *ClusterSecurityPolicyReconciler) isProtectedNamespace(name string) bool {
	return name == metav1.NamespaceSystem || (r.OperatorNamespace != "" && name == r.OperatorNamespace)
}

// validatePolicy returns the policy's namespace selector, or an error if the policy must not be applied.
// The CRD rejects most of these cases, but policies stored before its validation was added can still have them.
func validatePolicy(policy *securityv1alpha1.ClusterSecurityPolicy) (labels.Selector, error) {
	selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.NamespaceSelector)
	if err != nil {
		return nil, fmt.Errorf("invalid namespaceSelector: %w", err)
	}
	if selector.Empty() {
		return nil, errors.New("namespaceSelector must not be empty")
	}

	podSecurity := policy.Spec.PodSecurity
	if !managesPodSecurity(policy) {
		return selector, nil
	}
	if podSecurity.Enforce.Level == "" || podSecurity.Audit.Level == "" || podSecurity.Warn.Level == "" {
		return nil, errors.New("every podSecurity mode must have a level")
	}
	return selector, nil
}

// managesPodSecurity reports whether the policy sets podSecurity. If it does not, the namespace labels are left alone.
func managesPodSecurity(policy *securityv1alpha1.ClusterSecurityPolicy) bool {
	return policy.Spec.PodSecurity != securityv1alpha1.PodSecurity{}
}

// podSecurityRule is the pod security that one policy asks for in the namespaces it selects.
type podSecurityRule struct {
	selector    labels.Selector
	podSecurity securityv1alpha1.PodSecurity
}

// otherPodSecurityRules returns the rules of every active policy except the named one. If allKnown is false,
// at least one policy is invalid, so what it asks for, and in which namespaces, cannot be determined.
func (r *ClusterSecurityPolicyReconciler) otherPodSecurityRules(
	ctx context.Context,
	policyName string,
) (rules []podSecurityRule, allKnown bool, err error) {
	policies := &securityv1alpha1.ClusterSecurityPolicyList{}
	if err := r.List(ctx, policies); err != nil {
		return nil, false, fmt.Errorf("listing ClusterSecurityPolicies: %w", err)
	}

	allKnown = true
	for i := range policies.Items {
		policy := &policies.Items[i]
		if policy.Name == policyName || !policy.DeletionTimestamp.IsZero() {
			continue
		}
		selector, err := validatePolicy(policy)
		if err != nil {
			// An invalid policy is not applied, and its own reconcile reports the problem.
			allKnown = false
			continue
		}
		if !managesPodSecurity(policy) {
			continue
		}
		rules = append(rules, podSecurityRule{selector: selector, podSecurity: policy.Spec.PodSecurity})
	}
	return rules, allKnown, nil
}

// effectivePodSecurity combines a policy's pod security with the other rules that select the same namespace.
// Each mode uses the strictest setting, so every policy reaches the same result and they cannot fight.
func effectivePodSecurity(
	podSecurity securityv1alpha1.PodSecurity,
	otherRules []podSecurityRule,
	namespaceLabels map[string]string,
) securityv1alpha1.PodSecurity {
	for _, rule := range otherRules {
		if !rule.selector.Matches(labels.Set(namespaceLabels)) {
			continue
		}
		podSecurity.Enforce = strictestMode(podSecurity.Enforce, rule.podSecurity.Enforce)
		podSecurity.Audit = strictestMode(podSecurity.Audit, rule.podSecurity.Audit)
		podSecurity.Warn = strictestMode(podSecurity.Warn, rule.podSecurity.Warn)
	}
	return podSecurity
}

// currentPodSecurity returns the pod security that a namespace's labels ask for now.
func currentPodSecurity(namespaceLabels map[string]string) securityv1alpha1.PodSecurity {
	mode := func(name string) securityv1alpha1.PodSecurityMode {
		version := namespaceLabels["pod-security.kubernetes.io/"+name+"-version"]
		if minorVersion(version) == math.MaxInt {
			version = "latest"
		}
		return securityv1alpha1.PodSecurityMode{
			Level:   namespaceLabels["pod-security.kubernetes.io/"+name],
			Version: version,
		}
	}
	return securityv1alpha1.PodSecurity{Enforce: mode("enforce"), Audit: mode("audit"), Warn: mode("warn")}
}

// strictestMode returns the mode with the stricter level, or with the newer version if the levels are the same.
func strictestMode(a, b securityv1alpha1.PodSecurityMode) securityv1alpha1.PodSecurityMode {
	levels := []string{"privileged", "baseline", "restricted"}
	levelA, levelB := slices.Index(levels, a.Level), slices.Index(levels, b.Level)
	if levelB > levelA || (levelB == levelA && minorVersion(b.Version) > minorVersion(a.Version)) {
		return b
	}
	return a
}

// minorVersion returns the minor version of a pod security version such as v1.34. The highest is latest.
func minorVersion(version string) int {
	minor, err := strconv.Atoi(strings.TrimPrefix(version, "v1."))
	if err != nil {
		return math.MaxInt
	}
	return minor
}

// podSecurityNamespaceLabels returns the Pod Security Admission labels for the given pod security.
func podSecurityNamespaceLabels(podSecurity securityv1alpha1.PodSecurity) map[string]string {
	return map[string]string{
		"pod-security.kubernetes.io/enforce":         podSecurity.Enforce.Level,
		"pod-security.kubernetes.io/enforce-version": podSecurity.Enforce.Version,
		"pod-security.kubernetes.io/audit":           podSecurity.Audit.Level,
		"pod-security.kubernetes.io/audit-version":   podSecurity.Audit.Version,
		"pod-security.kubernetes.io/warn":            podSecurity.Warn.Level,
		"pod-security.kubernetes.io/warn-version":    podSecurity.Warn.Version,
	}
}

// reconcilePodSecurity applies Pod Security Admission labels to every given namespace.
// Where other policies select the same namespace, the strictest setting for each mode is used.
// If not all of the other policies' rules are known, existing labels are never lowered, because a policy that
// was made invalid by mistake may still need them.
// It returns the number of namespaces that were non-compliant and that failed to be patched, with the patch errors.
func (r *ClusterSecurityPolicyReconciler) reconcilePodSecurity(
	ctx context.Context,
	namespaces *corev1.NamespaceList,
	policy *securityv1alpha1.ClusterSecurityPolicy,
	otherRules []podSecurityRule,
	allKnown bool,
) (nonCompliantCount, failCount int32, err error) {
	if !managesPodSecurity(policy) {
		return 0, 0, nil
	}
	logger := log.FromContext(ctx)
	var errs []error

	for i := range namespaces.Items {
		ns := &namespaces.Items[i]
		logger.Info("Namespace matched by ClusterSecurityPolicy", "namespace", ns.Name)

		desired := effectivePodSecurity(policy.Spec.PodSecurity, otherRules, ns.Labels)
		if !allKnown {
			current := currentPodSecurity(ns.Labels)
			desired.Enforce = strictestMode(desired.Enforce, current.Enforce)
			desired.Audit = strictestMode(desired.Audit, current.Audit)
			desired.Warn = strictestMode(desired.Warn, current.Warn)
		}
		original := ns.DeepCopy()
		changed := false
		for key, desired := range podSecurityNamespaceLabels(desired) {
			current := ns.Labels[key]
			if current == desired {
				continue
			}
			logger.Info("Updating namespace label", "namespace", ns.Name, "key", key, "current", current, "desired", desired)
			if ns.Labels == nil {
				ns.Labels = make(map[string]string)
			}
			ns.Labels[key] = desired
			changed = true
		}
		if !changed {
			continue
		}

		// Apply every label in a single request so the namespace is never partially updated.
		nonCompliantCount++
		if err := r.Patch(ctx, ns, client.MergeFrom(original)); err != nil {
			failCount++
			logger.Error(err, "Failed to patch Namespace", "namespace", ns.Name)
			errs = append(errs, fmt.Errorf("patching Namespace %s: %w", ns.Name, err))
		}
	}

	return nonCompliantCount, failCount, errors.Join(errs...)
}

// reconcileNetworkPolicies creates, updates or removes the operator's NetworkPolicies in every given namespace.
// A failure in one namespace does not affect the others. It returns the number of namespaces that failed.
func (r *ClusterSecurityPolicyReconciler) reconcileNetworkPolicies(
	ctx context.Context,
	namespaces *corev1.NamespaceList,
	policy *securityv1alpha1.ClusterSecurityPolicy,
) (failCount int32, err error) {
	logger := log.FromContext(ctx)
	desiredSpecs := desiredNetworkPolicySpecs(policy)
	var errs []error

	for i := range namespaces.Items {
		ns := &namespaces.Items[i]

		// Nothing can be created in a terminating namespace, and its NetworkPolicies are deleted with it.
		if !ns.DeletionTimestamp.IsZero() {
			continue
		}

		if err := r.reconcileNamespaceNetworkPolicies(ctx, ns.Name, policy, desiredSpecs); err != nil {
			if isOnlyStaleCache(err) {
				logger.V(1).Info("Cache was out of date, so NetworkPolicies will be retried", "namespace", ns.Name)
				errs = append(errs, err)
				continue
			}
			failCount++
			logger.Error(err, "Failed to reconcile NetworkPolicies", "namespace", ns.Name)
			errs = append(errs, fmt.Errorf("reconciling NetworkPolicies in Namespace %s: %w", ns.Name, err))
		}
	}

	return failCount, errors.Join(errs...)
}

// isOnlyStaleCache reports whether the error, and every error joined to it, is errStaleCache.
func isOnlyStaleCache(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return !slices.ContainsFunc(joined.Unwrap(), func(err error) bool {
			return !isOnlyStaleCache(err)
		})
	}
	if wrapped := errors.Unwrap(err); wrapped != nil {
		return isOnlyStaleCache(wrapped)
	}
	return err == errStaleCache
}

// reconcileNamespaceNetworkPolicies applies the desired NetworkPolicies to one namespace.
// Default-deny is relaxed first and tightened last, and only tightened if the allow policies succeeded, so that
// traffic the policy is meant to permit is never cut off by a rejected allow rule or by the order of the changes.
func (r *ClusterSecurityPolicyReconciler) reconcileNamespaceNetworkPolicies(
	ctx context.Context,
	namespace string,
	policy *securityv1alpha1.ClusterSecurityPolicy,
	desiredSpecs map[string]*networkingv1.NetworkPolicySpec,
) error {
	for _, desired := range desiredSpecs {
		if desired == nil {
			continue
		}
		if err := r.checkNamespaceOwnership(ctx, namespace, policy); err != nil {
			return err
		}
		break
	}

	denyDone, err := r.relaxDefaultDeny(ctx, namespace, policy, desiredSpecs[defaultDenyName])
	if err != nil {
		return fmt.Errorf("%s: %w", defaultDenyName, err)
	}

	var errs []error
	for _, name := range []string{allowIngressName, allowEgressName} {
		if err := r.reconcileNetworkPolicy(ctx, namespace, name, policy, desiredSpecs[name]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	if len(errs) != 0 || denyDone {
		return errors.Join(errs...)
	}

	if err := r.reconcileNetworkPolicy(
		ctx,
		namespace,
		defaultDenyName,
		policy,
		desiredSpecs[defaultDenyName],
	); err != nil {
		return fmt.Errorf("%s: %w", defaultDenyName, err)
	}
	return nil
}

// checkNamespaceOwnership returns an error if another ClusterSecurityPolicy manages NetworkPolicies in the namespace.
// NetworkPolicies add together, so an allow policy from one could otherwise open what the other one isolates.
// If both already manage some, the policy whose name sorts last gives up its own, so that they cannot block each other.
func (r *ClusterSecurityPolicyReconciler) checkNamespaceOwnership(
	ctx context.Context,
	namespace string,
	policy *securityv1alpha1.ClusterSecurityPolicy,
) error {
	ownsAny := false
	other := ""
	for _, name := range managedNetworkPolicyNames {
		networkPolicy := &networkingv1.NetworkPolicy{}
		if err := r.Get(ctx, client.ObjectKey{Name: name, Namespace: namespace}, networkPolicy); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return err
		}
		owner := controllingPolicy(networkPolicy)
		switch {
		case owner == policy.Name:
			ownsAny = true
		case owner != "" && (other == "" || owner < other):
			other = owner
		}
	}
	if other == "" {
		return nil
	}

	if ownsAny && other < policy.Name {
		for _, name := range managedNetworkPolicyNames {
			if err := r.reconcileNetworkPolicy(ctx, namespace, name, policy, nil); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return fmt.Errorf("NetworkPolicies are already managed by ClusterSecurityPolicy %q", other)
}

// controllingPolicy returns the name of the ClusterSecurityPolicy that owns the NetworkPolicy, if there is one.
func controllingPolicy(networkPolicy *networkingv1.NetworkPolicy) string {
	owner := metav1.GetControllerOf(networkPolicy)
	if owner == nil || owner.Kind != "ClusterSecurityPolicy" {
		return ""
	}
	groupVersion, err := schema.ParseGroupVersion(owner.APIVersion)
	if err != nil || groupVersion.Group != securityv1alpha1.GroupVersion.Group {
		return ""
	}
	return owner.Name
}

// isManagedBy reports whether the policy manages the NetworkPolicy. The owner decides, because it is harder to
// remove by accident than the label, which is only used if there is no owner.
func isManagedBy(networkPolicy *networkingv1.NetworkPolicy, policy *securityv1alpha1.ClusterSecurityPolicy) bool {
	if owner := controllingPolicy(networkPolicy); owner != "" {
		return owner == policy.Name
	}
	return networkPolicy.Labels[managedByLabel] == policy.Name
}

// relaxDefaultDeny stops the policy's existing default-deny from denying any direction that is no longer wanted.
// It returns true if default-deny then needs no further changes.
func (r *ClusterSecurityPolicyReconciler) relaxDefaultDeny(
	ctx context.Context,
	namespace string,
	policy *securityv1alpha1.ClusterSecurityPolicy,
	desired *networkingv1.NetworkPolicySpec,
) (done bool, err error) {
	current := &networkingv1.NetworkPolicy{}
	if err := r.Get(ctx, client.ObjectKey{Name: defaultDenyName, Namespace: namespace}, current); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	if !isManagedBy(current, policy) {
		return false, nil
	}

	var wanted, kept []networkingv1.PolicyType
	if desired != nil {
		wanted = desired.PolicyTypes
	}
	for _, policyType := range wanted {
		if slices.Contains(current.Spec.PolicyTypes, policyType) {
			kept = append(kept, policyType)
		}
	}
	if !slices.ContainsFunc(current.Spec.PolicyTypes, func(policyType networkingv1.PolicyType) bool {
		return !slices.Contains(wanted, policyType)
	}) {
		return false, nil
	}

	var relaxed *networkingv1.NetworkPolicySpec
	if len(kept) != 0 {
		relaxed = &networkingv1.NetworkPolicySpec{PolicyTypes: kept}
	}
	if err := r.reconcileNetworkPolicy(ctx, namespace, defaultDenyName, policy, relaxed); err != nil {
		return false, err
	}
	return len(kept) == len(wanted), nil
}

// deleteStaleNetworkPolicies removes the policy's NetworkPolicies from namespaces that it no longer selects.
// It returns the number of namespaces that failed.
func (r *ClusterSecurityPolicyReconciler) deleteStaleNetworkPolicies(
	ctx context.Context,
	selected *corev1.NamespaceList,
	policy *securityv1alpha1.ClusterSecurityPolicy,
) (failCount int32, err error) {
	logger := log.FromContext(ctx)

	// Listing by label would miss NetworkPolicies whose label was removed.
	networkPolicies := &networkingv1.NetworkPolicyList{}
	if err := r.List(ctx, networkPolicies); err != nil {
		return 0, fmt.Errorf("listing NetworkPolicies: %w", err)
	}

	selectedNames := make(map[string]bool, len(selected.Items))
	for i := range selected.Items {
		selectedNames[selected.Items[i].Name] = true
	}

	var errs []error
	failedNamespaces := make(map[string]bool)
	for _, name := range managedNetworkPolicyNames {
		for i := range networkPolicies.Items {
			networkPolicy := &networkPolicies.Items[i]
			if networkPolicy.Name != name ||
				selectedNames[networkPolicy.Namespace] ||
				!isManagedBy(networkPolicy, policy) {
				continue
			}
			// If default-deny could not be deleted, the allow policies are still needed.
			if failedNamespaces[networkPolicy.Namespace] {
				continue
			}
			if err := r.Delete(ctx, networkPolicy); client.IgnoreNotFound(err) != nil {
				failedNamespaces[networkPolicy.Namespace] = true
				errs = append(errs, fmt.Errorf("deleting NetworkPolicy %s/%s: %w", networkPolicy.Namespace, name, err))
				continue
			}
			logger.Info("Deleted stale NetworkPolicy", "namespace", networkPolicy.Namespace, "networkPolicy", name)
		}
	}

	return int32(len(failedNamespaces)), errors.Join(errs...)
}

// desiredNetworkPolicySpecs returns the spec for each operator-managed NetworkPolicy, keyed by name.
// A nil spec means that the NetworkPolicy should not exist.
func desiredNetworkPolicySpecs(
	policy *securityv1alpha1.ClusterSecurityPolicy,
) map[string]*networkingv1.NetworkPolicySpec {
	specs := map[string]*networkingv1.NetworkPolicySpec{
		defaultDenyName:  nil,
		allowIngressName: nil,
		allowEgressName:  nil,
	}
	networkPolicy := policy.Spec.NetworkPolicy

	var denyTypes []networkingv1.PolicyType
	if networkPolicy.DefaultDeny.Ingress {
		denyTypes = append(denyTypes, networkingv1.PolicyTypeIngress)
	}
	if networkPolicy.DefaultDeny.Egress {
		denyTypes = append(denyTypes, networkingv1.PolicyTypeEgress)
	}
	// Kubernetes treats empty policy types as Ingress, so a policy without any would still deny ingress.
	if len(denyTypes) != 0 {
		specs[defaultDenyName] = &networkingv1.NetworkPolicySpec{PolicyTypes: denyTypes}
	}

	if len(networkPolicy.Ingress) != 0 {
		specs[allowIngressName] = &networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     withDefaultIngressProtocols(networkPolicy.Ingress),
		}
	}
	if len(networkPolicy.Egress) != 0 {
		specs[allowEgressName] = &networkingv1.NetworkPolicySpec{
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      withDefaultEgressProtocols(networkPolicy.Egress),
		}
	}

	return specs
}

// withDefaultIngressProtocols returns a copy of the rules with the same default protocol that the API server sets.
// Without it, a rule that omits the protocol would always look different from the stored NetworkPolicy.
func withDefaultIngressProtocols(
	rules []networkingv1.NetworkPolicyIngressRule,
) []networkingv1.NetworkPolicyIngressRule {
	rules = slices.Clone(rules)
	for i := range rules {
		rules[i].Ports = withDefaultProtocols(rules[i].Ports)
	}
	return rules
}

// withDefaultEgressProtocols does the same as withDefaultIngressProtocols for egress rules.
func withDefaultEgressProtocols(rules []networkingv1.NetworkPolicyEgressRule) []networkingv1.NetworkPolicyEgressRule {
	rules = slices.Clone(rules)
	for i := range rules {
		rules[i].Ports = withDefaultProtocols(rules[i].Ports)
	}
	return rules
}

func withDefaultProtocols(ports []networkingv1.NetworkPolicyPort) []networkingv1.NetworkPolicyPort {
	ports = slices.Clone(ports)
	for i := range ports {
		if ports[i].Protocol == nil {
			ports[i].Protocol = new(corev1.ProtocolTCP)
		}
	}
	return ports
}

// reconcileNetworkPolicy makes one NetworkPolicy match the desired spec, or deletes it if the spec is nil.
// The ClusterSecurityPolicy owns the NetworkPolicy, so Kubernetes deletes it when the ClusterSecurityPolicy is deleted.
// It returns an error if a different ClusterSecurityPolicy already owns the NetworkPolicy, or errStaleCache if the
// NetworkPolicy changed after it was cached.
func (r *ClusterSecurityPolicyReconciler) reconcileNetworkPolicy(
	ctx context.Context,
	namespace,
	name string,
	policy *securityv1alpha1.ClusterSecurityPolicy,
	desired *networkingv1.NetworkPolicySpec,
) error {
	logger := log.FromContext(ctx).WithValues("namespace", namespace, "networkPolicy", name)

	current := &networkingv1.NetworkPolicy{}
	err := r.Get(ctx, client.ObjectKey{Name: name, Namespace: namespace}, current)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	exists := err == nil

	if desired == nil {
		// Only delete NetworkPolicies that this ClusterSecurityPolicy created.
		if !exists || !isManagedBy(current, policy) {
			return nil
		}
		if err := r.Delete(ctx, current); err != nil {
			return client.IgnoreNotFound(err)
		}
		logger.Info("Deleted NetworkPolicy")
		return nil
	}

	if !exists {
		created := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: namespace,
				Labels:    map[string]string{managedByLabel: policy.Name},
			},
			Spec: *desired,
		}
		if err := controllerutil.SetControllerReference(policy, created, r.Scheme); err != nil {
			return err
		}
		if err := r.Create(ctx, created); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return errStaleCache
			}
			return err
		}
		logger.Info("Created NetworkPolicy")
		return nil
	}

	if current.Labels[managedByLabel] == policy.Name &&
		metav1.IsControlledBy(current, policy) &&
		apiequality.Semantic.DeepEqual(current.Spec, *desired) {
		return nil
	}
	// This fails if another ClusterSecurityPolicy owns it, so overlapping policies cannot overwrite each other.
	if err := controllerutil.SetControllerReference(policy, current, r.Scheme); err != nil {
		return err
	}
	if current.Labels == nil {
		current.Labels = make(map[string]string)
	}
	current.Labels[managedByLabel] = policy.Name
	current.Spec = *desired
	if err := r.Update(ctx, current); err != nil {
		if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
			return errStaleCache
		}
		return err
	}
	logger.Info("Updated NetworkPolicy")
	return nil
}

func (r *ClusterSecurityPolicyReconciler) setStatusCondition(
	ctx context.Context,
	policy *securityv1alpha1.ClusterSecurityPolicy,
	matchedCount,
	nonCompliantCount,
	failCount,
	networkFailCount int32,
	networkErr error,
) error {
	policy.Status.MatchedNamespaces = matchedCount
	updatedCount := nonCompliantCount - failCount
	policy.Status.UpdatedNamespaces = updatedCount

	var status metav1.ConditionStatus
	var reason string
	var message string
	switch {
	case matchedCount == 0:
		status = metav1.ConditionTrue
		reason = "NoMatchingNamespaces"
		message = "No namespaces match the policy selector"
	case failCount == 0:
		status = metav1.ConditionTrue
		reason = "Reconciled"
		message = "All selected namespaces are compliant"
	case failCount > 0 && updatedCount > 0:
		status = metav1.ConditionFalse
		reason = "PartiallyApplied"
		message = fmt.Sprintf(
			"Failed to update %d non-compliant namespaces; %d of %d namespaces are compliant",
			failCount,
			matchedCount-nonCompliantCount,
			matchedCount,
		)
	default:
		status = metav1.ConditionFalse
		reason = "ReconciledFailed"
		message = fmt.Sprintf(
			"Failed to update all %d non-compliant namespaces; %d of %d namespaces are compliant",
			nonCompliantCount,
			matchedCount-nonCompliantCount,
			matchedCount,
		)
	}

	if networkErr != nil {
		networkMessage := "Failed to check for NetworkPolicies to remove"
		if networkFailCount > 0 {
			networkMessage = fmt.Sprintf(
				"Failed to apply or remove NetworkPolicies in %d namespaces",
				networkFailCount,
			)
		}
		if status == metav1.ConditionTrue {
			status = metav1.ConditionFalse
			reason = "NetworkPolicyFailed"
			message = networkMessage
		} else {
			message += "; " + networkMessage
		}
	}

	return r.updateReadyCondition(ctx, policy, status, reason, message)
}

// updateReadyCondition sets the Ready condition and writes the policy's status.
func (r *ClusterSecurityPolicyReconciler) updateReadyCondition(
	ctx context.Context,
	policy *securityv1alpha1.ClusterSecurityPolicy,
	status metav1.ConditionStatus,
	reason,
	message string,
) error {
	policy.Status.ObservedGeneration = policy.Generation
	meta.SetStatusCondition(
		&policy.Status.Conditions,
		metav1.Condition{
			Type:               "Ready",
			Status:             status,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: policy.Generation,
		},
	)
	return r.Status().Update(ctx, policy)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ClusterSecurityPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&securityv1alpha1.ClusterSecurityPolicy{}).
		Watches(
			&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(
				r.mapNamespaceToPolicies,
			),
		).
		Watches(
			&networkingv1.NetworkPolicy{},
			handler.EnqueueRequestsFromMapFunc(
				r.mapNetworkPolicyToPolicies,
			),
		).
		// A policy's effective pod security depends on the others, so reconcile them all when one changes.
		Watches(
			&securityv1alpha1.ClusterSecurityPolicy{},
			handler.EnqueueRequestsFromMapFunc(
				r.mapPolicyToOtherPolicies,
			),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}),
		).
		Named("clustersecuritypolicy").
		Complete(r)
}

// mapPolicyToOtherPolicies enqueues every policy except the one that changed.
func (r *ClusterSecurityPolicyReconciler) mapPolicyToOtherPolicies(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	policies := &securityv1alpha1.ClusterSecurityPolicyList{}
	if err := r.List(ctx, policies); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list ClusterSecurityPolicies")
		return nil
	}

	requests := make([]reconcile.Request, 0, len(policies.Items))
	for i := range policies.Items {
		if name := policies.Items[i].Name; name != obj.GetName() {
			requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: name}})
		}
	}
	return requests
}

// mapNetworkPolicyToPolicies enqueues the policies selecting the namespace of an operator-managed NetworkPolicy.
// It matches on name rather than label, so that removing the label is also treated as drift.
func (r *ClusterSecurityPolicyReconciler) mapNetworkPolicyToPolicies(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	if !slices.Contains(managedNetworkPolicyNames, obj.GetName()) {
		return nil
	}

	namespace := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: obj.GetNamespace()}, namespace); err != nil {
		if client.IgnoreNotFound(err) != nil {
			log.FromContext(ctx).Error(err, "Failed to get Namespace", "namespace", obj.GetNamespace())
		}
		return nil
	}
	if !namespace.DeletionTimestamp.IsZero() {
		return nil
	}

	return r.mapNamespaceToPolicies(ctx, namespace)
}

func (r *ClusterSecurityPolicyReconciler) mapNamespaceToPolicies(
	ctx context.Context,
	obj client.Object,
) []reconcile.Request {
	logger := log.FromContext(ctx)

	namespace, ok := obj.(*corev1.Namespace)
	if !ok {
		logger.Error(nil, "Expected a Namespace object")
		return nil
	}

	policies := &securityv1alpha1.ClusterSecurityPolicyList{}
	if err := r.List(ctx, policies); err != nil {
		logger.Error(err, "Failed to list ClusterSecurityPolicies")
		return nil
	}

	requests := make([]reconcile.Request, 0, len(policies.Items))

	for _, policy := range policies.Items {
		if len(policy.Spec.NamespaceSelector.MatchLabels) == 0 &&
			len(policy.Spec.NamespaceSelector.MatchExpressions) == 0 {
			logger.Info(
				"Skipping policy with empty namespace selector",
				"policy", policy.Name,
			)
			continue
		}

		selector, err := metav1.LabelSelectorAsSelector(
			&policy.Spec.NamespaceSelector,
		)
		if err != nil {
			logger.Error(
				err,
				"Invalid namespace selector",
				"policy", policy.Name,
			)
			continue
		}

		if !selector.Matches(labels.Set(namespace.Labels)) {
			logger.V(1).Info(
				"Namespace does not match policy selector",
				"namespace", namespace.Name,
				"policy", policy.Name,
			)
			continue
		}

		requests = append(requests, reconcile.Request{
			NamespacedName: types.NamespacedName{Name: policy.Name},
		})
		logger.Info(
			"Namespace change triggered policy reconciliation",
			"namespace", namespace.Name,
			"policy", policy.Name,
		)
	}

	return requests
}
