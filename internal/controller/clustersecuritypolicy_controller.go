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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	securityv1alpha1 "github.com/invariant-solutions-ai/cluster-security-operator/api/v1alpha1"
)

// ClusterSecurityPolicyReconciler reconciles a ClusterSecurityPolicy object
type ClusterSecurityPolicyReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=security.invariant.dev,resources=clustersecuritypolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=security.invariant.dev,resources=clustersecuritypolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=security.invariant.dev,resources=clustersecuritypolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;patch

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// TODO(user): Modify the Reconcile function to compare the state specified by
// the ClusterSecurityPolicy object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/reconcile
func (r *ClusterSecurityPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	policy := &securityv1alpha1.ClusterSecurityPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	selector, err := metav1.LabelSelectorAsSelector(
		&policy.Spec.NamespaceSelector,
	)
	if err != nil {
		return ctrl.Result{}, err
	}

	namespaces := &corev1.NamespaceList{}
	if err := r.List(ctx, namespaces, &client.ListOptions{
		LabelSelector: selector,
	}); err != nil {
		return ctrl.Result{}, err
	}

	var compliantCount int32
	const labelKey = "pod-security.kubernetes.io/enforce"
	for _, ns := range namespaces.Items {
		logger.Info("Namespace matched by ClusterSecurityPolicy", "namespace", ns.Name)
		current := ns.Labels[labelKey]
		desired := policy.Spec.Level
		if current != desired {
			logger.Info("Updating namespace label", "namespace", ns.Name, "current", current, "desired", desired)
			if ns.Labels == nil {
				ns.Labels = make(map[string]string)
			}
			ns.Labels[labelKey] = desired
			if err := r.Update(ctx, &ns); err != nil {
				return ctrl.Result{}, err
			}
		} else {
			compliantCount++
		}
	}

	matchedCount := int32(len(namespaces.Items))
	policy.Status.MatchedNamespaces = matchedCount
	policy.Status.CompliantNamespaces = compliantCount
	policy.Status.ObservedGeneration = policy.Generation

	ready := matchedCount > 0 && compliantCount == matchedCount
	status := metav1.ConditionFalse
	reason := "NamespacesNotCompliant"
	message := fmt.Sprintf(
		"%d of %d namespaces are compliant",
		compliantCount,
		matchedCount,
	)
	if matchedCount == 0 {
		reason = "NoMatchingNamespaces"
		message = "No namespaces match the policy selector"
	} else if ready {
		status = metav1.ConditionTrue
		reason = "ReconciliationSucceeded"
		message = "All selected namespaces are compliant"
	}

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
	if err := r.Status().Update(ctx, policy); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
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
		Named("clustersecuritypolicy").
		Complete(r)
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

	if namespace.Labels["security.invariant.dev/managed"] != "true" {
		logger.Info("Namespace is not managed by ClusterSecurityPolicy", "namespace", namespace.Name)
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
			logger.Info(
				"Namespace does not match policy selector",
				"namespace", namespace.Name,
				"policy", policy.Name,
			)
			continue
		}

		requests = append(requests, reconcile.Request{
			NamespacedName: types.NamespacedName{
				Name:      policy.Name,
				Namespace: policy.Namespace,
			},
		})
		logger.Info(
			"Namespace change triggered policy reconciliation",
			"namespace", namespace.Name,
			"policy", policy.Name,
		)
	}

	return requests
}
