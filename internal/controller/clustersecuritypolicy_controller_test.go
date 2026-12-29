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
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/yaml"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1alpha1 "github.com/invariant-solutions-ai/cluster-security-operator/api/v1alpha1"

	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const (
	resourceName = "test-resource"

	managedLabel = "security.invariant.dev/managed"
	managedValue = "true"

	enforceLevelLabel   = "pod-security.kubernetes.io/enforce"
	enforceVersionLabel = "pod-security.kubernetes.io/enforce-version"

	auditLevelLabel   = "pod-security.kubernetes.io/audit"
	auditVersionLabel = "pod-security.kubernetes.io/audit-version"

	warnLevelLabel   = "pod-security.kubernetes.io/warn"
	warnVersionLabel = "pod-security.kubernetes.io/warn-version"

	levelRestricted = "restricted"
	levelBaseline   = "baseline"
	levelPrivileged = "privileged"
	versionLatest   = "latest"
	versionPinned   = "v1.3"
)

var _ = Describe("ClusterSecurityPolicy Controller", func() {
	Context("When reconciling a resource", func() {
		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{Name: resourceName}
		clustersecuritypolicy := &securityv1alpha1.ClusterSecurityPolicy{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ClusterSecurityPolicy")
			err := k8sClient.Get(ctx, typeNamespacedName, clustersecuritypolicy)
			if err != nil && errors.IsNotFound(err) {
				resource := &securityv1alpha1.ClusterSecurityPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: resourceName},
					Spec: securityv1alpha1.ClusterSecurityPolicySpec{
						PodSecurity: newPodSecurity(
							levelRestricted,
							versionLatest,
							levelRestricted,
							versionLatest,
							levelRestricted,
							versionLatest,
						),
						NamespaceSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{managedLabel: managedValue},
						},
						NetworkPolicy: securityv1alpha1.NetworkPolicy{
							DefaultDeny: securityv1alpha1.DefaultDenyMode{
								Ingress: true,
								Egress:  true,
							},
							Ingress: newIngressRules(),
							Egress:  newEgressRules(),
						},
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			resource := getClusterSecurityPolicy(ctx, Default, typeNamespacedName)

			selector, err := metav1.LabelSelectorAsSelector(
				&resource.Spec.NamespaceSelector,
			)
			Expect(err).NotTo(HaveOccurred())

			namespaces := &corev1.NamespaceList{}
			err = k8sClient.List(ctx, namespaces, &client.ListOptions{
				LabelSelector: selector,
			})
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific namespaces")
			for i := range namespaces.Items {
				ns := &namespaces.Items[i]
				Expect(k8sClient.Delete(ctx, ns)).To(Succeed())
			}

			By("Cleanup the specific resource instance ClusterSecurityPolicy")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should reconcile the policy and report namespace status", func() {
			const targetNamespace = "security-status-test"

			By("Creating a namespace matching the policy selector")
			namespace := newManagedNamespace(
				targetNamespace,
				podSecurityLabels(
					levelRestricted,
					versionLatest,
					levelRestricted,
					versionLatest,
					levelRestricted,
					versionLatest,
				),
			)
			Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
			resourceVersion := namespace.ResourceVersion

			By("Reconciling the created policy")
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			By("Retrieve the updated namespace")
			updatedNS := getNamespace(ctx, Default, targetNamespace)
			Expect(updatedNS.ResourceVersion).To(Equal(resourceVersion))

			By("Retrieving the updated policy status")
			updatedPolicy := getClusterSecurityPolicy(ctx, Default, typeNamespacedName)

			By("Verifying the namespace counts")
			Expect(updatedPolicy.Status.MatchedNamespaces).To(Equal(int32(1)))
			Expect(updatedPolicy.Status.UpdatedNamespaces).To(Equal(int32(0)))

			By("Verifying the observed generation")
			Expect(updatedPolicy.Status.ObservedGeneration).To(
				Equal(updatedPolicy.Generation),
			)

			By("Verifying the Ready condition")
			readyCondition := meta.FindStatusCondition(
				updatedPolicy.Status.Conditions,
				"Ready",
			)
			Expect(readyCondition).NotTo(BeNil())
			Expect(readyCondition.Status).To(Equal(metav1.ConditionTrue))
			Expect(readyCondition.Reason).To(Equal("Reconciled"))
			Expect(readyCondition.ObservedGeneration).To(
				Equal(updatedPolicy.Generation),
			)

			By("Verifying the labels")
			Expect(updatedNS.Labels).To(HaveKeyWithValue(managedLabel, managedValue))
			expectPodSecurityLabels(
				Default,
				updatedNS,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
			)

			By("Verifying the network policies")
			expectNetworkPolicies(ctx, Default, targetNamespace)
		})
		It("applies all labels to a namespace in a single patch", func() {
			const targetNamespace = "security-patch-test"

			By("Creating a managed namespace without any pod security labels")
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())

			By("Reconciling with a client that counts writes to the namespace")
			var patches, updates int
			countingClient := newInterceptedClient(interceptor.Funcs{
				Patch: func(
					ctx context.Context,
					c client.WithWatch,
					obj client.Object,
					patch client.Patch,
					opts ...client.PatchOption,
				) error {
					if obj.GetName() == targetNamespace {
						patches++
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					if obj.GetName() == targetNamespace {
						updates++
					}
					return c.Update(ctx, obj, opts...)
				},
			})
			reconcilePolicy(ctx, countingClient, typeNamespacedName)

			Expect(patches).To(Equal(1))
			Expect(updates).To(BeZero())

			By("Verifying every label was applied")
			expectPodSecurityLabels(
				Default,
				getNamespace(ctx, Default, targetNamespace),
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
			)
		})
		It("restores the security level after namespace drift", func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const (
				targetNamespace = "security-watch-test"
				unenforcedLabel = "environment"
				unenforcedValue = "staging"
			)

			// expectLabels checks the enforced labels and that the unrelated label was left alone.
			expectLabels := func(
				g Gomega,
				enforceLabel,
				enforcVersion,
				auditLevel,
				auditVersion,
				warnLevel,
				warnVersion string,
			) {
				GinkgoHelper()
				current := getNamespace(ctx, g, targetNamespace)
				expectPodSecurityLabels(g, current, enforceLabel, enforcVersion, auditLevel, auditVersion, warnLevel, warnVersion)
				g.Expect(current.Labels).To(HaveKeyWithValue(unenforcedLabel, unenforcedValue))
			}

			By("Create the namespace the operator will secure.")
			Expect(k8sClient.Create(ctx, newManagedNamespace(
				targetNamespace,
				podSecurityLabels(levelRestricted, versionLatest, levelRestricted, versionLatest, levelRestricted, versionLatest),
				map[string]string{unenforcedLabel: unenforcedValue},
			))).To(Succeed())

			By("Start a real controller manager and its watches.")
			managerErrors := startManager(ctx)

			By("Introduce drift using the direct test client.")
			Eventually(func(g Gomega) {
				updateNamespaceLabels(ctx, g, targetNamespace, func(labels map[string]string) {
					maps.Copy(labels, podSecurityLabels(
						levelBaseline,
						versionPinned,
						levelBaseline,
						versionPinned,
						levelBaseline,
						versionPinned,
					))
				})

				for _, policyName := range []string{defaultDenyName, allowIngressName, allowEgressName} {
					g.Expect(k8sClient.Delete(ctx, getNetworkPolicy(ctx, g, targetNamespace, policyName))).To(Succeed())
				}
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			By("The watch should trigger reconciliation automatically.")
			Eventually(func(g Gomega) {
				expectLabels(g, levelRestricted, versionLatest, levelRestricted, versionLatest, levelRestricted, versionLatest)
				expectNetworkPolicies(ctx, g, targetNamespace)
			}, 10*time.Second, 100*time.Millisecond).Should(Succeed())

			By("Introduce drift using policy update.")
			Eventually(func(g Gomega) {
				current := &securityv1alpha1.ClusterSecurityPolicy{}
				g.Expect(k8sClient.Get(ctx, typeNamespacedName, current)).To(Succeed())
				current.Spec.PodSecurity = newPodSecurity(
					levelBaseline,
					versionPinned,
					levelBaseline,
					versionPinned,
					levelBaseline,
					versionPinned,
				)
				g.Expect(k8sClient.Update(ctx, current)).To(Succeed())
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			By("The watch should trigger reconciliation automatically.")
			Eventually(func(g Gomega) {
				expectLabels(g, levelBaseline, versionPinned, levelBaseline, versionPinned, levelBaseline, versionPinned)
			}, 10*time.Second, 100*time.Millisecond).Should(Succeed())

			By("Introduce drift using the direct test client to delete labels.")
			Eventually(func(g Gomega) {
				updateNamespaceLabels(ctx, g, targetNamespace, func(labels map[string]string) {
					for key := range podSecurityLabels(
						levelBaseline,
						versionPinned,
						levelBaseline,
						versionPinned,
						levelBaseline,
						versionPinned,
					) {
						delete(labels, key)
					}
				})
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			By("The watch should trigger reconciliation automatically.")
			Eventually(func(g Gomega) {
				expectLabels(g, levelBaseline, versionPinned, levelBaseline, versionPinned, levelBaseline, versionPinned)
			}, 10*time.Second, 100*time.Millisecond).Should(Succeed())

			By("The namespace should not be written again once it is compliant.")
			settled := getNamespace(ctx, Default, targetNamespace)
			Consistently(func(g Gomega) {
				g.Expect(getNamespace(ctx, g, targetNamespace).ResourceVersion).To(Equal(settled.ResourceVersion))
			}, time.Second, 100*time.Millisecond).Should(Succeed())

			// Stop the manager before the test ends.
			cancel()
			Eventually(managerErrors, 5*time.Second).Should(Receive(BeNil()))
		})
		It("restores network policies that are deleted or edited", func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const targetNamespace = "security-network-watch-test"

			// The labels already match, so only NetworkPolicy events can trigger the later reconciles.
			Expect(k8sClient.Create(ctx, newManagedNamespace(
				targetNamespace,
				podSecurityLabels(
					levelRestricted,
					versionLatest,
					levelRestricted,
					versionLatest,
					levelRestricted,
					versionLatest,
				),
			))).To(Succeed())
			managerErrors := startManager(ctx)

			expectRestored := func() {
				GinkgoHelper()
				Eventually(func(g Gomega) {
					expectNetworkPolicies(ctx, g, targetNamespace)
				}, 5*time.Second, 100*time.Millisecond).Should(Succeed())
			}

			By("Waiting for the network policies to be created and the controller to go idle")
			expectRestored()
			Consistently(func(g Gomega) {
				expectNetworkPolicies(ctx, g, targetNamespace)
			}, time.Second, 100*time.Millisecond).Should(Succeed())

			for _, name := range []string{defaultDenyName, allowIngressName, allowEgressName} {
				By("Deleting only " + name)
				Expect(k8sClient.Delete(ctx, getNetworkPolicy(ctx, Default, targetNamespace, name))).To(Succeed())
				expectRestored()
			}

			By("Editing the spec and removing the managed-by label and owner")
			edited := getNetworkPolicy(ctx, Default, targetNamespace, allowIngressName)
			edited.Labels = nil
			edited.OwnerReferences = nil
			edited.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
			Expect(k8sClient.Update(ctx, edited)).To(Succeed())
			expectRestored()

			cancel()
			Eventually(managerErrors, 5*time.Second).Should(Receive(BeNil()))
		})
		It("deletes network policies that are no longer wanted", func() {
			const (
				targetNamespace = "security-network-cleanup-test"
				unrelatedName   = "unrelated"
			)

			By("Creating the namespace with an unrelated network policy")
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			Expect(k8sClient.Create(ctx, &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: unrelatedName, Namespace: targetNamespace},
			})).To(Succeed())
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			expectNetworkPolicies(ctx, Default, targetNamespace)

			By("Removing the allow rules")
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"ingress":null,"egress":null}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(defaultDenyName, unrelatedName))

			By("Removing the network policy configuration")
			patchPolicy(ctx, `{"spec":{"networkPolicy":null}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(unrelatedName))
		})
		It("corrects drift in any namespace that the selector matches", func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const targetNamespace = "security-custom-selector-test"

			By("Selecting namespaces by a label other than the managed label")
			patchPolicy(ctx, fmt.Sprintf(
				`{"spec":{"namespaceSelector":{"matchLabels":{%q:null,"environment":"custom"}}}}`,
				managedLabel,
			))
			managerErrors := startManager(ctx)

			By("Securing a namespace created after the controller started")
			Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name:   targetNamespace,
				Labels: map[string]string{"environment": "custom"},
			}})).To(Succeed())
			expectSecured := func() {
				GinkgoHelper()
				Eventually(func(g Gomega) {
					expectNetworkPolicies(ctx, g, targetNamespace)
					expectPodSecurityLabels(
						g,
						getNamespace(ctx, g, targetNamespace),
						levelRestricted,
						versionLatest,
						levelRestricted,
						versionLatest,
						levelRestricted,
						versionLatest,
					)
				}, 5*time.Second, 100*time.Millisecond).Should(Succeed())
			}
			expectSecured()

			By("Restoring a deleted network policy")
			Expect(k8sClient.Delete(
				ctx,
				getNetworkPolicy(ctx, Default, targetNamespace, defaultDenyName),
			)).To(Succeed())
			expectSecured()

			By("Restoring a changed label")
			Eventually(func(g Gomega) {
				updateNamespaceLabels(ctx, g, targetNamespace, func(labels map[string]string) {
					labels[enforceLevelLabel] = levelBaseline
				})
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())
			expectSecured()

			cancel()
			Eventually(managerErrors, 5*time.Second).Should(Receive(BeNil()))
		})
		It("removes its network policies when a namespace stops matching", func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const (
				targetNamespace = "security-unmatched-test"
				unrelatedName   = "unrelated"
			)
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())

			By("Creating an unrelated network policy that has the managed-by label")
			Expect(k8sClient.Create(ctx, &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:      unrelatedName,
					Namespace: targetNamespace,
					Labels:    map[string]string{managedByLabel: resourceName},
				},
			})).To(Succeed())

			managerErrors := startManager(ctx)
			Eventually(func(g Gomega) {
				expectNetworkPolicies(ctx, g, targetNamespace)
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			By("Removing the label that the policy selects")
			Eventually(func(g Gomega) {
				updateNamespaceLabels(ctx, g, targetNamespace, func(labels map[string]string) {
					delete(labels, managedLabel)
				})
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			Eventually(func() []string {
				return networkPolicyNames(ctx, targetNamespace)
			}, 5*time.Second, 100*time.Millisecond).Should(ConsistOf(unrelatedName))

			By("Keeping the pod security labels")
			expectPodSecurityLabels(
				Default,
				getNamespace(ctx, Default, targetNamespace),
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
			)

			cancel()
			Eventually(managerErrors, 5*time.Second).Should(Receive(BeNil()))
		})
		It("removes its network policies when the selector changes", func() {
			const targetNamespace = "security-selector-change-test"
			namespace := newManagedNamespace(targetNamespace)
			Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
			// AfterEach uses the changed selector, so it does not find this namespace.
			DeferCleanup(func() {
				Expect(k8sClient.Delete(ctx, namespace)).To(Succeed())
			})
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			expectNetworkPolicies(ctx, Default, targetNamespace)

			patchPolicy(ctx, `{"spec":{"namespaceSelector":{"matchLabels":{"environment":"none"}}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).To(BeEmpty())
		})
		It("does not recreate network policies while the policy is being deleted", func() {
			const targetNamespace = "security-policy-deletion-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())

			// envtest has no garbage collector, so the policy stays in foreground deletion until this removes the finalizer.
			DeferCleanup(func() {
				patchPolicy(ctx, `{"metadata":{"finalizers":null}}`)
			})
			Expect(k8sClient.Delete(
				ctx,
				getClusterSecurityPolicy(ctx, Default, typeNamespacedName),
				client.PropagationPolicy(metav1.DeletePropagationForeground),
			)).To(Succeed())

			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).To(BeEmpty())
		})
		It("does not overwrite network policies owned by another policy", func() {
			const targetNamespace = "security-overlap-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			By("Reconciling a second policy with different rules for the same namespace")
			other := &securityv1alpha1.ClusterSecurityPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "overlapping"},
				Spec:       *getClusterSecurityPolicy(ctx, Default, typeNamespacedName).Spec.DeepCopy(),
			}
			other.Spec.NetworkPolicy.Ingress = []networkingv1.NetworkPolicyIngressRule{{}}
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			DeferCleanup(func() {
				Expect(k8sClient.Delete(ctx, other)).To(Succeed())
			})

			otherName := types.NamespacedName{Name: other.Name}
			Expect(tryReconcilePolicy(ctx, k8sClient, otherName)).To(MatchError(ContainSubstring("already managed by")))
			expectNotReady(ctx, otherName, "NetworkPolicyFailed")
			expectNetworkPolicies(ctx, Default, targetNamespace)
		})
		It("removes default-deny before the allow rules", func() {
			const targetNamespace = "security-removal-order-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			var deleted []string
			recordingClient := newDeleteInterceptedClient(func(networkPolicy client.Object) error {
				deleted = append(deleted, networkPolicy.GetName())
				return nil
			})
			patchPolicy(ctx, `{"spec":{"networkPolicy":null}}`)
			reconcilePolicy(ctx, recordingClient, typeNamespacedName)
			Expect(deleted).To(HaveLen(3))
			Expect(deleted[0]).To(Equal(defaultDenyName))
		})
		DescribeTable("keeps the allow rules if default-deny cannot be deleted",
			func(targetNamespace, patch string) {
				namespace := newManagedNamespace(targetNamespace)
				Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
				DeferCleanup(func() {
					Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, namespace))).To(Succeed())
				})
				reconcilePolicy(ctx, k8sClient, typeNamespacedName)

				failingClient := newDeleteInterceptedClient(func(networkPolicy client.Object) error {
					if networkPolicy.GetName() == defaultDenyName {
						return fmt.Errorf("simulated delete failure")
					}
					return nil
				})
				patchPolicy(ctx, patch)
				Expect(tryReconcilePolicy(ctx, failingClient, typeNamespacedName)).
					To(MatchError(ContainSubstring("simulated delete failure")))
				Expect(networkPolicyNames(ctx, targetNamespace)).
					To(ConsistOf(defaultDenyName, allowIngressName, allowEgressName))
				expectNotReady(ctx, typeNamespacedName, "NetworkPolicyFailed")

				reconcilePolicy(ctx, k8sClient, typeNamespacedName)
				Expect(networkPolicyNames(ctx, targetNamespace)).To(BeEmpty())
			},
			Entry("when networkPolicy is removed", "security-removal-failure-test",
				`{"spec":{"networkPolicy":null}}`),
			Entry("when the namespace stops matching", "security-unmatched-failure-test",
				`{"spec":{"namespaceSelector":{"matchLabels":{"environment":"none"}}}}`),
		)
		It("relaxes default-deny even if an allow rule is rejected", func() {
			const targetNamespace = "security-relax-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			const rejectedEgress = `"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/99"}}]}]`
			By("Allowing one direction")
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"defaultDeny":{"egress":false},`+rejectedEgress+`}}}`)
			Expect(tryReconcilePolicy(ctx, k8sClient, typeNamespacedName)).NotTo(Succeed())
			Expect(getNetworkPolicy(ctx, Default, targetNamespace, defaultDenyName).Spec.PolicyTypes).
				To(ConsistOf(networkingv1.PolicyTypeIngress))

			By("Turning default-deny off")
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"defaultDeny":null}}}`)
			Expect(tryReconcilePolicy(ctx, k8sClient, typeNamespacedName)).NotTo(Succeed())
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(allowIngressName, allowEgressName))
			expectNotReady(ctx, typeNamespacedName, "NetworkPolicyFailed")
		})
		It("can swap the direction that default-deny applies to", func() {
			const targetNamespace = "security-swap-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"defaultDeny":{"ingress":true,"egress":false}}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"defaultDeny":{"ingress":false,"egress":true}}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(getNetworkPolicy(ctx, Default, targetNamespace, defaultDenyName).Spec.PolicyTypes).
				To(ConsistOf(networkingv1.PolicyTypeEgress))
		})
		It("reports not ready if it cannot check for network policies to remove", func() {
			failingClient := newInterceptedClient(interceptor.Funcs{
				List: func(
					ctx context.Context,
					c client.WithWatch,
					list client.ObjectList,
					opts ...client.ListOption,
				) error {
					if _, ok := list.(*networkingv1.NetworkPolicyList); ok {
						return fmt.Errorf("simulated list failure")
					}
					return c.List(ctx, list, opts...)
				},
			})
			Expect(tryReconcilePolicy(ctx, failingClient, typeNamespacedName)).
				To(MatchError(ContainSubstring("simulated list failure")))
			expectNotReady(ctx, typeNamespacedName, "NetworkPolicyFailed")
		})
		It("removes its network policies even if their managed-by label was removed", func() {
			const targetNamespace = "security-label-removed-test"
			namespace := newManagedNamespace(targetNamespace)
			Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
			DeferCleanup(func() {
				Expect(k8sClient.Delete(ctx, namespace)).To(Succeed())
			})
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			networkPolicy := getNetworkPolicy(ctx, Default, targetNamespace, defaultDenyName)
			networkPolicy.Labels = nil
			Expect(k8sClient.Update(ctx, networkPolicy)).To(Succeed())
			updateNamespaceLabels(ctx, Default, targetNamespace, func(labels map[string]string) {
				delete(labels, managedLabel)
			})
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).To(BeEmpty())
		})
		It("retries without reporting a failure when its cache is out of date", func() {
			const targetNamespace = "security-stale-cache-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			before := getClusterSecurityPolicy(ctx, Default, typeNamespacedName)

			staleClient := newInterceptedClient(interceptor.Funcs{
				Get: func(
					ctx context.Context,
					c client.WithWatch,
					key client.ObjectKey,
					obj client.Object,
					opts ...client.GetOption,
				) error {
					if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
						return errors.NewNotFound(networkingv1.Resource("networkpolicies"), key.Name)
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			reconciler := &ClusterSecurityPolicyReconciler{Client: staleClient, Scheme: staleClient.Scheme()}
			result, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: typeNamespacedName})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			Expect(getClusterSecurityPolicy(ctx, Default, typeNamespacedName).Status).To(Equal(before.Status))
		})
		It("does not update network policies for rules that omit the protocol", func() {
			const targetNamespace = "security-protocol-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			patchPolicy(ctx, `{"spec":{"networkPolicy":{
				"ingress":[{"ports":[{"port":443}]}],
				"egress":[{"ports":[{"port":5432}]}]
			}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			updates := 0
			countingClient := newInterceptedClient(interceptor.Funcs{
				Update: func(
					ctx context.Context,
					c client.WithWatch,
					obj client.Object,
					opts ...client.UpdateOption,
				) error {
					updates++
					return c.Update(ctx, obj, opts...)
				},
			})
			reconcilePolicy(ctx, countingClient, typeNamespacedName)
			Expect(updates).To(BeZero())
		})
		It("does not open a namespace that another policy isolates", func() {
			const targetNamespace = "security-additive-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"ingress":null,"egress":null}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(defaultDenyName))

			otherName := createOverlappingPolicy(ctx, "allow-all-ingress", securityv1alpha1.NetworkPolicy{
				Ingress: []networkingv1.NetworkPolicyIngressRule{{}},
			})
			Expect(tryReconcilePolicy(ctx, k8sClient, otherName)).
				To(MatchError(ContainSubstring("already managed by")))
			expectNotReady(ctx, otherName, "NetworkPolicyFailed")
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(defaultDenyName))

			By("Not affecting the first policy")
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
		})
		It("leaves one policy in charge if two already manage network policies in a namespace", func() {
			const targetNamespace = "security-shared-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"ingress":null,"egress":null}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)

			// This name sorts before the other policy's name, so this policy keeps the namespace.
			otherName := createOverlappingPolicy(ctx, "a-policy", securityv1alpha1.NetworkPolicy{
				Ingress: newIngressRules(),
			})
			shared := &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:      allowIngressName,
					Namespace: targetNamespace,
					Labels:    map[string]string{managedByLabel: otherName.Name},
				},
			}
			Expect(ctrl.SetControllerReference(
				getClusterSecurityPolicy(ctx, Default, otherName),
				shared,
				k8sClient.Scheme(),
			)).To(Succeed())
			Expect(k8sClient.Create(ctx, shared)).To(Succeed())

			Expect(tryReconcilePolicy(ctx, k8sClient, typeNamespacedName)).NotTo(Succeed())
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(allowIngressName))
			reconcilePolicy(ctx, k8sClient, otherName)
			Expect(getNetworkPolicy(ctx, Default, targetNamespace, allowIngressName).Spec.Ingress).
				To(Equal(newIngressRules()))
		})
		It("leaves pod security labels alone when podSecurity is omitted", func() {
			const targetNamespace = "security-unmanaged-labels-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(
				targetNamespace,
				map[string]string{enforceLevelLabel: levelRestricted},
			))).To(Succeed())
			before := getNamespace(ctx, Default, targetNamespace).Labels

			patchPolicy(ctx, `{"spec":{"podSecurity":null}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(getNamespace(ctx, Default, targetNamespace).Labels).To(Equal(before))
			expectNetworkPolicies(ctx, Default, targetNamespace)
		})
		It("does not lower pod security while another policy is invalid", func() {
			const targetNamespace = "security-invalid-other-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(
				targetNamespace,
				podSecurityLabels(
					levelRestricted,
					versionPinned,
					levelBaseline,
					versionLatest,
					levelBaseline,
					versionLatest,
				),
			))).To(Succeed())
			createOverlappingPolicy(ctx, "mistyped", securityv1alpha1.NetworkPolicy{})
			patchPolicy(ctx, `{"spec":{"podSecurity":{"enforce":{"level":"baseline"}}}}`)

			invalidClient := newInterceptedClient(interceptor.Funcs{
				List: func(
					ctx context.Context,
					c client.WithWatch,
					list client.ObjectList,
					opts ...client.ListOption,
				) error {
					err := c.List(ctx, list, opts...)
					if policies, ok := list.(*securityv1alpha1.ClusterSecurityPolicyList); ok {
						for i := range policies.Items {
							if policies.Items[i].Name == "mistyped" {
								policies.Items[i].Spec.NamespaceSelector = metav1.LabelSelector{
									MatchExpressions: []metav1.LabelSelectorRequirement{{Key: managedLabel, Operator: "in"}},
								}
							}
						}
					}
					return err
				},
			})

			By("Keeping the stricter enforce level, but still raising the others")
			reconcilePolicy(ctx, invalidClient, typeNamespacedName)
			expectPodSecurityLabels(
				Default,
				getNamespace(ctx, Default, targetNamespace),
				levelRestricted,
				versionPinned,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
			)

			By("Applying the policy as written once every policy is valid")
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			expectPodSecurityLabels(
				Default,
				getNamespace(ctx, Default, targetNamespace),
				levelBaseline,
				versionLatest,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
			)
		})
		It("applies the strictest pod security of overlapping policies", func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const targetNamespace = "security-strictest-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())

			By("Creating two policies that are each stricter for some modes")
			policy := getClusterSecurityPolicy(ctx, Default, typeNamespacedName)
			policy.Spec.PodSecurity = newPodSecurity(
				levelBaseline,
				versionLatest,
				levelRestricted,
				versionPinned,
				levelBaseline,
				versionLatest,
			)
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())

			other := &securityv1alpha1.ClusterSecurityPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "stricter"},
				Spec: securityv1alpha1.ClusterSecurityPolicySpec{
					NamespaceSelector: policy.Spec.NamespaceSelector,
					PodSecurity: newPodSecurity(
						levelRestricted,
						versionPinned,
						levelRestricted,
						versionLatest,
						levelPrivileged,
						versionLatest,
					),
				},
			}
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), other))).To(Succeed())
			})
			managerErrors := startManager(ctx)

			By("Using the strictest setting for each mode")
			Eventually(func(g Gomega) {
				expectPodSecurityLabels(
					g,
					getNamespace(ctx, g, targetNamespace),
					levelRestricted,
					versionPinned,
					levelRestricted,
					versionLatest,
					levelBaseline,
					versionLatest,
				)
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			By("Not fighting over the labels")
			settled := getNamespace(ctx, Default, targetNamespace)
			Consistently(func(g Gomega) {
				g.Expect(getNamespace(ctx, g, targetNamespace).ResourceVersion).To(Equal(settled.ResourceVersion))
			}, time.Second, 100*time.Millisecond).Should(Succeed())

			By("Following the remaining policy when the other one is deleted")
			Expect(k8sClient.Delete(ctx, other)).To(Succeed())
			Eventually(func(g Gomega) {
				expectPodSecurityLabels(
					g,
					getNamespace(ctx, g, targetNamespace),
					levelBaseline,
					versionLatest,
					levelRestricted,
					versionPinned,
					levelBaseline,
					versionLatest,
				)
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			cancel()
			Eventually(managerErrors, 5*time.Second).Should(Receive(BeNil()))
		})
		It("never applies to kube-system or the operator's own namespace", func() {
			const operatorNamespace = "security-operator-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(operatorNamespace))).To(Succeed())

			By("Creating network policies there, as a version without this protection would have")
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			expectNetworkPolicies(ctx, Default, operatorNamespace)

			By("Making the policy select kube-system")
			updateNamespaceLabels(ctx, Default, metav1.NamespaceSystem, func(labels map[string]string) {
				labels[managedLabel] = managedValue
			})
			// AfterEach deletes the selected namespaces, so kube-system must stop matching before it runs.
			defer updateNamespaceLabels(ctx, Default, metav1.NamespaceSystem, func(labels map[string]string) {
				delete(labels, managedLabel)
			})

			reconciler := &ClusterSecurityPolicyReconciler{
				Client:            k8sClient,
				Scheme:            k8sClient.Scheme(),
				OperatorNamespace: operatorNamespace,
			}
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: typeNamespacedName})
			Expect(err).NotTo(HaveOccurred())

			Expect(networkPolicyNames(ctx, operatorNamespace)).To(BeEmpty())
			Expect(networkPolicyNames(ctx, metav1.NamespaceSystem)).To(BeEmpty())
			Expect(getNamespace(ctx, Default, metav1.NamespaceSystem).Labels).NotTo(HaveKey(enforceLevelLabel))
		})
		It("carries on and reports the failure when one namespace cannot be patched", func() {
			const (
				failingNamespace = "security-patch-failure-a"
				healthyNamespace = "security-patch-failure-b"
			)
			for _, name := range []string{failingNamespace, healthyNamespace} {
				Expect(k8sClient.Create(ctx, newManagedNamespace(name))).To(Succeed())
			}

			failingClient := newInterceptedClient(interceptor.Funcs{
				Patch: func(
					ctx context.Context,
					c client.WithWatch,
					obj client.Object,
					patch client.Patch,
					opts ...client.PatchOption,
				) error {
					if obj.GetName() == failingNamespace {
						return fmt.Errorf("simulated patch failure")
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			})

			By("Returning the error so that the reconcile is retried")
			Expect(tryReconcilePolicy(ctx, failingClient, typeNamespacedName)).
				To(MatchError(ContainSubstring("simulated patch failure")))
			expectNotReady(ctx, typeNamespacedName, "PartiallyApplied")

			By("Still securing the other namespace")
			expectPodSecurityLabels(
				Default,
				getNamespace(ctx, Default, healthyNamespace),
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
				levelRestricted,
				versionLatest,
			)
		})
		It("carries on and reports the failure when one namespace rejects network policies", func() {
			const (
				failingNamespace = "security-network-failure-a"
				healthyNamespace = "security-network-failure-b"
			)
			for _, name := range []string{failingNamespace, healthyNamespace} {
				Expect(k8sClient.Create(ctx, newManagedNamespace(name))).To(Succeed())
			}

			failingClient := newInterceptedClient(interceptor.Funcs{
				Create: func(
					ctx context.Context,
					c client.WithWatch,
					obj client.Object,
					opts ...client.CreateOption,
				) error {
					if obj.GetNamespace() == failingNamespace {
						return fmt.Errorf("simulated create failure")
					}
					return c.Create(ctx, obj, opts...)
				},
			})

			Expect(tryReconcilePolicy(ctx, failingClient, typeNamespacedName)).
				To(MatchError(ContainSubstring("simulated create failure")))
			expectNotReady(ctx, typeNamespacedName, "NetworkPolicyFailed")
			expectNetworkPolicies(ctx, Default, healthyNamespace)
		})
		It("does not apply default-deny until the allow rules are accepted", func() {
			const targetNamespace = "security-network-order-test"
			Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())

			By("Using an egress rule that the CRD accepts but NetworkPolicy validation rejects")
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/99"}}]}]}}}`)
			Expect(tryReconcilePolicy(ctx, k8sClient, typeNamespacedName)).NotTo(Succeed())
			Expect(networkPolicyNames(ctx, targetNamespace)).To(ConsistOf(allowIngressName))
			expectNotReady(ctx, typeNamespacedName, "NetworkPolicyFailed")

			By("Correcting the rule")
			patchPolicy(ctx, `{"spec":{"networkPolicy":{"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}}}`)
			reconcilePolicy(ctx, k8sClient, typeNamespacedName)
			Expect(networkPolicyNames(ctx, targetNamespace)).
				To(ConsistOf(allowIngressName, allowEgressName, defaultDenyName))
		})
		DescribeTable("does not apply an invalid policy stored before the CRD rejected it",
			func(targetNamespace string, invalidate func(spec *securityv1alpha1.ClusterSecurityPolicySpec)) {
				Expect(k8sClient.Create(ctx, newManagedNamespace(targetNamespace))).To(Succeed())

				invalidClient := newInterceptedClient(interceptor.Funcs{
					Get: func(
						ctx context.Context,
						c client.WithWatch,
						key client.ObjectKey,
						obj client.Object,
						opts ...client.GetOption,
					) error {
						err := c.Get(ctx, key, obj, opts...)
						if policy, ok := obj.(*securityv1alpha1.ClusterSecurityPolicy); ok {
							invalidate(&policy.Spec)
						}
						return err
					},
				})
				reconcilePolicy(ctx, invalidClient, typeNamespacedName)

				expectNotReady(ctx, typeNamespacedName, "InvalidPolicy")
				Expect(getNamespace(ctx, Default, targetNamespace).Labels).NotTo(HaveKey(enforceVersionLabel))
				Expect(networkPolicyNames(ctx, targetNamespace)).To(BeEmpty())
			},
			Entry("empty selector", "security-empty-selector-test",
				func(spec *securityv1alpha1.ClusterSecurityPolicySpec) {
					spec.NamespaceSelector = metav1.LabelSelector{}
				}),
			Entry("missing level", "security-missing-level-test",
				func(spec *securityv1alpha1.ClusterSecurityPolicySpec) {
					spec.PodSecurity.Enforce.Level = ""
				}),
		)
	})

	DescribeTable("strictestMode",
		func(levelA, versionA, levelB, versionB, expectedLevel, expectedVersion string) {
			a := securityv1alpha1.PodSecurityMode{Level: levelA, Version: versionA}
			b := securityv1alpha1.PodSecurityMode{Level: levelB, Version: versionB}
			expected := securityv1alpha1.PodSecurityMode{Level: expectedLevel, Version: expectedVersion}
			Expect(strictestMode(a, b)).To(Equal(expected))
			Expect(strictestMode(b, a)).To(Equal(expected), "the order must not matter")
		},
		Entry("baseline beats privileged",
			levelPrivileged, versionLatest, levelBaseline, versionLatest, levelBaseline, versionLatest),
		Entry("restricted beats baseline, even with an older version",
			levelBaseline, versionLatest, levelRestricted, versionPinned, levelRestricted, versionPinned),
		Entry("latest beats a pinned version",
			levelBaseline, versionPinned, levelBaseline, versionLatest, levelBaseline, versionLatest),
		Entry("versions are compared as numbers",
			levelBaseline, "v1.9", levelBaseline, "v1.10", levelBaseline, "v1.10"),
	)

	Context("When validating a resource", func() {
		selector := metav1.LabelSelector{MatchLabels: map[string]string{managedLabel: managedValue}}

		DescribeTable("rejects invalid specs",
			func(spec, message string) {
				policy := parsePolicy(`{
					"apiVersion": "security.invariant.dev/v1alpha1",
					"kind": "ClusterSecurityPolicy",
					"metadata": {"name": "invalid"},
					"spec": ` + spec + `}`)
				err := k8sClient.Create(ctx, policy, client.DryRunAll)
				Expect(errors.IsInvalid(err)).To(BeTrue(), "unexpected result: %v", err)
				Expect(err).To(MatchError(ContainSubstring(message)))
			},
			Entry("empty selector", `{"namespaceSelector":{}}`, "namespaceSelector must not be empty"),
			Entry("selector with empty fields",
				`{"namespaceSelector":{"matchLabels":{},"matchExpressions":[]}}`,
				"namespaceSelector must not be empty"),
			Entry("selector with a mistyped operator",
				`{"namespaceSelector":{"matchExpressions":[{"key":"a","operator":"in","values":["b"]}]}}`,
				"operator must be In, NotIn, Exists or DoesNotExist"),
			Entry("selector without the values it needs",
				`{"namespaceSelector":{"matchExpressions":[{"key":"a","operator":"In"}]}}`,
				"values must be set for In and NotIn"),
			Entry("selector with values it cannot use",
				`{"namespaceSelector":{"matchExpressions":[{"key":"a","operator":"Exists","values":["b"]}]}}`,
				"values must be set for In and NotIn"),
			Entry("mode without a level",
				`{"namespaceSelector":{"matchLabels":{"a":"b"}},"podSecurity":{"enforce":{"version":"v1.34"}}}`,
				"spec.podSecurity.enforce.level"),
			Entry("version with a leading zero",
				`{"namespaceSelector":{"matchLabels":{"a":"b"}},"podSecurity":{"enforce":{"level":"baseline","version":"v1.034"}}}`,
				"spec.podSecurity.enforce.version"),
		)

		It("accepts every selector operator", func() {
			Expect(k8sClient.Create(ctx, parsePolicy(`{
				"apiVersion": "security.invariant.dev/v1alpha1",
				"kind": "ClusterSecurityPolicy",
				"metadata": {"name": "operators"},
				"spec": {"namespaceSelector": {"matchExpressions": [
					{"key": "a", "operator": "In", "values": ["b"]},
					{"key": "c", "operator": "NotIn", "values": ["d"]},
					{"key": "e", "operator": "Exists"},
					{"key": "f", "operator": "DoesNotExist"}
				]}}}`), client.DryRunAll)).To(Succeed())
		})

		It("accepts a Go client that sets only the selector, without adding defaults", func() {
			policy := &securityv1alpha1.ClusterSecurityPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "defaults"},
				Spec:       securityv1alpha1.ClusterSecurityPolicySpec{NamespaceSelector: selector},
			}
			Expect(k8sClient.Create(ctx, policy, client.DryRunAll)).To(Succeed())
			Expect(policy.Spec.PodSecurity).To(BeZero())
			Expect(policy.Spec.NetworkPolicy).To(BeZero())
		})

		It("fills in the modes that podSecurity leaves out", func() {
			policy := &securityv1alpha1.ClusterSecurityPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "defaults"},
				Spec: securityv1alpha1.ClusterSecurityPolicySpec{
					NamespaceSelector: selector,
					PodSecurity: securityv1alpha1.PodSecurity{
						Warn: securityv1alpha1.PodSecurityMode{Level: levelBaseline},
					},
				},
			}
			Expect(k8sClient.Create(ctx, policy, client.DryRunAll)).To(Succeed())
			Expect(policy.Spec.PodSecurity).To(Equal(newPodSecurity(
				levelBaseline,
				versionLatest,
				levelRestricted,
				versionLatest,
				levelBaseline,
				versionLatest,
			)))
		})

		It("accepts a Go client that sets only ingress rules", func() {
			policy := &securityv1alpha1.ClusterSecurityPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "ingress-only"},
				Spec: securityv1alpha1.ClusterSecurityPolicySpec{
					NamespaceSelector: selector,
					NetworkPolicy:     securityv1alpha1.NetworkPolicy{Ingress: newIngressRules()},
				},
			}
			Expect(k8sClient.Create(ctx, policy, client.DryRunAll)).To(Succeed())
			Expect(policy.Spec.NetworkPolicy.DefaultDeny).To(BeZero())
		})

		It("is cluster-scoped", func() {
			namespaced, err := k8sClient.IsObjectNamespaced(&securityv1alpha1.ClusterSecurityPolicy{})
			Expect(err).NotTo(HaveOccurred())
			Expect(namespaced).To(BeFalse())
		})

		It("rejects names that are too long to be a label value", func() {
			newPolicy := func(nameLength int) *securityv1alpha1.ClusterSecurityPolicy {
				return &securityv1alpha1.ClusterSecurityPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", nameLength)},
					Spec:       securityv1alpha1.ClusterSecurityPolicySpec{NamespaceSelector: selector},
				}
			}
			Expect(k8sClient.Create(ctx, newPolicy(63), client.DryRunAll)).To(Succeed())
			Expect(k8sClient.Create(ctx, newPolicy(64), client.DryRunAll)).
				To(MatchError(ContainSubstring("metadata.name must be at most 63 characters")))
		})

		It("accepts the sample manifests", func() {
			sampleFiles, err := filepath.Glob(filepath.Join(
				"..", "..", "config", "samples", "security_v1alpha1_clustersecuritypolicy*.yaml",
			))
			Expect(err).NotTo(HaveOccurred())

			samples := make([][]byte, 0, len(sampleFiles))
			for _, sampleFile := range sampleFiles {
				sample, err := os.ReadFile(sampleFile)
				Expect(err).NotTo(HaveOccurred())
				samples = append(samples, sample)
			}

			decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(bytes.Join(samples, []byte("\n---\n"))), 4096)
			environments := map[string]string{}
			for {
				policy := &unstructured.Unstructured{}
				err := decoder.Decode(&policy.Object)
				if err == io.EOF {
					break
				}
				Expect(err).NotTo(HaveOccurred())
				By("Checking " + policy.GetName())
				Expect(k8sClient.Create(
					ctx,
					policy,
					client.DryRunAll,
					client.FieldValidation(metav1.FieldValidationStrict),
				)).To(Succeed())

				// A different environment for each policy guarantees that no namespace matches two of them.
				environment, _, err := unstructured.NestedString(
					policy.Object,
					"spec",
					"namespaceSelector",
					"matchLabels",
					"environment",
				)
				Expect(err).NotTo(HaveOccurred())
				Expect(environment).NotTo(BeEmpty())
				Expect(environments).NotTo(HaveKey(environment))
				environments[environment] = policy.GetName()
			}
			Expect(environments).NotTo(BeEmpty())
		})
	})
})

// Helpers that take a Gomega can be used inside Eventually and Consistently by passing its g,
// or outside them by passing Default.

// newPodSecurity returns a PodSecurity with every mode set to the given level and version.
func newPodSecurity(
	enforceLevel,
	enforceVersion,
	auditLevel,
	auditVersion,
	warnLevel,
	warnVersion string,
) securityv1alpha1.PodSecurity {
	return securityv1alpha1.PodSecurity{
		Enforce: securityv1alpha1.PodSecurityMode{Level: enforceLevel, Version: enforceVersion},
		Audit:   securityv1alpha1.PodSecurityMode{Level: auditLevel, Version: auditVersion},
		Warn:    securityv1alpha1.PodSecurityMode{Level: warnLevel, Version: warnVersion},
	}
}

// podSecurityLabels returns the namespace labels that newPodSecurity should produce.
func podSecurityLabels(
	enforceLevel,
	enforceVersion,
	auditLevel,
	auditVersion,
	warnLevel,
	warnVersion string) map[string]string {
	return map[string]string{
		enforceLevelLabel:   enforceLevel,
		enforceVersionLabel: enforceVersion,
		auditLevelLabel:     auditLevel,
		auditVersionLabel:   auditVersion,
		warnLevelLabel:      warnLevel,
		warnVersionLabel:    warnVersion,
	}
}

// newManagedNamespace returns a namespace matching the test policy's selector, with any extra labels added.
func newManagedNamespace(name string, extraLabels ...map[string]string) *corev1.Namespace {
	labels := map[string]string{managedLabel: managedValue}
	for _, extra := range extraLabels {
		maps.Copy(labels, extra)
	}
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

// newPeers returns peers matching namespaces with the given access label.
func newPeers(access string) []networkingv1.NetworkPolicyPeer {
	return []networkingv1.NetworkPolicyPeer{{
		NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"access": access},
		},
	}}
}

func newTCPPorts(port int32) []networkingv1.NetworkPolicyPort {
	return []networkingv1.NetworkPolicyPort{{
		Protocol: new(corev1.ProtocolTCP),
		Port:     new(intstr.FromInt32(port)),
	}}
}

func newIngressRules() []networkingv1.NetworkPolicyIngressRule {
	return []networkingv1.NetworkPolicyIngressRule{{From: newPeers("approved"), Ports: newTCPPorts(443)}}
}

func newEgressRules() []networkingv1.NetworkPolicyEgressRule {
	return []networkingv1.NetworkPolicyEgressRule{{To: newPeers("database"), Ports: newTCPPorts(5432)}}
}

// startManager runs the controller in a real manager until ctx is cancelled, and returns once its cache has synced.
// The manager's result is sent on the returned channel.
func startManager(ctx context.Context) <-chan error {
	GinkgoHelper()
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 k8sClient.Scheme(),
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		// Controller names must be unique per process, but several tests start this controller.
		Controller: config.Controller{SkipNameValidation: new(true)},
	})
	Expect(err).NotTo(HaveOccurred())

	reconciler := &ClusterSecurityPolicyReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}
	Expect(reconciler.SetupWithManager(mgr)).To(Succeed())

	managerErrors := make(chan error, 1)
	go func() {
		managerErrors <- mgr.Start(ctx)
	}()

	Eventually(func() bool {
		return mgr.GetCache().WaitForCacheSync(ctx)
	}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
	return managerErrors
}

// newInterceptedClient returns a client for the test API server that calls the given functions.
func newInterceptedClient(funcs interceptor.Funcs) client.Client {
	GinkgoHelper()
	baseClient, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
	Expect(err).NotTo(HaveOccurred())
	return interceptor.NewClient(baseClient, funcs)
}

// newDeleteInterceptedClient returns a client that calls beforeDelete for each NetworkPolicy it is asked to delete,
// and does not delete it if that returns an error.
func newDeleteInterceptedClient(beforeDelete func(networkPolicy client.Object) error) client.Client {
	GinkgoHelper()
	return newInterceptedClient(interceptor.Funcs{
		Delete: func(
			ctx context.Context,
			c client.WithWatch,
			obj client.Object,
			opts ...client.DeleteOption,
		) error {
			if err := beforeDelete(obj); err != nil {
				return err
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
}

// createOverlappingPolicy creates a policy that selects the same namespaces as the test policy, sets only
// networkPolicy, and is deleted when the test ends.
func createOverlappingPolicy(
	ctx context.Context,
	name string,
	networkPolicy securityv1alpha1.NetworkPolicy,
) types.NamespacedName {
	GinkgoHelper()
	policy := &securityv1alpha1.ClusterSecurityPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: securityv1alpha1.ClusterSecurityPolicySpec{
			NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{managedLabel: managedValue}},
			NetworkPolicy:     networkPolicy,
		},
	}
	Expect(k8sClient.Create(ctx, policy)).To(Succeed())
	DeferCleanup(func() {
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
	})
	return types.NamespacedName{Name: name}
}

// tryReconcilePolicy runs a single reconcile of the policy using the given client, and returns its error.
func tryReconcilePolicy(ctx context.Context, c client.Client, policy types.NamespacedName) error {
	reconciler := &ClusterSecurityPolicyReconciler{Client: c, Scheme: c.Scheme()}
	_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: policy})
	return err
}

// reconcilePolicy runs a single reconcile of the policy using the given client, and expects it to succeed.
func reconcilePolicy(ctx context.Context, c client.Client, policy types.NamespacedName) {
	GinkgoHelper()
	Expect(tryReconcilePolicy(ctx, c, policy)).To(Succeed())
}

// patchPolicy applies a JSON merge patch to the test policy.
func patchPolicy(ctx context.Context, patch string) {
	GinkgoHelper()
	policy := &securityv1alpha1.ClusterSecurityPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: resourceName},
	}
	Expect(k8sClient.Patch(ctx, policy, client.RawPatch(types.MergePatchType, []byte(patch)))).To(Succeed())
}

// parsePolicy parses a YAML or JSON manifest without dropping unknown or missing fields.
func parsePolicy(manifest string) *unstructured.Unstructured {
	GinkgoHelper()
	policy := &unstructured.Unstructured{}
	Expect(yaml.Unmarshal([]byte(manifest), &policy.Object)).To(Succeed())
	return policy
}

// expectNotReady checks that the policy's latest generation is reported as not ready for the given reason.
func expectNotReady(ctx context.Context, namespacedName types.NamespacedName, reason string) {
	GinkgoHelper()
	policy := getClusterSecurityPolicy(ctx, Default, namespacedName)
	Expect(policy.Status.ObservedGeneration).To(Equal(policy.Generation))
	ready := meta.FindStatusCondition(policy.Status.Conditions, "Ready")
	Expect(ready).NotTo(BeNil())
	Expect(ready.Status).To(Equal(metav1.ConditionFalse))
	Expect(ready.Reason).To(Equal(reason))
}

func networkPolicyNames(ctx context.Context, namespace string) []string {
	GinkgoHelper()
	list := &networkingv1.NetworkPolicyList{}
	Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		names = append(names, item.Name)
	}
	return names
}

func getNamespace(ctx context.Context, g Gomega, name string) *corev1.Namespace {
	GinkgoHelper()
	namespace := &corev1.Namespace{}
	g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name}, namespace)).To(Succeed())
	return namespace
}

func getClusterSecurityPolicy(
	ctx context.Context,
	g Gomega,
	namespacedName types.NamespacedName,
) *securityv1alpha1.ClusterSecurityPolicy {
	GinkgoHelper()
	policy := &securityv1alpha1.ClusterSecurityPolicy{}
	g.Expect(k8sClient.Get(ctx, namespacedName, policy)).To(Succeed())
	return policy
}

func updateNamespaceLabels(ctx context.Context, g Gomega, name string, mutate func(labels map[string]string)) {
	GinkgoHelper()
	namespace := getNamespace(ctx, g, name)
	mutate(namespace.Labels)
	g.Expect(k8sClient.Update(ctx, namespace)).To(Succeed())
}

func expectPodSecurityLabels(
	g Gomega,
	namespace *corev1.Namespace,
	enforceLevel,
	enforceVersion,
	auditLevel,
	auditVersion,
	warnLevel,
	warnVersion string) {
	GinkgoHelper()
	for key, value := range podSecurityLabels(
		enforceLevel,
		enforceVersion,
		auditLevel,
		auditVersion,
		warnLevel,
		warnVersion,
	) {
		g.Expect(namespace.Labels).To(HaveKeyWithValue(key, value))
	}
}

func getNetworkPolicy(ctx context.Context, g Gomega, namespace, name string) *networkingv1.NetworkPolicy {
	GinkgoHelper()
	policy := &networkingv1.NetworkPolicy{}
	g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, policy)).To(Succeed())
	return policy
}

// expectNetworkPolicies checks the default-deny, ingress and egress policies the test policy should create.
func expectNetworkPolicies(ctx context.Context, g Gomega, namespace string) {
	GinkgoHelper()
	expected := map[string]networkingv1.NetworkPolicySpec{
		defaultDenyName: {
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
		allowIngressName: {
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     newIngressRules(),
		},
		allowEgressName: {
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      newEgressRules(),
		},
	}
	owner := getClusterSecurityPolicy(ctx, g, types.NamespacedName{Name: resourceName})
	for name, spec := range expected {
		policy := getNetworkPolicy(ctx, g, namespace, name)
		g.Expect(policy.Labels).To(HaveKeyWithValue(managedByLabel, resourceName))
		g.Expect(metav1.IsControlledBy(policy, owner)).To(BeTrue(), "owner of NetworkPolicy %s", name)
		g.Expect(policy.Spec).To(Equal(spec), "spec of NetworkPolicy %s", name)
	}
}
