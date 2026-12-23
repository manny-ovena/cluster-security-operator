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
	"strconv"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1alpha1 "github.com/invariant-solutions-ai/cluster-security-operator/api/v1alpha1"

	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

var _ = Describe("ClusterSecurityPolicy Controller", func() {
	Context("When reconciling a resource", func() {
		const (
			resourceName      = "test-resource"
			resourceNamespace = "default"
		)

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: resourceNamespace,
		}
		clustersecuritypolicy := &securityv1alpha1.ClusterSecurityPolicy{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind ClusterSecurityPolicy")
			err := k8sClient.Get(ctx, typeNamespacedName, clustersecuritypolicy)
			if err != nil && errors.IsNotFound(err) {
				resource := &securityv1alpha1.ClusterSecurityPolicy{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: resourceNamespace,
					},
					Spec: securityv1alpha1.ClusterSecurityPolicySpec{
						Level: "restricted",
						NamespaceSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{
								"security.invariant.dev/managed": "true",
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &securityv1alpha1.ClusterSecurityPolicy{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ClusterSecurityPolicy")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should reconcile the policy and report compliant namespaces", func() {
			By("Creating a namespace matching the policy selector")

			namespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: "security-status-test",
					Labels: map[string]string{
						"security.invariant.dev/managed":     "true",
						"pod-security.kubernetes.io/enforce": "restricted",
					},
				},
			}

			Expect(k8sClient.Create(ctx, namespace)).To(Succeed())

			resourceVersion := namespace.ResourceVersion

			By("Reconciling the created policy")

			controllerReconciler := &ClusterSecurityPolicyReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			By("Retrieve the updated namespace")

			updatedNS := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: "security-status-test",
			}, updatedNS)).To(Succeed())
			Expect(updatedNS.ResourceVersion).To(Equal(resourceVersion))

			By("Retrieving the updated policy status")

			updatedPolicy := &securityv1alpha1.ClusterSecurityPolicy{}

			Expect(k8sClient.Get(
				ctx,
				typeNamespacedName,
				updatedPolicy,
			)).To(Succeed())

			By("Verifying the namespace counts")

			Expect(updatedPolicy.Status.MatchedNamespaces).To(Equal(int32(1)))
			Expect(updatedPolicy.Status.CompliantNamespaces).To(Equal(int32(1)))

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
			Expect(readyCondition.Reason).To(Equal("ReconciliationSucceeded"))
			Expect(readyCondition.ObservedGeneration).To(
				Equal(updatedPolicy.Generation),
			)
			Expect(updatedPolicy.Spec.Level).To(Equal("restricted"))
		})
		It("restores the security level after namespace drift", func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			const (
				policyNamespace = "policy-watch-test"
				targetNamespace = "security-watch-test"
				policyName      = "restricted-workloads"
				enforceLabel    = "pod-security.kubernetes.io/enforce"
				unenforcedLabel = "environment"
			)

			// 1. Create a namespace to hold the namespaced policy CR.
			policyNS := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: policyNamespace,
				},
			}
			Expect(k8sClient.Create(ctx, policyNS)).To(Succeed())

			// 2. Create the namespace the operator will secure.
			targetNS := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: targetNamespace,
					Labels: map[string]string{
						"security.invariant.dev/managed": "true",
						enforceLabel:                     "restricted",
						unenforcedLabel:                  "staging",
					},
				},
			}
			Expect(k8sClient.Create(ctx, targetNS)).To(Succeed())

			// 3. Create the security policy.
			policy := &securityv1alpha1.ClusterSecurityPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:      policyName,
					Namespace: policyNamespace,
				},
				Spec: securityv1alpha1.ClusterSecurityPolicySpec{
					Level: "restricted",
					NamespaceSelector: metav1.LabelSelector{
						MatchLabels: map[string]string{
							"security.invariant.dev/managed": "true",
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())

			// 4. Create a real controller manager.
			mgr, err := ctrl.NewManager(cfg, ctrl.Options{
				Scheme: k8sClient.Scheme(),
				Metrics: metricsserver.Options{
					BindAddress: "0",
				},
				HealthProbeBindAddress: "0",
			})
			Expect(err).NotTo(HaveOccurred())

			reconciler := &ClusterSecurityPolicyReconciler{
				Client: mgr.GetClient(),
				Scheme: mgr.GetScheme(),
			}

			Expect(reconciler.SetupWithManager(mgr)).To(Succeed())

			// 5. Start the manager and its watches.
			managerErrors := make(chan error, 1)
			go func() {
				managerErrors <- mgr.Start(ctx)
			}()

			// Wait for the manager's cache to synchronize.
			Eventually(func() bool {
				return mgr.GetCache().WaitForCacheSync(ctx)
			}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())

			// 6. Introduce drift using the direct test client.
			var resourceVersion string
			Eventually(func(g Gomega) {
				current := &corev1.Namespace{}
				g.Expect(k8sClient.Get(
					ctx,
					types.NamespacedName{Name: targetNamespace},
					current,
				)).To(Succeed())

				current.Labels[enforceLabel] = "baseline"
				g.Expect(k8sClient.Update(ctx, current)).To(Succeed())
				// Update populates the object with the server's new ResourceVersion.
				resourceVersion = current.ResourceVersion
			}, 5*time.Second, 100*time.Millisecond).Should(Succeed())

			// 7. The watch should trigger reconciliation automatically.
			Eventually(func(g Gomega) {
				current := &corev1.Namespace{}
				g.Expect(k8sClient.Get(
					ctx,
					types.NamespacedName{Name: targetNamespace},
					current,
				)).To(Succeed())

				g.Expect(current.Labels[enforceLabel]).To(Equal("restricted"))
				g.Expect(current.Labels[unenforcedLabel]).To(Equal("staging"))
				driftVersion, err := strconv.ParseInt(resourceVersion, 10, 64)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(current.ResourceVersion).To(Equal(strconv.FormatInt(driftVersion+1, 10)))
			}, 10*time.Second, 100*time.Millisecond).Should(Succeed())

			// Stop the manager before the test ends.
			cancel()
			Eventually(managerErrors, 5*time.Second).Should(Receive(BeNil()))
		})
	})
})
