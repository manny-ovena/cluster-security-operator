//go:build e2e
// +build e2e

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

package e2e

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/invariant-solutions-ai/cluster-security-operator/test/utils"
)

// namespace where the project is deployed in
const namespace = "cluster-security-operator-system"

// serviceAccountName created for the project
const serviceAccountName = "cluster-security-operator-controller-manager"

// metricsServiceName is the name of the metrics service of the project
const metricsServiceName = "cluster-security-operator-controller-manager-metrics-service"

// metricsRoleBindingName is the name of the RBAC that will be created to allow get the metrics data
const metricsRoleBindingName = "cluster-security-operator-metrics-binding"

var _ = Describe("Manager", Ordered, func() {
	var controllerPodName string

	// Before running the tests, set up the environment by creating the namespace,
	// enforce the restricted security policy to the namespace, installing CRDs,
	// and deploying the controller.
	BeforeAll(func() {
		By("creating manager namespace")
		cmd := exec.Command("kubectl", "create", "ns", namespace)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to create namespace")

		By("labeling the namespace to enforce the restricted security policy")
		cmd = exec.Command("kubectl", "label", "--overwrite", "ns", namespace,
			"pod-security.kubernetes.io/enforce=restricted")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to label namespace with restricted policy")

		By("installing CRDs")
		cmd = exec.Command("make", "install")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to install CRDs")

		By("deploying the controller-manager")
		cmd = exec.Command("make", "deploy", fmt.Sprintf("IMG=%s", managerImage))
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to deploy the controller-manager")
	})

	// After all tests have been executed, clean up by undeploying the controller, uninstalling CRDs,
	// and deleting the namespace.
	AfterAll(func() {
		By("cleaning up the curl pod for metrics")
		cmd := exec.Command("kubectl", "delete", "pod", "curl-metrics", "-n", namespace)
		_, _ = utils.Run(cmd)

		By("undeploying the controller-manager")
		cmd = exec.Command("make", "undeploy")
		_, _ = utils.Run(cmd)

		By("uninstalling CRDs")
		cmd = exec.Command("make", "uninstall")
		_, _ = utils.Run(cmd)

		By("removing manager namespace")
		cmd = exec.Command("kubectl", "delete", "ns", namespace)
		_, _ = utils.Run(cmd)
	})

	// After each test, check for failures and collect logs, events,
	// and pod descriptions for debugging.
	AfterEach(func() {
		specReport := CurrentSpecReport()
		if specReport.Failed() {
			By("Fetching controller manager pod logs")
			cmd := exec.Command("kubectl", "logs", controllerPodName, "-n", namespace)
			controllerLogs, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Controller logs:\n %s", controllerLogs)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Controller logs: %s", err)
			}

			By("Fetching Kubernetes events")
			cmd = exec.Command("kubectl", "get", "events", "-n", namespace, "--sort-by=.lastTimestamp")
			eventsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Kubernetes events:\n%s", eventsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Kubernetes events: %s", err)
			}

			By("Fetching curl-metrics logs")
			cmd = exec.Command("kubectl", "logs", "curl-metrics", "-n", namespace)
			metricsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Metrics logs:\n %s", metricsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get curl-metrics logs: %s", err)
			}

			By("Fetching controller manager pod description")
			cmd = exec.Command("kubectl", "describe", "pod", controllerPodName, "-n", namespace)
			podDescription, err := utils.Run(cmd)
			if err == nil {
				fmt.Println("Pod description:\n", podDescription)
			} else {
				fmt.Println("Failed to describe controller pod")
			}
		}
	})

	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	Context("Manager", func() {
		It("should run successfully", func() {
			By("validating that the controller-manager pod is running as expected")
			verifyControllerUp := func(g Gomega) {
				By("getting the name of the controller-manager pod")
				cmd := exec.Command("kubectl", "get",
					"pods", "-l", "control-plane=controller-manager",
					"-o", "go-template={{ range .items }}"+
						"{{ if not .metadata.deletionTimestamp }}"+
						"{{ .metadata.name }}"+
						"{{ \"\\n\" }}{{ end }}{{ end }}",
					"-n", namespace,
				)

				podOutput, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve controller-manager pod information")
				podNames := utils.GetNonEmptyLines(podOutput)
				g.Expect(podNames).To(HaveLen(1), "expected 1 controller pod running")
				controllerPodName = podNames[0]
				g.Expect(controllerPodName).To(ContainSubstring("controller-manager"))

				By("validating the pod's status")
				cmd = exec.Command("kubectl", "get",
					"pods", controllerPodName, "-o", "jsonpath={.status.phase}",
					"-n", namespace,
				)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Running"), "Incorrect controller-manager pod status")
			}
			Eventually(verifyControllerUp).Should(Succeed())
		})

		It("should ensure the metrics endpoint is serving metrics", func() {
			By("creating a ClusterRoleBinding for the service account to allow access to metrics")
			cmd := exec.Command("kubectl", "create", "clusterrolebinding", metricsRoleBindingName,
				"--clusterrole=cluster-security-operator-metrics-reader",
				fmt.Sprintf("--serviceaccount=%s:%s", namespace, serviceAccountName),
			)
			_, err := utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create ClusterRoleBinding")

			By("validating that the metrics service is available")
			cmd = exec.Command("kubectl", "get", "service", metricsServiceName, "-n", namespace)
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Metrics service should exist")

			By("getting the service account token")
			token, err := serviceAccountToken()
			Expect(err).NotTo(HaveOccurred())
			Expect(token).NotTo(BeEmpty())

			By("ensuring the controller pod is ready")
			verifyControllerPodReady := func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "pod", controllerPodName, "-n", namespace,
					"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("True"), "Controller pod not ready")
			}
			Eventually(verifyControllerPodReady, 3*time.Minute, time.Second).Should(Succeed())

			By("verifying that the controller manager is serving the metrics server")
			verifyMetricsServerStarted := func(g Gomega) {
				cmd := exec.Command("kubectl", "logs", controllerPodName, "-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(ContainSubstring("Serving metrics server"),
					"Metrics server not yet started")
			}
			Eventually(verifyMetricsServerStarted, 3*time.Minute, time.Second).Should(Succeed())

			// +kubebuilder:scaffold:e2e-metrics-webhooks-readiness

			By("creating the curl-metrics pod to access the metrics endpoint")
			cmd = exec.Command("kubectl", "run", "curl-metrics", "--restart=Never",
				"--namespace", namespace,
				"--image=curlimages/curl:latest",
				"--overrides",
				fmt.Sprintf(`{
					"spec": {
						"containers": [{
							"name": "curl",
							"image": "curlimages/curl:latest",
							"command": ["/bin/sh", "-c"],
							"args": [
								"for i in $(seq 1 30); do curl -v -k -H 'Authorization: Bearer %s' https://%s.%s.svc.cluster.local:8443/metrics && exit 0 || sleep 2; done; exit 1"
							],
							"securityContext": {
								"readOnlyRootFilesystem": true,
								"allowPrivilegeEscalation": false,
								"capabilities": {
									"drop": ["ALL"]
								},
								"runAsNonRoot": true,
								"runAsUser": 1000,
								"seccompProfile": {
									"type": "RuntimeDefault"
								}
							}
						}],
						"serviceAccountName": "%s"
					}
				}`, token, metricsServiceName, namespace, serviceAccountName))
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create curl-metrics pod")

			By("waiting for the curl-metrics pod to complete.")
			verifyCurlUp := func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "pods", "curl-metrics",
					"-o", "jsonpath={.status.phase}",
					"-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Succeeded"), "curl pod in wrong status")
			}
			Eventually(verifyCurlUp, 5*time.Minute).Should(Succeed())

			By("getting the metrics by checking curl-metrics logs")
			verifyMetricsAvailable := func(g Gomega) {
				metricsOutput, err := getMetricsOutput()
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve logs from curl pod")
				g.Expect(metricsOutput).NotTo(BeEmpty())
				g.Expect(metricsOutput).To(ContainSubstring("< HTTP/1.1 200 OK"))
			}
			Eventually(verifyMetricsAvailable, 2*time.Minute).Should(Succeed())
		})

		// +kubebuilder:scaffold:e2e-webhooks-checks

		// TODO: Customize the e2e test suite with scenarios specific to your project.
		// Consider applying sample/CR(s) and check their status and/or verifying
		// the reconciliation by using the metrics, i.e.:
		// metricsOutput, err := getMetricsOutput()
		// Expect(err).NotTo(HaveOccurred(), "Failed to retrieve logs from curl pod")
		// Expect(metricsOutput).To(ContainSubstring(
		//    fmt.Sprintf(`controller_runtime_reconcile_total{controller="%s",result="success"} 1`,
		//    strings.ToLower(<Kind>),
		// ))
	})

	// These specs cover what envtest cannot: the controller's real RBAC permissions, garbage collection,
	// and Pod Security Admission. They share one policy and namespace, and run in order.
	Context("ClusterSecurityPolicy", func() {
		const (
			policyName      = "e2e-policy"
			targetNamespace = "e2e-secured"
			enforceLabel    = `jsonpath={.metadata.labels.pod-security\.kubernetes\.io/enforce}`
		)
		allNetworkPolicies := []string{
			"cluster-security-allow-egress",
			"cluster-security-allow-ingress",
			"cluster-security-default-deny",
		}

		networkPolicyNames := func(g Gomega) []string {
			output, err := kubectl("get", "networkpolicies", "-n", targetNamespace,
				"-o", `jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}`)
			g.Expect(err).NotTo(HaveOccurred())
			return utils.GetNonEmptyLines(output)
		}
		expectRestrictedLabel := func(g Gomega) {
			output, err := kubectl("get", "namespace", targetNamespace, "-o", enforceLabel)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(output).To(Equal("restricted"))
		}

		BeforeAll(func() {
			By("waiting for the controller to be available")
			_, err := kubectl("rollout", "status", "deployment/cluster-security-operator-controller-manager",
				"-n", namespace, "--timeout=2m")
			Expect(err).NotTo(HaveOccurred())

			By("creating a namespace and a policy that selects it")
			Expect(kubectlApply(fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    security.invariant.dev/managed: "true"
    environment: e2e
---
apiVersion: security.invariant.dev/v1alpha1
kind: ClusterSecurityPolicy
metadata:
  name: %s
spec:
  namespaceSelector:
    matchLabels:
      security.invariant.dev/managed: "true"
      environment: e2e
  podSecurity:
    enforce:
      level: restricted
  networkPolicy:
    defaultDeny: {}
    ingress:
      - from:
          - namespaceSelector:
              matchLabels:
                access: approved
    egress:
      - to:
          - namespaceSelector:
              matchLabels:
                access: database
`, targetNamespace, policyName))).To(Succeed())
		})

		AfterAll(func() {
			_, _ = kubectl("delete", "clustersecuritypolicy", policyName, "--ignore-not-found")
			_, _ = kubectl("delete", "namespace", targetNamespace, "--ignore-not-found")
		})

		It("should secure a matching namespace", func() {
			Eventually(func(g Gomega) {
				output, err := kubectl("get", "clustersecuritypolicy", policyName,
					"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].reason}")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Reconciled"))
				g.Expect(networkPolicyNames(g)).To(ConsistOf(allNetworkPolicies))
				expectRestrictedLabel(g)
			}).Should(Succeed())
		})

		It("should have Pod Security Admission reject a privileged Pod", func() {
			_, err := kubectl("run", "privileged", "-n", targetNamespace,
				"--image=busybox", "--privileged", "--dry-run=server")
			Expect(err).To(MatchError(ContainSubstring("violates PodSecurity")))
		})

		It("should restore a deleted NetworkPolicy", func() {
			_, err := kubectl("delete", "networkpolicy", "cluster-security-default-deny", "-n", targetNamespace)
			Expect(err).NotTo(HaveOccurred())
			Eventually(networkPolicyNames).Should(ConsistOf(allNetworkPolicies))
		})

		It("should remove NetworkPolicies when the namespace stops matching", func() {
			_, err := kubectl("label", "namespace", targetNamespace, "security.invariant.dev/managed-")
			Expect(err).NotTo(HaveOccurred())
			Eventually(networkPolicyNames).Should(BeEmpty())
			expectRestrictedLabel(Default)

			By("restoring them when it matches again")
			_, err = kubectl("label", "namespace", targetNamespace, "security.invariant.dev/managed=true")
			Expect(err).NotTo(HaveOccurred())
			Eventually(networkPolicyNames).Should(ConsistOf(allNetworkPolicies))
		})

		It("should not apply policies to its own namespace", func() {
			_, err := kubectl("label", "namespace", namespace, "security.invariant.dev/managed=true", "environment=e2e")
			Expect(err).NotTo(HaveOccurred())
			Consistently(func(g Gomega) {
				output, err := kubectl("get", "networkpolicies", "-n", namespace,
					"-l", "security.invariant.dev/managed-by", "-o", "name")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(utils.GetNonEmptyLines(output)).To(BeEmpty())
			}, 5*time.Second).Should(Succeed())
			_, err = kubectl("label", "namespace", namespace, "security.invariant.dev/managed-", "environment-")
			Expect(err).NotTo(HaveOccurred())
		})

		It("should have its NetworkPolicies garbage-collected when the policy is deleted", func() {
			_, err := kubectl("delete", "clustersecuritypolicy", policyName)
			Expect(err).NotTo(HaveOccurred())
			Eventually(networkPolicyNames).Should(BeEmpty())
			Consistently(networkPolicyNames, 5*time.Second).Should(BeEmpty())
			expectRestrictedLabel(Default)
		})

		It("should isolate a namespace with the sample policy, and let apps add their own rules", func() {
			const (
				sampleFile        = "config/samples/security_v1alpha1_clustersecuritypolicy.yaml"
				sampleNamespace   = "e2e-sample"
				outsideNamespace  = "e2e-outside"
				databaseNamespace = "e2e-database"
				httpPort          = 8080
				postgresPort      = 5432
			)
			DeferCleanup(func() {
				_, _ = kubectl("delete", "-f", sampleFile, "--ignore-not-found")
				_, _ = kubectl("delete", "namespace", sampleNamespace, outsideNamespace, databaseNamespace, "--ignore-not-found")
			})

			By("applying the sample and starting Pods inside and outside the namespace")
			Expect(kubectlApply(fmt.Sprintf(`
apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    security.invariant.dev/managed: "true"
    environment: production
---
apiVersion: v1
kind: Namespace
metadata:
  name: %s
---
apiVersion: v1
kind: Namespace
metadata:
  name: %s
`, sampleNamespace, outsideNamespace, databaseNamespace))).To(Succeed())
			_, err := kubectl("apply", "-f", sampleFile)
			Expect(err).NotTo(HaveOccurred())
			Eventually(func(g Gomega) {
				output, err := kubectl("get", "networkpolicies", "-n", sampleNamespace, "-o", "name")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(utils.GetNonEmptyLines(output)).To(HaveLen(3))
			}).Should(Succeed())
			Expect(kubectlApply(
				serverPod(sampleNamespace, "client", httpPort) +
					serverPod(sampleNamespace, "server", httpPort) +
					serverPod(outsideNamespace, "outsider", httpPort) +
					serverPod(databaseNamespace, "postgresql", postgresPort),
			)).To(Succeed())
			for _, ns := range []string{sampleNamespace, outsideNamespace, databaseNamespace} {
				_, err := kubectl("wait", "pod", "--all", "-n", ns, "--for=condition=Ready", "--timeout=2m")
				Expect(err).NotTo(HaveOccurred())
			}

			serverIP := podIP(sampleNamespace, "server")
			outsiderIP := podIP(outsideNamespace, "outsider")
			databaseIP := podIP(databaseNamespace, "postgresql")

			By("allowing DNS and traffic within the namespace")
			Eventually(func() error {
				_, err := kubectl("exec", "client", "-n", sampleNamespace, "--",
					"nslookup", "kubernetes.default.svc.cluster.local")
				return err
			}, 30*time.Second).Should(Succeed())
			eventuallyConnect(sampleNamespace, "client", serverIP, httpPort).Should(Succeed())

			By("blocking other traffic in and out")
			timedOut := MatchError(ContainSubstring("TIMEOUT"))
			eventuallyConnect(outsideNamespace, "outsider", serverIP, httpPort).Should(timedOut)
			eventuallyConnect(sampleNamespace, "client", outsiderIP, httpPort).Should(timedOut)
			eventuallyConnect(sampleNamespace, "client", databaseIP, postgresPort).Should(timedOut)

			By("allowing only PostgreSQL to the database address in the sample")
			// A Pod outside the namespace stands in for the external database.
			sample, err := os.ReadFile(sampleFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(sample)).To(ContainSubstring("192.0.2.10/32"))
			Expect(kubectlApply(strings.ReplaceAll(string(sample), "192.0.2.10/32", databaseIP+"/32"))).To(Succeed())
			eventuallyConnect(sampleNamespace, "client", databaseIP, postgresPort).Should(Succeed())
			// Nothing listens on this port, so the connection would be refused instead if it were allowed.
			Expect(connect(sampleNamespace, "client", databaseIP, httpPort)).To(timedOut)

			By("letting an app allow traffic to only its own Pods")
			Expect(kubectlApply(fmt.Sprintf(`
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-outside-to-server
  namespace: %s
spec:
  podSelector:
    matchLabels:
      app: server
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: %s
`, sampleNamespace, outsideNamespace))).To(Succeed())
			eventuallyConnect(outsideNamespace, "outsider", serverIP, httpPort).Should(Succeed())
			Expect(connect(outsideNamespace, "outsider", podIP(sampleNamespace, "client"), httpPort)).To(timedOut)
		})

		It("should allow only the traffic described by each sample scenario", func() {
			const (
				samplesDir      = "config/samples"
				sameNamespace   = "e2e-same"
				crossNamespace1 = "e2e-cross-1"
				crossNamespace2 = "e2e-cross-2"
				pairNamespace1  = "e2e-pair-1"
				pairNamespace2  = "e2e-pair-2"
				unmanaged       = "e2e-unmanaged"
				canSend         = "can-send"
				canReceive      = "can-receive"
				allowedPort     = 8080
				otherPort       = 5432
			)
			environments := map[string]string{
				sameNamespace:   "sample-same-namespace",
				crossNamespace1: "sample-cross-namespace",
				crossNamespace2: "sample-cross-namespace",
				pairNamespace1:  "sample-pair-sender",
				pairNamespace2:  "sample-pair-receiver",
			}
			namespaces := append(slices.Sorted(maps.Keys(environments)), unmanaged)
			DeferCleanup(func() {
				_, _ = kubectl("delete", "-k", samplesDir, "--ignore-not-found")
				_, _ = kubectl(append([]string{"delete", "namespace", "--ignore-not-found", "--wait=false"}, namespaces...)...)
			})

			By("applying the samples and starting Pods in a namespace for each side of each scenario")
			_, err := kubectl("apply", "-k", samplesDir)
			Expect(err).NotTo(HaveOccurred())
			for _, ns := range namespaces {
				_, err := kubectl("create", "namespace", ns)
				Expect(err).NotTo(HaveOccurred())
				if environment, managed := environments[ns]; managed {
					_, err := kubectl("label", "namespace", ns,
						"security.invariant.dev/managed=true", "environment="+environment)
					Expect(err).NotTo(HaveOccurred())
				}
			}
			Expect(kubectlApply(
				serverPod(sameNamespace, "sender", allowedPort, canSend) +
					serverPod(sameNamespace, "receiver", allowedPort, canReceive) +
					serverPod(sameNamespace, "unlabeled", allowedPort) +
					serverPod(crossNamespace1, "sender", allowedPort, canSend) +
					serverPod(crossNamespace1, "unlabeled", allowedPort) +
					serverPod(crossNamespace2, "receiver", allowedPort, canReceive) +
					serverPod(crossNamespace2, "unlabeled", allowedPort) +
					serverPod(pairNamespace1, "pod-1", allowedPort) +
					serverPod(pairNamespace1, "other", allowedPort) +
					serverPod(pairNamespace2, "pod-2", allowedPort) +
					serverPod(pairNamespace2, "other", allowedPort) +
					serverPod(unmanaged, "sender", allowedPort, canSend) +
					serverPod(unmanaged, "pod-1", allowedPort),
			)).To(Succeed())
			for _, ns := range namespaces {
				_, err := kubectl("wait", "pod", "--all", "-n", ns, "--for=condition=Ready", "--timeout=2m")
				Expect(err).NotTo(HaveOccurred())
			}

			By("checking which connections are allowed")
			var connections sync.WaitGroup
			timedOut := MatchError(ContainSubstring("TIMEOUT"))
			for _, connection := range []struct {
				description         string
				fromNamespace, from string
				toNamespace, to     string
				port                int
				expected            OmegaMatcher
			}{
				{
					"same namespace",
					sameNamespace,
					"sender",
					sameNamespace,
					"receiver",
					allowedPort,
					Succeed(),
				},
				{
					"same namespace, inverse",
					sameNamespace,
					"receiver",
					sameNamespace,
					"sender",
					allowedPort,
					timedOut,
				},
				{
					"same namespace, unlabeled sender",
					sameNamespace,
					"unlabeled",
					sameNamespace,
					"receiver",
					allowedPort,
					timedOut,
				},
				{
					"same namespace, unlabeled receiver",
					sameNamespace,
					"sender",
					sameNamespace,
					"unlabeled",
					allowedPort,
					timedOut,
				},
				{
					"same namespace, other port",
					sameNamespace,
					"sender",
					sameNamespace,
					"receiver",
					otherPort,
					timedOut,
				},
				{
					"cross namespace",
					crossNamespace1,
					"sender",
					crossNamespace2,
					"receiver",
					allowedPort,
					Succeed(),
				},
				{
					"cross namespace, inverse",
					crossNamespace2,
					"receiver",
					crossNamespace1,
					"sender",
					allowedPort,
					timedOut,
				},
				{
					"cross namespace, unlabeled sender",
					crossNamespace1,
					"unlabeled",
					crossNamespace2,
					"receiver",
					allowedPort,
					timedOut,
				},
				{
					"cross namespace, unlabeled receiver",
					crossNamespace1,
					"sender",
					crossNamespace2,
					"unlabeled",
					allowedPort,
					timedOut,
				},
				{
					"cross namespace, other port",
					crossNamespace1,
					"sender",
					crossNamespace2,
					"receiver",
					otherPort,
					timedOut,
				},
				{
					"cross namespace, unmanaged sender",
					unmanaged,
					"sender",
					crossNamespace2,
					"receiver",
					allowedPort,
					timedOut,
				},
				{
					"pair",
					pairNamespace1,
					"pod-1",
					pairNamespace2,
					"pod-2",
					allowedPort,
					Succeed(),
				},
				{
					"pair, inverse",
					pairNamespace2,
					"pod-2",
					pairNamespace1,
					"pod-1",
					allowedPort,
					timedOut,
				},
				{
					"pair, other sender",
					pairNamespace1,
					"other",
					pairNamespace2,
					"pod-2",
					allowedPort,
					timedOut,
				},
				{
					"pair, other receiver",
					pairNamespace1,
					"pod-1",
					pairNamespace2,
					"other",
					allowedPort,
					timedOut,
				},
				{
					"pair, other port",
					pairNamespace1,
					"pod-1",
					pairNamespace2,
					"pod-2",
					otherPort,
					timedOut,
				},
				{
					"pair, pod-1 in another namespace",
					unmanaged,
					"pod-1",
					pairNamespace2,
					"pod-2",
					allowedPort,
					timedOut,
				},
			} {
				connections.Go(func() {
					defer GinkgoRecover()
					// Nothing listens on otherPort, so the connection would be refused instead if it were allowed.
					eventuallyConnect(
						connection.fromNamespace,
						connection.from,
						podIP(connection.toNamespace, connection.to),
						connection.port,
					).Should(connection.expected, connection.description)
				})
			}
			connections.Wait()
		})

		It("should have all the permissions it needs", func() {
			output, err := kubectl("logs", "deployment/cluster-security-operator-controller-manager",
				"-n", namespace, "--tail=-1")
			Expect(err).NotTo(HaveOccurred())
			Expect(output).To(ContainSubstring("Created NetworkPolicy"))
			Expect(output).NotTo(ContainSubstring("is forbidden"))
		})
	})
})

// kubectl runs a kubectl command and returns its output.
func kubectl(args ...string) (string, error) {
	return utils.Run(exec.Command("kubectl", args...))
}

// podIP returns the IP address of a Pod.
func podIP(ns, name string) string {
	GinkgoHelper()
	ip, err := kubectl("get", "pod", name, "-n", ns, "-o", "jsonpath={.status.podIP}")
	Expect(err).NotTo(HaveOccurred())
	return ip
}

// connect opens a TCP connection from a Pod created by serverPod.
func connect(ns, name, targetIP string, port int) error {
	_, err := kubectl("exec", name, "-n", ns, "--",
		"/agnhost", "connect", fmt.Sprintf("%s:%d", targetIP, port), "--timeout=2s")
	return err
}

// eventuallyConnect retries connect, because the CNI applies NetworkPolicy changes asynchronously.
func eventuallyConnect(ns, name, targetIP string, port int) AsyncAssertion {
	GinkgoHelper()
	return Eventually(connect, 30*time.Second).WithArguments(ns, name, targetIP, port)
}

// serverPod returns the manifest of a Pod that meets the restricted level and serves HTTP on the given port.
// Its app label is its name, and each of the given labels is set to "true".
func serverPod(namespace, name string, port int, labels ...string) string {
	var extraLabels strings.Builder
	for _, label := range labels {
		fmt.Fprintf(&extraLabels, "\n    %s: \"true\"", label)
	}
	return fmt.Sprintf(`
---
apiVersion: v1
kind: Pod
metadata:
  name: %[2]s
  namespace: %[1]s
  labels:
    app: %[2]s%[4]s
spec:
  terminationGracePeriodSeconds: 0
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: agnhost
      image: registry.k8s.io/e2e-test-images/agnhost:2.53
      args: ["netexec", "--http-port=%[3]d", "--udp-port=-1"]
      readinessProbe:
        httpGet:
          path: /hostname
          port: %[3]d
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`, namespace, name, port, extraLabels.String())
}

// kubectlApply applies a YAML manifest.
func kubectlApply(manifest string) error {
	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	_, err := utils.Run(cmd)
	return err
}

// serviceAccountToken returns a token for the specified service account in the given namespace.
// It uses the Kubernetes TokenRequest API to generate a token by directly sending a request
// and parsing the resulting token from the API response.
func serviceAccountToken() (string, error) {
	const tokenRequestRawString = `{
		"apiVersion": "authentication.k8s.io/v1",
		"kind": "TokenRequest"
	}`

	By("creating temporary file to store the token request")
	secretName := fmt.Sprintf("%s-token-request", serviceAccountName)
	tokenRequestFile := filepath.Join("/tmp", secretName)
	err := os.WriteFile(tokenRequestFile, []byte(tokenRequestRawString), os.FileMode(0o644))
	if err != nil {
		return "", err
	}

	var out string
	verifyTokenCreation := func(g Gomega) {
		By("executing kubectl command to create the token")
		cmd := exec.Command("kubectl", "create", "--raw", fmt.Sprintf(
			"/api/v1/namespaces/%s/serviceaccounts/%s/token",
			namespace,
			serviceAccountName,
		), "-f", tokenRequestFile)

		output, err := cmd.CombinedOutput()
		g.Expect(err).NotTo(HaveOccurred())

		By("parsing the JSON output to extract the token")
		var token tokenRequest
		err = json.Unmarshal(output, &token)
		g.Expect(err).NotTo(HaveOccurred())

		out = token.Status.Token
	}
	Eventually(verifyTokenCreation).Should(Succeed())

	return out, err
}

// getMetricsOutput retrieves and returns the logs from the curl pod used to access the metrics endpoint.
func getMetricsOutput() (string, error) {
	By("getting the curl-metrics logs")
	cmd := exec.Command("kubectl", "logs", "curl-metrics", "-n", namespace)
	return utils.Run(cmd)
}

// tokenRequest is a simplified representation of the Kubernetes TokenRequest API response,
// containing only the token field that we need to extract.
type tokenRequest struct {
	Status struct {
		Token string `json:"token"`
	} `json:"status"`
}
