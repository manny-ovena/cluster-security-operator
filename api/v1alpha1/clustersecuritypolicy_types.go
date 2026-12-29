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

package v1alpha1

import (
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// ClusterSecurityPolicySpec defines the desired state of ClusterSecurityPolicy
type ClusterSecurityPolicySpec struct {
	// NamespaceSelector selects the namespaces to secure. It must not be empty, because an empty selector
	// would match every namespace, including system namespaces.
	// +required
	// +kubebuilder:validation:XValidation:rule="(has(self.matchLabels) && size(self.matchLabels) > 0) || (has(self.matchExpressions) && size(self.matchExpressions) > 0)",message="namespaceSelector must not be empty"
	// +kubebuilder:validation:XValidation:rule="!has(self.matchExpressions) || self.matchExpressions.all(e, e.operator in ['In', 'NotIn', 'Exists', 'DoesNotExist'])",message="matchExpressions operator must be In, NotIn, Exists or DoesNotExist"
	// +kubebuilder:validation:XValidation:rule="!has(self.matchExpressions) || self.matchExpressions.all(e, (e.operator in ['In', 'NotIn']) == (has(e.values) && size(e.values) > 0))",message="matchExpressions values must be set for In and NotIn, and only for them"
	NamespaceSelector metav1.LabelSelector `json:"namespaceSelector"`

	// PodSecurity sets the Pod Security Admission labels of the selected namespaces.
	// If it is omitted, the policy leaves those labels alone.
	// +optional
	PodSecurity PodSecurity `json:"podSecurity,omitzero"`

	// +optional
	NetworkPolicy NetworkPolicy `json:"networkPolicy,omitzero"`
}

type PodSecurity struct {
	// +optional
	// +kubebuilder:default:={level:baseline,version:latest}
	Enforce PodSecurityMode `json:"enforce,omitzero"`

	// +optional
	// +kubebuilder:default:={level:restricted,version:latest}
	Audit PodSecurityMode `json:"audit,omitzero"`

	// +optional
	// +kubebuilder:default:={level:restricted,version:latest}
	Warn PodSecurityMode `json:"warn,omitzero"`
}

type PodSecurityMode struct {
	// +required
	// +kubebuilder:validation:Enum=privileged;baseline;restricted
	Level string `json:"level"`

	// +optional
	// +kubebuilder:default=latest
	// +kubebuilder:validation:Pattern=`^(latest|v1\.(0|[1-9][0-9]*))$`
	Version string `json:"version,omitempty"`
}

type NetworkPolicy struct {
	// +optional
	DefaultDeny DefaultDenyMode `json:"defaultDeny,omitzero"`

	// +optional
	Ingress []networkingv1.NetworkPolicyIngressRule `json:"ingress,omitempty"`

	// +optional
	Egress []networkingv1.NetworkPolicyEgressRule `json:"egress,omitempty"`
}

type DefaultDenyMode struct {
	// +kubebuilder:default=true
	Ingress bool `json:"ingress"`

	// +kubebuilder:default=true
	Egress bool `json:"egress"`
}

// ClusterSecurityPolicyStatus defines the observed state of ClusterSecurityPolicy.
type ClusterSecurityPolicyStatus struct {
	// ObservedGeneration is the latest generation processed.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// MatchedNamespaces is the number of selected namespaces.
	// +optional
	// +kubebuilder:validation:Minimum=0
	MatchedNamespaces int32 `json:"matchedNamespaces,omitempty"`

	// UpdatedNamespaces is the number of updated namespaces.
	// +optional
	// +kubebuilder:validation:Minimum=0
	UpdatedNamespaces int32 `json:"updatedNamespaces,omitempty"`

	// Conditions describe the current reconciliation status.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63",message="metadata.name must be at most 63 characters, because it is used as a label value"

// ClusterSecurityPolicy is the Schema for the clustersecuritypolicies API
type ClusterSecurityPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of ClusterSecurityPolicy
	// +required
	Spec ClusterSecurityPolicySpec `json:"spec"`

	// status defines the observed state of ClusterSecurityPolicy
	// +optional
	Status ClusterSecurityPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ClusterSecurityPolicyList contains a list of ClusterSecurityPolicy
type ClusterSecurityPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ClusterSecurityPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ClusterSecurityPolicy{}, &ClusterSecurityPolicyList{})
		return nil
	})
}
