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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!
// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

// ClusterSecurityPolicySpec defines the desired state of ClusterSecurityPolicy
type ClusterSecurityPolicySpec struct {
	// +required
	NamespaceSelector metav1.LabelSelector `json:"namespaceSelector"`

	// +kubebuilder:validation:Enum=baseline;restricted
	// +required
	Level string `json:"level,omitempty"`
}

// ClusterSecurityPolicyStatus defines the observed state of ClusterSecurityPolicy.
type ClusterSecurityPolicyStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// For Kubernetes API conventions, see:
	// https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md#typical-status-properties

	// conditions represent the current state of the ClusterSecurityPolicy resource.
	// Each condition has a unique type and reflects the status of a specific aspect of the resource.
	//
	// Standard condition types include:
	// - "Available": the resource is fully functional
	// - "Progressing": the resource is being created or updated
	// - "Degraded": the resource failed to reach or maintain its desired state
	//
	// The status of each condition is one of True, False, or Unknown.

	// ObservedGeneration is the latest generation processed.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// MatchedNamespaces is the number of selected namespaces.
	// +optional
	// +kubebuilder:validation:Minimum=0
	MatchedNamespaces int32 `json:"matchedNamespaces,omitempty"`

	// CompliantNamespaces is the number of compliant namespaces.
	// +optional
	// +kubebuilder:validation:Minimum=0
	CompliantNamespaces int32 `json:"compliantNamespaces,omitempty"`

	// Conditions describe the current reconciliation status.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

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
