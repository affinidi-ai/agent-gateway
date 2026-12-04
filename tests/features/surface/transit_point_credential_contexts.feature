Feature: Credential contexts of a Transit Point's identity presentation
  The credential a Transit Point presents for its managed agent names the earlier identity context,
  which gateways on every release verify, until the operator turns on the
  published_credential_contexts feature flag. It then names a context published at its URL, so a
  verifier outside the gateway can check the credential's proof, and a credential that carries a
  Workload Binding is a Workload Attestation Credential with a context of its own.

  Background:
    Given A2A surface "alpha" is defined for route "/example" with managed agent "bravo" as its target
    And surface "alpha" has A2A Transit Point "tr1" to external agent "charlie"
    And transit point "tr1" maps managed-agent header "x-ms-entra-agent-id" to A2A metadata field "entra_agent_id"
    And transit point "tr1" maps managed-agent header "x-ms-client-tenant-id" to A2A metadata field "client_tenant_id"
    And transit point "tr1" derives outbound managed-agent identity from mapped A2A metadata fields "entra_agent_id" and "client_tenant_id"

  Scenario: A Transit Point presents an agent identity credential under the earlier identity context by default
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1" with header "x-ms-entra-agent-id" set to "agent-123" and header "x-ms-client-tenant-id" set to "tenant-456"
    Then the response status is 200
    And external agent "charlie" received a VP whose credential is an "AgentIdentityCredential" under context "https://d2oeuqaac90cm.cloudfront.net/TAgentIdentityCredentialV1R0.jsonld"

  Scenario: A Transit Point presents an agent identity credential under the published identity context
    Given the gateway issues credentials under the published contexts
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1" with header "x-ms-entra-agent-id" set to "agent-123" and header "x-ms-client-tenant-id" set to "tenant-456"
    Then the response status is 200
    And external agent "charlie" received a VP whose credential is an "AgentIdentityCredential" under context "https://schema.affinidi.io/TAgentIdentityCredentialV1R1.jsonld"

  Scenario: A Transit Point with Workload Binding presents a workload attestation credential under its published context
    Given the gateway issues credentials under the published contexts
    And Transit Point "tr1" has Workload Binding enabled
    When managed agent "bravo" sends an A2A message/send request through Transit Point "tr1" with header "x-ms-entra-agent-id" set to "agent-123" and header "x-ms-client-tenant-id" set to "tenant-456"
    Then the response status is 200
    And external agent "charlie" received a VP whose credential is a "WorkloadAttestationCredential" under context "https://schema.affinidi.io/TWorkloadAttestationCredentialV1R0.jsonld"
