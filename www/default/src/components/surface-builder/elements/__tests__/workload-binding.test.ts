import {
  defaultWorkloadBindingConfig,
  validateWorkloadBinding,
  workloadBindingApiToForm,
  workloadBindingFormToApi,
} from '../workload-binding/config';
import type { WorkloadBindingFormConfig } from '../workload-binding/config';

describe('workload-binding config converters', () => {
  it('default config is a disabled transit-token binding', () => {
    expect(defaultWorkloadBindingConfig()).toEqual({
      enabled: false,
      caller_source: 'transit_token',
      caller_context_fields: [],
      chain_caller_credentials: false,
    });
  });

  it('omits the wire value entirely when disabled', () => {
    const cfg = defaultWorkloadBindingConfig();
    expect(workloadBindingFormToApi(cfg)).toBeUndefined();
    expect(workloadBindingFormToApi(null)).toBeUndefined();
  });

  it('serializes an enabled binding with allowlisted caller fields', () => {
    const cfg: WorkloadBindingFormConfig = {
      enabled: true,
      caller_source: 'transit_token',
      caller_context_fields: ['sub', 'email'],
      chain_caller_credentials: false,
    };
    expect(workloadBindingFormToApi(cfg)).toEqual({
      enabled: true,
      caller_source: 'transit_token',
      caller_context_fields: ['sub', 'email'],
    });
  });

  it('omits caller_context_fields when empty and chain flag when false', () => {
    const cfg: WorkloadBindingFormConfig = {
      enabled: true,
      caller_source: 'authorization_bearer_jwt',
      caller_context_fields: [],
      chain_caller_credentials: false,
    };
    const api = workloadBindingFormToApi(cfg)!;
    expect(api).toEqual({ enabled: true, caller_source: 'authorization_bearer_jwt' });
    expect('caller_context_fields' in api).toBe(false);
    expect('chain_caller_credentials' in api).toBe(false);
  });

  it('includes chain flag only when enabled', () => {
    const cfg: WorkloadBindingFormConfig = {
      enabled: true,
      caller_source: 'transit_token',
      caller_context_fields: ['sub'],
      chain_caller_credentials: true,
    };
    expect(workloadBindingFormToApi(cfg)).toEqual({
      enabled: true,
      caller_source: 'transit_token',
      caller_context_fields: ['sub'],
      chain_caller_credentials: true,
    });
  });

  it('never emits legacy agent_fields / user_fields / mask shape', () => {
    const cfg: WorkloadBindingFormConfig = {
      enabled: true,
      caller_source: 'transit_token',
      caller_context_fields: ['sub'],
      chain_caller_credentials: false,
    };
    const api = workloadBindingFormToApi(cfg)!;
    expect('agent_fields' in api).toBe(false);
    expect('user_fields' in api).toBe(false);
    expect('mask' in api).toBe(false);
  });

  it('hydrates the wire shape back into form state', () => {
    const form = workloadBindingApiToForm({
      enabled: true,
      caller_source: 'authorization_bearer_jwt',
      caller_context_fields: ['sub', 'iss'],
      chain_caller_credentials: true,
    });
    expect(form).toEqual({
      enabled: true,
      caller_source: 'authorization_bearer_jwt',
      caller_context_fields: ['sub', 'iss'],
      chain_caller_credentials: true,
    });
  });

  it('hydrates a null/missing value to the default config', () => {
    expect(workloadBindingApiToForm(null)).toEqual(defaultWorkloadBindingConfig());
    expect(workloadBindingApiToForm(undefined)).toEqual(defaultWorkloadBindingConfig());
  });

  it('normalizes an unknown caller_source to transit_token', () => {
    const form = workloadBindingApiToForm({ enabled: true, caller_source: 'nonsense' });
    expect(form.caller_source).toBe('transit_token');
  });

  it('round-trips a did caller_source through form → api → form', () => {
    const cfg: WorkloadBindingFormConfig = {
      enabled: true,
      caller_source: 'did',
      caller_context_fields: ['did'],
      chain_caller_credentials: false,
    };
    const api = workloadBindingFormToApi(cfg)!;
    expect(api).toEqual({
      enabled: true,
      caller_source: 'did',
      caller_context_fields: ['did'],
    });
    expect(workloadBindingApiToForm(api)).toEqual(cfg);
  });

  it('round-trips form → api → form', () => {
    const cfg: WorkloadBindingFormConfig = {
      enabled: true,
      caller_source: 'authorization_bearer_jwt',
      caller_context_fields: ['sub', 'email'],
      chain_caller_credentials: true,
    };
    const api = workloadBindingFormToApi(cfg)!;
    expect(workloadBindingApiToForm(api)).toEqual(cfg);
  });

  describe('validation', () => {
    const base = (fields: string[]): WorkloadBindingFormConfig => ({
      enabled: true,
      caller_source: 'transit_token',
      caller_context_fields: fields,
      chain_caller_credentials: false,
    });

    it('accepts arbitrary allowlisted claim names', () => {
      expect(validateWorkloadBinding(base(['sub', 'custom_org_claim', 'role']))).toEqual([]);
    });

    it('rejects a blank caller field', () => {
      const errs = validateWorkloadBinding(base(['sub', '  ']));
      expect(errs).toHaveLength(1);
      expect(errs[0].message).toMatch(/blank/i);
    });

    it('accepts claim paths and claim names that contain dots', () => {
      expect(
        validateWorkloadBinding(
          base(['realm_access.roles', 'profile.email', 'https://tenant.eu.auth.example.com/roles'])
        )
      ).toEqual([]);
    });

    it.each(['realm_access..roles', '.roles', 'realm_access.'])(
      'rejects the claim path %s with an empty segment',
      entry => {
        const errs = validateWorkloadBinding(base([entry]));
        expect(errs).toHaveLength(1);
        expect(errs[0].message).toBe(`Caller field '${entry}' has an empty path segment`);
      }
    );

    it('rejects a caller field over 128 characters', () => {
      expect(validateWorkloadBinding(base(['a'.repeat(128)]))).toEqual([]);
      const errs = validateWorkloadBinding(base(['a'.repeat(128) + 'b'.repeat(5000)]));
      expect(errs).toHaveLength(1);
      expect(errs[0].message).toBe(
        `Caller field '${'a'.repeat(128)}…' is longer than 128 characters`
      );
    });

    it.each(['realm_access. roles', 'realm_access .roles'])(
      'rejects the claim path %s with whitespace around a segment',
      entry => {
        const errs = validateWorkloadBinding(base([entry]));
        expect(errs).toHaveLength(1);
        expect(errs[0].message).toBe(
          `Caller field '${entry}' has whitespace around a path segment`
        );
      }
    );

    it('accepts whitespace inside a claim name and around the whole entry, which Save trims', () => {
      expect(validateWorkloadBinding(base(['display name', ' sub ']))).toEqual([]);
    });

    it('rejects duplicate caller fields', () => {
      const errs = validateWorkloadBinding(base(['sub', 'sub']));
      expect(errs).toHaveLength(1);
      expect(errs[0].message).toMatch(/duplicate/i);
    });
  });
});
