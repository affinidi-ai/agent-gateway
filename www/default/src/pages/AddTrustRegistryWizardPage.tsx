import React, { useCallback, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import './OnboardWizard.css';
import WizardProgress from '../components/shared/WizardProgress';

// Import step components
import EnterOobUrlStep from '../components/trust-registry/EnterOobUrlStep';
import ConnectingStep from '../components/trust-registry/ConnectingStep';
import CompleteStep from '../components/trust-registry/CompleteStep';
import {
  emptyTrustRegistryDetails,
  TrustRegistryDetails,
} from '../components/trust-registry/registryDetails';
import type { TrustRegistry } from '../types';

// Define wizard steps
type WizardStep = 'enter-oob-url' | 'connecting' | 'complete';

interface WizardState {
  currentStep: WizardStep;
  details: TrustRegistryDetails;
  trustRegistry: TrustRegistry | null;
}

const AddTrustRegistryWizardPage: React.FC = () => {
  const navigate = useNavigate();

  const [wizardState, setWizardState] = useState<WizardState>({
    currentStep: 'enter-oob-url',
    details: emptyTrustRegistryDetails,
    trustRegistry: null,
  });

  const [error, setError] = useState('');

  const steps: { key: WizardStep; label: string }[] = [
    { key: 'enter-oob-url', label: 'Enter Details' },
    { key: 'connecting', label: 'Connecting' },
    { key: 'complete', label: 'Complete' },
  ];

  const currentStepIndex = steps.findIndex(s => s.key === wizardState.currentStep);

  const handleDetailsEntered = (details: TrustRegistryDetails) => {
    setError('');
    setWizardState(prev => ({
      ...prev,
      details,
      currentStep: 'connecting',
    }));
  };

  const handleConnectionComplete = useCallback((trustRegistry: TrustRegistry) => {
    setWizardState(prev => ({
      ...prev,
      trustRegistry,
      currentStep: 'complete',
    }));
  }, []);

  const handleConnectionError = useCallback((errorMessage: string) => {
    setError(errorMessage);
    setWizardState(prev => ({
      ...prev,
      currentStep: 'enter-oob-url',
    }));
  }, []);

  const handleFinish = () => {
    navigate('/connections?tab=trust-registries');
  };

  const handleCancel = () => {
    navigate('/connections?tab=trust-registries');
  };

  const handleViewTrustRegistry = () => {
    if (wizardState.trustRegistry?.id) {
      navigate(`/trust-registries/${wizardState.trustRegistry.id}`);
    }
  };

  // Render current step
  const renderStep = () => {
    switch (wizardState.currentStep) {
      case 'enter-oob-url':
        return (
          <EnterOobUrlStep
            initial={wizardState.details}
            onNext={handleDetailsEntered}
            onCancel={handleCancel}
          />
        );
      case 'connecting':
        return (
          <ConnectingStep
            details={wizardState.details}
            onComplete={handleConnectionComplete}
            onError={handleConnectionError}
            onBack={() => setWizardState(prev => ({ ...prev, currentStep: 'enter-oob-url' }))}
            onCancel={handleCancel}
          />
        );
      case 'complete':
        return wizardState.trustRegistry ? (
          <CompleteStep
            trustRegistry={wizardState.trustRegistry}
            onFinish={handleFinish}
            onViewTrustRegistry={handleViewTrustRegistry}
          />
        ) : null;
      default:
        return null;
    }
  };

  return (
    <div className="container-fluid" data-testid="page-trust-registry-wizard">
      {/* Page Header */}
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <h1 className="h3 mb-0 text-gray-800">
          <i className="fas fa-shield-alt me-2"></i>
          Add Trust Registry
        </h1>
      </div>
      <p className="text-muted mb-4">
        Connect with the trust registry's out-of-band (OOB) connection URL, or as one of its admin
        DIDs. This establishes the DIDComm connection the gateway uses for Trust Check queries and
        Trust Recorder records.
      </p>

      {error && (
        <div className="alert alert-danger alert-dismissible fade show" role="alert">
          {error}
          <button
            type="button"
            className="btn-close"
            onClick={() => setError('')}
            aria-label="Close"
          />
        </div>
      )}

      <WizardProgress steps={steps} currentIndex={currentStepIndex} />

      {/* Step Content */}
      <div className="wizard-content">{renderStep()}</div>
      <br />
    </div>
  );
};

export default AddTrustRegistryWizardPage;
