import React, { useCallback, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import './OnboardWizard.css';
import WizardProgress from '../components/shared/WizardProgress';
import EnterOobUrlStep from '../components/trust-registry/EnterOobUrlStep';
import ConnectingStep from '../components/trust-registry/ConnectingStep';
import CompleteStep from '../components/trust-registry/CompleteStep';
import {
  emptyTrustRegistryDetails,
  TrustRegistryDetails,
} from '../components/trust-registry/registryDetails';
import type { TrustRegistry } from '../types';

type WizardStep = 'enter-oob-url' | 'connecting' | 'complete';

interface WizardState {
  currentStep: WizardStep;
  details: TrustRegistryDetails;
  trustRegistry: TrustRegistry | null;
}

const STEPS: { key: WizardStep; label: string }[] = [
  { key: 'enter-oob-url', label: 'Enter Details' },
  { key: 'connecting', label: 'Connecting' },
  { key: 'complete', label: 'Complete' },
];

const registryPath = (id: string) => `/trust-registries/${encodeURIComponent(id)}`;

const AddTrustRegistryWizardPage: React.FC = () => {
  const navigate = useNavigate();

  const [wizardState, setWizardState] = useState<WizardState>({
    currentStep: 'enter-oob-url',
    details: emptyTrustRegistryDetails,
    trustRegistry: null,
  });

  const currentStepIndex = STEPS.findIndex(s => s.key === wizardState.currentStep);

  const handleDetailsEntered = (details: TrustRegistryDetails) => {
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

  const handleBackToDetails = useCallback(() => {
    setWizardState(prev => ({ ...prev, currentStep: 'enter-oob-url' }));
  }, []);

  const handleOpenRegistry = useCallback((id: string) => navigate(registryPath(id)), [navigate]);

  const handleFinish = () => {
    navigate('/connections?tab=trust-registries');
  };

  const handleViewTrustRegistry = () => {
    if (wizardState.trustRegistry?.id) {
      navigate(registryPath(wizardState.trustRegistry.id));
    }
  };

  const renderStep = () => {
    switch (wizardState.currentStep) {
      case 'enter-oob-url':
        return (
          <EnterOobUrlStep
            initial={wizardState.details}
            onNext={handleDetailsEntered}
            onCancel={handleFinish}
          />
        );
      case 'connecting':
        return (
          <ConnectingStep
            details={wizardState.details}
            onComplete={handleConnectionComplete}
            onBackToDetails={handleBackToDetails}
            onOpenRegistry={handleOpenRegistry}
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
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <h1 className="h3 mb-0 text-gray-800">
          <i className="fas fa-shield-alt me-2" aria-hidden="true"></i>
          Add Trust Registry
        </h1>
      </div>
      <p className="text-muted mb-4">
        Connect with the trust registry&apos;s out-of-band (OOB) connection URL, or as one of its
        admin DIDs. This establishes the DIDComm connection the gateway uses for Trust Check queries
        and Trust Recorder records.
      </p>

      <WizardProgress steps={STEPS} currentIndex={currentStepIndex} />

      <div className="wizard-content">{renderStep()}</div>
      <br />
    </div>
  );
};

export default AddTrustRegistryWizardPage;
