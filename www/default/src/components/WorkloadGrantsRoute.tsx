import React from 'react';
import { Navigate } from 'react-router-dom';
import { useWorkloadGrantsFlag } from '../utils/featureFlags';

interface WorkloadGrantsRouteProps {
  children: React.ReactElement;
}

/** Renders `children` only while `workload_authorization_grants` is on, else goes to Credentials; waits for the settings first. */
const WorkloadGrantsRoute: React.FC<WorkloadGrantsRouteProps> = ({ children }) => {
  const { enabled, loaded } = useWorkloadGrantsFlag();
  if (!loaded) return null;
  return enabled ? children : <Navigate to="/credentials" replace />;
};

export default WorkloadGrantsRoute;
