import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import Sidebar from '../Sidebar';
import { setNavGuard } from '../../utils/navGuard';

jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}));

jest.mock('../../context/AppContext', () => ({
  useApp: () => ({
    state: { sidebarCollapsed: false, settings: { feature_flags: {} } },
    actions: { toggleSidebar: jest.fn() },
  }),
}));

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Sidebar />
      <Routes>
        <Route path="/" element={<output data-testid="page">home</output>} />
        <Route path="/surfaces" element={<output data-testid="page">surfaces</output>} />
        <Route path="/integrations" element={<output data-testid="page">integrations</output>} />
      </Routes>
    </MemoryRouter>
  );

afterEach(() => setNavGuard(null));

test('asks the guard with where a link goes and the link, and stays when it says no', () => {
  const guard = jest.fn(() => false);
  setNavGuard(guard);
  renderAt('/surfaces');

  fireEvent.click(screen.getByTestId('nav-integrations'));

  expect(guard).toHaveBeenCalledWith({
    to: '/integrations',
    anchor: screen.getByTestId('nav-integrations'),
  });
  expect(screen.getByTestId('page')).toHaveTextContent('surfaces');
});

test('asks the guard before the logo goes home, and goes once it says yes', () => {
  const guard = jest.fn(() => false);
  setNavGuard(guard);
  renderAt('/surfaces');
  const logo = screen.getByRole('button', { name: /Affinidi Logo/ });

  fireEvent.click(logo);

  expect(guard).toHaveBeenCalledWith({ to: '/', anchor: logo });
  expect(screen.getByTestId('page')).toHaveTextContent('surfaces');

  guard.mockReturnValue(true);
  fireEvent.click(logo);

  expect(screen.getByTestId('page')).toHaveTextContent('home');
});
