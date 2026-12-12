import type { AgentSurface } from '../../../../api';

/**
 * The save payload with the surface's `mcp_http` settled for a PUT. The Gateway
 * Tokens element writes only `mcp_http.authorization`, so the other stored
 * `mcp_http` settings are sent with it; a stored authorization the canvas no
 * longer holds is sent as `null`, which is how a PUT removes it (one left out
 * is kept).
 */
export function withResourceAuthorizationSettled(
  stored: Partial<AgentSurface>,
  next: Partial<AgentSurface>
): Partial<AgentSurface> {
  const storedHttp = stored.mcp_http;
  const authorization = next.mcp_http?.authorization;
  if (authorization) {
    return { ...next, mcp_http: { ...storedHttp, ...next.mcp_http, authorization } };
  }
  if (storedHttp?.authorization) {
    return { ...next, mcp_http: { ...storedHttp, ...next.mcp_http, authorization: null } };
  }
  return next;
}
