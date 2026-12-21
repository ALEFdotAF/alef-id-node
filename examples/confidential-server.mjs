import { createServer } from 'node:http';
import { AlefIdClient, MemoryAuthorizationStore } from '@alefdotaf/id-node';

function requiredEnvironment(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

const client = new AlefIdClient({
  issuer: requiredEnvironment('ALEF_ID_ISSUER'),
  clientId: requiredEnvironment('ALEF_ID_CLIENT_ID'),
  clientSecret: requiredEnvironment('ALEF_ID_CLIENT_SECRET'),
  clientType: 'confidential',
  redirectUri: requiredEnvironment('ALEF_ID_REDIRECT_URI'),
  allowInsecureHttp: process.env.ALEF_ID_ALLOW_INSECURE_HTTP === 'true',
  // Local evaluation only. Use an atomic shared server-side store in production.
  store: new MemoryAuthorizationStore(),
});

const server = createServer(async (request, response) => {
  const callbackBase = requiredEnvironment('ALEF_ID_REDIRECT_URI');
  const path = new URL(request.url ?? '/', callbackBase).pathname;
  try {
    if (path === '/login') {
      const authorization = await client.createAuthorizationUrl({ scopes: ['profile', 'email'] });
      response.writeHead(302, { location: authorization.url });
      response.end();
      return;
    }
    if (path === new URL(callbackBase).pathname) {
      const callbackUrl = new URL(request.url ?? '/', callbackBase).toString();
      const { tokens, claims } = await client.handleCallback(callbackUrl);
      // Keep tokens server-side and establish the application's HttpOnly session here.
      // Never log tokens or return them to browser JavaScript.
      if (!tokens.accessToken || !claims.sub) throw new Error('Incomplete login result');
      response.writeHead(204, { 'cache-control': 'no-store' });
      response.end();
      return;
    }
    response.writeHead(404);
    response.end();
  } catch {
    response.writeHead(401, { 'cache-control': 'no-store' });
    response.end('Authentication failed');
  }
});

server.listen(3000, '127.0.0.1');
