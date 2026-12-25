import { createRemoteJWKSet, customFetch, jwtVerify } from 'jose';

const present = value => typeof value === 'string' && value.trim().length > 0;

export function verifier(env, request = fetch) {
  const {GOALTEND_IDENTITY_ISSUER: issuer, GOALTEND_APP_ID: app, GOALTEND_ENVIRONMENT: environment} = env;
  if (!present(issuer) || !issuer.startsWith('https://') || new URL(issuer).origin !== issuer ||
      [app, environment].some(v => !present(v) || /[\s/]/.test(v))) {
    throw new Error('Missing or invalid Goaltend identity settings');
  }
  const audience = app + '/' + environment;
  let retryAt = 0;
  const keys = createRemoteJWKSet(new URL('/.well-known/goaltend-identity.json', issuer), {
    cooldownDuration: 5000, timeoutDuration: 5000, cacheMaxAge: 3600000,
    async [customFetch](url, options) {
      if (Date.now() < retryAt) throw new Error('Waiting for identity keys');
      retryAt = Date.now() + 5000;
      const response = await request(url, {...options, cache:'no-store', redirect:'error'});
      if (response.status !== 200) throw new Error('Identity keys unavailable');
      const body = new Uint8Array(65536);
      let size = 0;
      for await (const chunk of response.body) {
        if (size + chunk.length > body.length) throw new Error('Identity key set too large');
        body.set(chunk, size);
        size += chunk.length;
      }
      const {keys} = JSON.parse(new TextDecoder().decode(body.subarray(0,size)));
      const ids = new Set();
      if (!Array.isArray(keys) || !keys.length || keys.length > 128) throw new Error('No identity keys');
      for (const k of keys) {
        if (!present(k.kid) || ids.has(k.kid) || k.kty !== 'OKP' || k.crv !== 'Ed25519' ||
            k.alg !== 'EdDSA' || k.use !== 'sig' || 'd' in k) throw new Error('Invalid identity keys');
        ids.add(k.kid);
      }
      return Response.json({keys});
    }
  });
  async function check(headers, service, method, path) {
    const human = 'x-goaltend-identity', machine = 'x-goaltend-service-identity';
    if (!headers || (service ? human : machine) in headers) return null;
    const token = headers[service ? machine : human];
    if (!present(token) || token.length > 8192 || token.includes(',')) return null;
    try {
      const {protectedHeader:h, payload:p} = await jwtVerify(token, keys, {
        algorithms:['EdDSA'], issuer, audience, requiredClaims:['iat','exp','sub','kid']
      });
      if (h.typ !== (service ? 'goaltend-service+jwt' : 'JWT') || !present(h.kid) || h.kid !== p.kid || 'jwk' in h || 'jku' in h || 'x5u' in h ||
          p.aud !== audience || !present(p.sub) ||
          !Number.isSafeInteger(p.iat) || !Number.isSafeInteger(p.exp) ||
          p.exp - p.iat !== 60 || p.iat > Math.floor(Date.now()/1000)) return null;
      if (service) {
        if (p.principal_type !== 'machine' || 'email' in p || p.method !== method || p.path !== path) return null;
        return {issuer, subject:p.sub};
      }
      if ('principal_type' in p || !present(p.email)) return null;
      return {issuer, subject:p.sub,email:p.email};
    } catch {
      return null;
    }
  }
  const probe = 'urn:goaltend:identity-check';
  const verify = async headers => {
    const user = await check(headers, false);
    return user?.subject === probe ? null : user;
  };
  verify.protect = next => async (req, res) => {
    const user = await check(req.headers, false);
    const reserved = req.url.split('?', 1)[0] === '/_goaltend/identity-check';
    if (user && !reserved && user.subject !== probe) return next(req, res, user);
    res.statusCode = reserved && req.method === 'GET' && user?.subject === probe ? 204 : 401;
    res.end();
  };
  verify.verifyService = async (headers, method, rawTarget) => {
    if (!['GET','POST'].includes(method) || typeof rawTarget !== 'string') return null;
    const path = rawTarget.split('?',1)[0];
    if (path.length > 200 || !/^(\/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$/.test(path)) return null;
    return check(headers, true, method, path);
  };
  return verify;
}
