import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  applyMtlsTlsOptions,
  formatMtlsStartupSummary,
  initMtlsConfig,
  loadMtlsConfig,
  resetMtlsConfigForTest,
} from './mtls.js';
import { safeFetch } from './safeFetch.js';

vi.mock('../routes/oauth.js', () => ({
  refreshMicrosoftToken: vi.fn(),
  refreshGoogleToken: vi.fn(),
}));

const { createSmtpTransport } = await import('./smtpTransport.js');

function openssl(args, cwd) {
  execFileSync('openssl', args, { cwd, stdio: 'pipe' });
}

describe('mTLS PKCS#12 configuration and outgoing TLS integration', () => {
  let tmpDir;
  let caPemPath;
  let serverCertPem;
  let serverKeyPem;
  let caPem;
  let clientP12ProtectedPath;
  let clientP12NoPassPath;
  const passphrase = 'super-secret-p12-passphrase-123';

  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mailflow-mtls-test-'));

    // 1. Test CA
    openssl(['genrsa', '-out', 'ca.key', '2048'], tmpDir);
    openssl(
      ['req', '-x509', '-new', '-nodes', '-key', 'ca.key', '-sha256', '-days', '7', '-subj', '/CN=MailFlow Test CA', '-out', 'ca.pem'],
      tmpDir,
    );

    // 2. Server cert signed by Test CA with SAN IP:127.0.0.1, DNS:localhost
    fs.writeFileSync(
      path.join(tmpDir, 'server.ext'),
      'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n',
    );
    openssl(['genrsa', '-out', 'server.key', '2048'], tmpDir);
    openssl(['req', '-new', '-key', 'server.key', '-subj', '/CN=localhost', '-out', 'server.csr'], tmpDir);
    openssl(
      ['x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'server.pem', '-days', '7', '-sha256', '-extfile', 'server.ext'],
      tmpDir,
    );

    // 3. Client cert signed by Test CA, exported as both password-protected and passwordless .p12
    fs.writeFileSync(path.join(tmpDir, 'client.ext'), 'extendedKeyUsage=clientAuth\n');
    openssl(['genrsa', '-out', 'client.key', '2048'], tmpDir);
    openssl(['req', '-new', '-key', 'client.key', '-subj', '/CN=mailflow-client', '-out', 'client.csr'], tmpDir);
    openssl(
      ['x509', '-req', '-in', 'client.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'client.pem', '-days', '7', '-sha256', '-extfile', 'client.ext'],
      tmpDir,
    );

    openssl(
      ['pkcs12', '-export', '-inkey', 'client.key', '-in', 'client.pem', '-certfile', 'ca.pem', '-out', 'client-protected.p12', '-passout', `pass:${passphrase}`],
      tmpDir,
    );
    openssl(
      ['pkcs12', '-export', '-inkey', 'client.key', '-in', 'client.pem', '-certfile', 'ca.pem', '-out', 'client-nopass.p12', '-passout', 'pass:'],
      tmpDir,
    );

    caPemPath = path.join(tmpDir, 'ca.pem');
    caPem = fs.readFileSync(caPemPath, 'utf8');
    serverCertPem = fs.readFileSync(path.join(tmpDir, 'server.pem'), 'utf8');
    serverKeyPem = fs.readFileSync(path.join(tmpDir, 'server.key'), 'utf8');
    clientP12ProtectedPath = path.join(tmpDir, 'client-protected.p12');
    clientP12NoPassPath = path.join(tmpDir, 'client-nopass.p12');
  });

  afterEach(() => {
    resetMtlsConfigForTest();
  });

  afterAll(() => {
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('leaves TLS options untouched when mTLS env vars are unset or blank', () => {
    const cfg = loadMtlsConfig({ MTLS_P12_PATH: '   ', MTLS_CA_PATH: '' });
    expect(cfg.enabled).toBe(false);
    expect(formatMtlsStartupSummary(cfg)).toBe('');

    const orig = { rejectUnauthorized: true, servername: 'mail.example.com' };
    const merged = applyMtlsTlsOptions(orig, cfg);
    expect(merged).toBe(orig);
    expect(Object.keys(merged)).toEqual(['rejectUnauthorized', 'servername']);
  });

  it('loads a passphrase-protected .p12 bundle and custom CA in memory without leaking secrets', () => {
    const cfg = loadMtlsConfig({
      MTLS_P12_PATH: clientP12ProtectedPath,
      MTLS_P12_PASSPHRASE: passphrase,
      MTLS_CA_PATH: caPemPath,
    });
    expect(cfg.enabled).toBe(true);
    expect(cfg.hasClientCert).toBe(true);
    expect(cfg.hasPassphrase).toBe(true);
    expect(cfg.hasCustomCa).toBe(true);
    expect(cfg.caCertCount).toBe(1);
    expect(Buffer.isBuffer(cfg.tlsOptions.pfx)).toBe(true);
    expect(cfg.tlsOptions.passphrase).toBe(passphrase);
    expect(Array.isArray(cfg.tlsOptions.ca)).toBe(true);
    // Retains Node's built-in root CAs alongside the custom CA
    expect(cfg.tlsOptions.ca.length).toBe(tls.rootCertificates.length + 1);

    const summary = formatMtlsStartupSummary(cfg);
    expect(summary).toContain(clientP12ProtectedPath);
    expect(summary).toContain(caPemPath);
    expect(summary).toContain('passphrase: set');
    expect(summary).not.toContain(passphrase);
  });

  it('loads a passwordless .p12 bundle when MTLS_P12_PASSPHRASE is omitted or empty', () => {
    const cfgUnset = loadMtlsConfig({ MTLS_P12_PATH: clientP12NoPassPath });
    expect(cfgUnset.enabled).toBe(true);
    expect(cfgUnset.hasPassphrase).toBe(false);
    expect(formatMtlsStartupSummary(cfgUnset)).toContain('passphrase: none');

    const cfgEmpty = loadMtlsConfig({ MTLS_P12_PATH: clientP12NoPassPath, MTLS_P12_PASSPHRASE: '' });
    expect(cfgEmpty.enabled).toBe(true);
    expect(cfgEmpty.hasPassphrase).toBe(false);
  });

  it('throws a clear, secret-free error on wrong passphrase or missing .p12 file', () => {
    const wrongPass = 'definitely-wrong-secret-999';
    let caught;
    try {
      loadMtlsConfig({ MTLS_P12_PATH: clientP12ProtectedPath, MTLS_P12_PASSPHRASE: wrongPass });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toMatch(/MTLS_P12_PASSPHRASE|unlock/i);
    expect(caught.message).not.toContain(wrongPass);

    expect(() => loadMtlsConfig({ MTLS_P12_PATH: path.join(tmpDir, 'does-not-exist.p12') }))
      .toThrow(/Failed to read MTLS_P12_PATH/);
  });

  it('completes a real mTLS handshake over node:tls using the in-memory .p12 and custom CA', async () => {
    const cfg = loadMtlsConfig({
      MTLS_P12_PATH: clientP12ProtectedPath,
      MTLS_P12_PASSPHRASE: passphrase,
      MTLS_CA_PATH: caPemPath,
    });

    let seenClientCn = null;
    const server = tls.createServer(
      { key: serverKeyPem, cert: serverCertPem, ca: caPem, requestCert: true, rejectUnauthorized: true },
      socket => {
        seenClientCn = socket.getPeerCertificate()?.subject?.CN || null;
        socket.end('OK');
      },
    );
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      const response = await new Promise((resolve, reject) => {
        const client = tls.connect(
          applyMtlsTlsOptions({ host: '127.0.0.1', port, servername: 'localhost', rejectUnauthorized: true }, cfg),
          () => {
            let data = '';
            client.setEncoding('utf8');
            client.on('data', chunk => { data += chunk; });
            client.on('end', () => resolve(data));
          },
        );
        client.on('error', reject);
      });
      expect(response).toBe('OK');
      expect(seenClientCn).toBe('mailflow-client');
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });

  it('presents the .p12 client cert and trusts the custom CA in safeFetch (undici)', async () => {
    initMtlsConfig({
      MTLS_P12_PATH: clientP12ProtectedPath,
      MTLS_P12_PASSPHRASE: passphrase,
      MTLS_CA_PATH: caPemPath,
    });

    let seenClientCn = null;
    const server = https.createServer(
      { key: serverKeyPem, cert: serverCertPem, ca: caPem, requestCert: true, rejectUnauthorized: true },
      (req, res) => {
        seenClientCn = req.socket.getPeerCertificate()?.subject?.CN || null;
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('mtls-http-ok');
      },
    );
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
      const res = await safeFetch(`https://127.0.0.1:${port}/`, {}, { allowPrivate: true });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe('mtls-http-ok');
      expect(seenClientCn).toBe('mailflow-client');
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });

  it('injects mTLS options into createSmtpTransport when enabled and omits them when disabled', async () => {
    const captured = [];
    const fakeCreateTransport = opts => {
      captured.push(opts);
      return { verify: async () => true, close() {} };
    };

    const resolved = { host: '127.0.0.1', addresses: ['127.0.0.1'], servername: 'mail.example.com' };

    // Disabled
    initMtlsConfig({});
    await createSmtpTransport(resolved, { port: 465, secure: true, tls: { rejectUnauthorized: true } }, fakeCreateTransport).verify();
    expect(captured[0].tls).toEqual({ rejectUnauthorized: true });

    // Enabled
    initMtlsConfig({
      MTLS_P12_PATH: clientP12ProtectedPath,
      MTLS_P12_PASSPHRASE: passphrase,
      MTLS_CA_PATH: caPemPath,
    });
    await createSmtpTransport(resolved, { port: 465, secure: true, tls: { rejectUnauthorized: true, servername: 'mail.example.com' } }, fakeCreateTransport).verify();
    expect(Buffer.isBuffer(captured[1].tls.pfx)).toBe(true);
    expect(captured[1].tls.passphrase).toBe(passphrase);
    expect(Array.isArray(captured[1].tls.ca)).toBe(true);
    expect(captured[1].tls.servername).toBe('mail.example.com');
  });
});
