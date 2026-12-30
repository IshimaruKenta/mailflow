// Optional client-side mTLS (PKCS#12 .p12) and custom CA support for outgoing
// mail-server TLS connections (IMAP, SMTP, ManageSieve, and HTTPS/CardDAV).
//
// Everything is read from disk once at startup and kept strictly in memory as
// Buffers/strings; unencrypted private keys are never written to disk, and
// passphrases / key material are never logged.

import crypto from 'node:crypto';
import fs from 'node:fs';
import tls from 'node:tls';

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

function normalizePath(value) {
  if (typeof value !== 'string') return '';
  return value.trim();
}

function loadCustomCa(caPath) {
  let raw;
  try {
    raw = fs.readFileSync(caPath);
  } catch (err) {
    throw new Error(`Failed to read MTLS_CA_PATH ("${caPath}"): ${err.message}`, { cause: err });
  }
  if (!raw.length) {
    throw new Error(`MTLS_CA_PATH ("${caPath}") is empty.`);
  }

  const text = raw.toString('utf8');
  const pemBlocks = text.match(PEM_CERT_RE);
  if (pemBlocks && pemBlocks.length > 0) {
    for (const block of pemBlocks) {
      try {
        new crypto.X509Certificate(block);
      } catch (err) {
        throw new Error(`MTLS_CA_PATH ("${caPath}") contains an invalid PEM certificate: ${err.message}`, { cause: err });
      }
    }
    return { pem: pemBlocks.join('\n'), certCount: pemBlocks.length };
  }

  // Fallback: single DER-encoded X.509 certificate
  try {
    const cert = new crypto.X509Certificate(raw);
    return { pem: cert.toString(), certCount: 1 };
  } catch (err) {
    throw new Error(
      `MTLS_CA_PATH ("${caPath}") is not a valid PEM or DER X.509 certificate: ${err.message}`,
      { cause: err },
    );
  }
}

function validatePkcs12(pfx, p12Path, rawPassphrase) {
  const hasExplicitPassphrase = typeof rawPassphrase === 'string' && rawPassphrase.length > 0;
  const attempts = hasExplicitPassphrase ? [rawPassphrase] : ['', undefined];
  let lastErr;

  for (const candidate of attempts) {
    try {
      const ctxOpts = candidate === undefined ? { pfx } : { pfx, passphrase: candidate };
      tls.createSecureContext(ctxOpts);
      return { passphrase: candidate, hasPassphrase: hasExplicitPassphrase };
    } catch (err) {
      lastErr = err;
    }
  }

  const code = lastErr?.code || '';
  const msg = String(lastErr?.message || '');
  if (code === 'ERR_OSSL_EVP_UNSUPPORTED' || /unsupported/i.test(msg)) {
    throw new Error(
      `Failed to load MTLS_P12_PATH ("${p12Path}"): PKCS#12 uses a legacy cipher unsupported by OpenSSL 3. `
      + 'Re-export the .p12 with AES-256-CBC (modern OpenSSL) or run with NODE_OPTIONS=--openssl-legacy-provider.',
      { cause: lastErr },
    );
  }
  if (/mac verify failure|bad decrypt|invalid password|wrong password|passphrase/i.test(msg)) {
    const hint = hasExplicitPassphrase
      ? 'check that MTLS_P12_PASSPHRASE matches the bundle password.'
      : 'this bundle appears to be password-protected — set MTLS_P12_PASSPHRASE.';
    throw new Error(`Failed to unlock MTLS_P12_PATH ("${p12Path}"): ${hint}`, { cause: lastErr });
  }
  throw new Error(
    `Failed to load PKCS#12 bundle from MTLS_P12_PATH ("${p12Path}"): ${msg || 'invalid PKCS#12 file'}`,
    { cause: lastErr },
  );
}

/**
 * Pure loader: reads and validates MTLS_P12_PATH / MTLS_P12_PASSPHRASE / MTLS_CA_PATH
 * from `env` without mutating module state.
 */
export function loadMtlsConfig(env = process.env) {
  const p12Path = normalizePath(env.MTLS_P12_PATH);
  const caPath = normalizePath(env.MTLS_CA_PATH);

  if (!p12Path && !caPath) {
    return Object.freeze({
      enabled: false,
      hasClientCert: false,
      hasCustomCa: false,
      p12Path: '',
      caPath: '',
      caCertCount: 0,
      hasPassphrase: false,
      tlsOptions: Object.freeze({}),
    });
  }

  const tlsOptions = {};
  let hasClientCert = false;
  let hasPassphrase = false;
  let hasCustomCa = false;
  let caCertCount = 0;

  if (p12Path) {
    let pfx;
    try {
      pfx = fs.readFileSync(p12Path);
    } catch (err) {
      throw new Error(`Failed to read MTLS_P12_PATH ("${p12Path}"): ${err.message}`, { cause: err });
    }
    if (!pfx.length) {
      throw new Error(`MTLS_P12_PATH ("${p12Path}") is empty.`);
    }
    const validated = validatePkcs12(pfx, p12Path, env.MTLS_P12_PASSPHRASE);
    tlsOptions.pfx = pfx;
    if (validated.passphrase !== undefined) {
      tlsOptions.passphrase = validated.passphrase;
    }
    hasClientCert = true;
    hasPassphrase = validated.hasPassphrase;
  }

  if (caPath) {
    const caInfo = loadCustomCa(caPath);
    // Preserve Node's built-in root CAs alongside the custom CA so public
    // mail providers and external HTTPS endpoints continue verifying normally.
    tlsOptions.ca = [...tls.rootCertificates, caInfo.pem];
    hasCustomCa = true;
    caCertCount = caInfo.certCount;
  }

  // Cross-check the combined SecureContext (pfx + custom CA together) in memory.
  try {
    tls.createSecureContext(tlsOptions);
  } catch (err) {
    throw new Error(`Invalid mTLS TLS configuration: ${err.message}`, { cause: err });
  }

  return Object.freeze({
    enabled: true,
    hasClientCert,
    hasCustomCa,
    p12Path,
    caPath,
    caCertCount,
    hasPassphrase,
    tlsOptions: Object.freeze(tlsOptions),
  });
}

let cachedConfig = null;

/**
 * Initializes (or reloads) the process-wide mTLS configuration from `env`.
 * Throws a safe, descriptive error (never containing passphrases or keys) on failure.
 */
export function initMtlsConfig(env = process.env) {
  cachedConfig = loadMtlsConfig(env);
  return cachedConfig;
}

/**
 * Returns the cached process-wide mTLS configuration, lazily initializing from
 * `process.env` on first access.
 */
export function getMtlsConfig() {
  if (!cachedConfig) {
    cachedConfig = loadMtlsConfig(process.env);
  }
  return cachedConfig;
}

/**
 * Resets cached config so tests can exercise different environment setups cleanly.
 */
export function resetMtlsConfigForTest() {
  cachedConfig = null;
}

/**
 * Merges configured mTLS options (`pfx`, `passphrase`, `ca`) into an outgoing
 * Node.js TLS options object. When mTLS is not configured, returns `tlsOpts`
 * unmodified so existing non-mTLS behavior and tests remain unchanged.
 */
export function applyMtlsTlsOptions(tlsOpts = {}, config = getMtlsConfig()) {
  if (!config?.enabled) return tlsOpts;
  return { ...tlsOpts, ...config.tlsOptions };
}

/**
 * Formats a safe startup log line describing active mTLS settings (never logs
 * passphrases, private keys, or raw certificate material).
 */
export function formatMtlsStartupSummary(config = getMtlsConfig()) {
  if (!config?.enabled) return '';
  const parts = [];
  if (config.hasClientCert) {
    parts.push(
      `client PKCS#12 loaded from ${config.p12Path} (passphrase: ${config.hasPassphrase ? 'set' : 'none'})`,
    );
  }
  if (config.hasCustomCa) {
    const plural = config.caCertCount === 1 ? 'cert' : 'certs';
    parts.push(`custom CA loaded from ${config.caPath} (${config.caCertCount} ${plural})`);
  }
  return `[mTLS] Enabled for outgoing mail-server TLS connections — ${parts.join(', ')}`;
}
