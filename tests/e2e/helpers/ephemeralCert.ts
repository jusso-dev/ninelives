import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

export interface EphemeralIdpCertificate {
  certDir: string;
  privateKeyPath: string;
  certPath: string;
  privateKeyPem: string;
  certPem: string;
  certDerBase64: string;
}

const ENV_CERT_DIR_KEY = 'NINELIVES_E2E_SAML_CERT_DIR';

/**
 * Generates (once per test run) a fresh ephemeral RSA-2048 X.509 self-signed certificate
 * in os.tmpdir() for signing real XMLDSig SAML 2.0 responses. Never writes key material
 * inside the repository tree.
 */
export function ensureEphemeralIdpCert(): EphemeralIdpCertificate {
  let certDir = process.env[ENV_CERT_DIR_KEY];

  if (!certDir || !fs.existsSync(path.join(certDir, 'idp.key')) || !fs.existsSync(path.join(certDir, 'idp.crt'))) {
    certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ninelives-e2e-saml-idp-'));
    const privateKeyPath = path.join(certDir, 'idp.key');
    const certPath = path.join(certDir, 'idp.crt');

    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-sha256',
        '-days',
        '1',
        '-keyout',
        privateKeyPath,
        '-out',
        certPath,
        '-subj',
        '/CN=NineLives-E2E-Entra-IdP/O=NineLives-E2E-Tests'
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    // Restrict private key permissions to owner-only
    fs.chmodSync(privateKeyPath, 0o600);
    process.env[ENV_CERT_DIR_KEY] = certDir;
  }

  const privateKeyPath = path.join(certDir, 'idp.key');
  const certPath = path.join(certDir, 'idp.crt');
  const privateKeyPem = fs.readFileSync(privateKeyPath, 'utf8');
  const certPem = fs.readFileSync(certPath, 'utf8');
  const certDerBase64 = certPem
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '');

  return {
    certDir,
    privateKeyPath,
    certPath,
    privateKeyPem,
    certPem,
    certDerBase64
  };
}

/**
 * Removes the ephemeral RSA-2048 IdP certificate directory from os.tmpdir().
 */
export function cleanupEphemeralIdpCert(): void {
  const certDir = process.env[ENV_CERT_DIR_KEY];
  if (!certDir) {
    return;
  }

  // Guard: only delete directories we created inside os.tmpdir()
  const resolvedTmp = path.resolve(os.tmpdir());
  const resolvedTarget = path.resolve(certDir);
  if (
    resolvedTarget.startsWith(resolvedTmp + path.sep) &&
    path.basename(resolvedTarget).startsWith('ninelives-e2e-saml-idp-')
  ) {
    fs.rmSync(resolvedTarget, { recursive: true, force: true });
  }
}
