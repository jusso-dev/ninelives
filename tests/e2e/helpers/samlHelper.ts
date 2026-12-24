import * as crypto from 'node:crypto';
import type { Page } from '@playwright/test';
import { ensureEphemeralIdpCert } from './ephemeralCert';

// NINELIVES_E2E_PORT lets several runs share a machine. Each starts its own server with its own data.
export const E2E_BASE_URL = `http://127.0.0.1:${process.env.NINELIVES_E2E_PORT ?? '18085'}`;
export const E2E_SP_ENTITY_ID = `${E2E_BASE_URL}/saml/metadata`;
export const E2E_ACS_URL = `${E2E_BASE_URL}/saml/acs`;
export const E2E_IDP_ENTITY_ID = 'https://sts.windows.net/e2e-entra-tenant-id/';
export const E2E_IDP_SSO_URL = 'https://login.microsoftonline.com/e2e-entra-tenant-id/saml2';
export const E2E_SENTINEL_HMAC_SECRET = 'e2e-sentinel-hmac-secret-for-playwright-tests-only';

export const ENTRA_GROUPS = {
  SOC_VIEWER: '11111111-1111-1111-1111-111111111111',
  SOC_ANALYST: '22222222-2222-2222-2222-222222222222',
  DETONATION_OPERATOR: '33333333-3333-3333-3333-333333333333',
  PLATFORM_ADMIN: '44444444-4444-4444-4444-444444444444'
} as const;

const SAMLP_NS = 'urn:oasis:names:tc:SAML:2.0:protocol';
const SAML_NS = 'urn:oasis:names:tc:SAML:2.0:assertion';
const DS_NS = 'http://www.w3.org/2000/09/xmldsig#';
const EXC_C14N_ALG = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED_SIG_ALG = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
const DIGEST_SHA256_ALG = 'http://www.w3.org/2001/04/xmlenc#sha256';
const SIG_RSA_SHA256_ALG = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

const STATUS_SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
const BEARER_METHOD = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';
const NAMEID_EMAIL = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const AUTHN_CTX_PASSWORD = 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport';

const CLAIM_EMAIL = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress';
const CLAIM_DISPLAY_NAME = 'http://schemas.microsoft.com/identity/claims/displayname';
const CLAIM_GROUPS = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups';
const CLAIM_ROLE = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/role';

export interface SamlResponseOptions {
  email: string;
  displayName?: string;
  entraGroupGuids?: string[];
  entraAppRoles?: string[];
  inResponseTo?: string;
  relayState?: string;
  idpEntityId?: string;
  spEntityId?: string;
  acsUrl?: string;
  privateKeyPem?: string;
  certDerBase64?: string;
}

export interface SamlPostResult {
  acsStatus: number;
  acsBody: string | null;
  finalUrl: string;
}

function escapeXmlText(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r/g, '&#xD;');
}

function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/"/g, '&quot;')
    .replace(/\t/g, '&#x9;')
    .replace(/\n/g, '&#xA;')
    .replace(/\r/g, '&#xD;');
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function formatSamlUtc(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Builds a standards-compliant SAML 2.0 <samlp:Response> with an enveloped XMLDSig
 * RSA-SHA256 signature over <saml:Assertion> canonicalized with Exclusive XML C14N 1.0
 * (http://www.w3.org/2001/10/xml-exc-c14n#).
 */
export function buildSignedSamlResponse(options: SamlResponseOptions): string {
  const ephemeral = ensureEphemeralIdpCert();
  const privateKeyPem = options.privateKeyPem ?? ephemeral.privateKeyPem;
  const certDerBase64 = options.certDerBase64 ?? ephemeral.certDerBase64;

  const idpEntityId = options.idpEntityId ?? E2E_IDP_ENTITY_ID;
  const spEntityId = options.spEntityId ?? E2E_SP_ENTITY_ID;
  const acsUrl = options.acsUrl ?? E2E_ACS_URL;
  const displayName = options.displayName ?? options.email;

  const responseId = `_resp_${crypto.randomBytes(16).toString('hex')}`;
  const assertionId = `_assert_${crypto.randomBytes(16).toString('hex')}`;
  const sessionIndex = `_sess_${crypto.randomBytes(8).toString('hex')}`;

  const now = new Date();
  const issueInstant = formatSamlUtc(now);
  const notBefore = formatSamlUtc(new Date(now.getTime() - 60_000));
  const notOnOrAfter = formatSamlUtc(new Date(now.getTime() + 10 * 60_000));

  const attributes: string[] = [
    `<saml:Attribute Name="${escapeXmlAttr(CLAIM_EMAIL)}"><saml:AttributeValue>${escapeXmlText(options.email)}</saml:AttributeValue></saml:Attribute>`,
    `<saml:Attribute Name="${escapeXmlAttr(CLAIM_DISPLAY_NAME)}"><saml:AttributeValue>${escapeXmlText(displayName)}</saml:AttributeValue></saml:Attribute>`
  ];

  if (options.entraGroupGuids && options.entraGroupGuids.length > 0) {
    const values = options.entraGroupGuids
      .map((guid) => `<saml:AttributeValue>${escapeXmlText(guid)}</saml:AttributeValue>`)
      .join('');
    attributes.push(`<saml:Attribute Name="${escapeXmlAttr(CLAIM_GROUPS)}">${values}</saml:Attribute>`);
  }

  if (options.entraAppRoles && options.entraAppRoles.length > 0) {
    const values = options.entraAppRoles
      .map((role) => `<saml:AttributeValue>${escapeXmlText(role)}</saml:AttributeValue>`)
      .join('');
    attributes.push(`<saml:Attribute Name="${escapeXmlAttr(CLAIM_ROLE)}">${values}</saml:Attribute>`);
  }

  // Attributes on every element are strictly sorted lexicographically by LocalName
  // and all elements use explicit closing tags with zero formatting whitespace so the
  // serialized XML matches Exclusive XML C14N 1.0 (xml-exc-c14n#) byte-for-byte.
  const scdInResponseTo = options.inResponseTo
    ? ` InResponseTo="${escapeXmlAttr(options.inResponseTo)}"`
    : '';

  const assertionOpen =
    `<saml:Assertion xmlns:saml="${escapeXmlAttr(SAML_NS)}"` +
    ` ID="${escapeXmlAttr(assertionId)}"` +
    ` IssueInstant="${escapeXmlAttr(issueInstant)}"` +
    ` Version="2.0">`;

  const issuerElement = `<saml:Issuer>${escapeXmlText(idpEntityId)}</saml:Issuer>`;

  const assertionBodyAfterIssuer =
    `<saml:Subject>` +
    `<saml:NameID Format="${escapeXmlAttr(NAMEID_EMAIL)}">${escapeXmlText(options.email)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="${escapeXmlAttr(BEARER_METHOD)}">` +
    `<saml:SubjectConfirmationData${scdInResponseTo} NotOnOrAfter="${escapeXmlAttr(notOnOrAfter)}" Recipient="${escapeXmlAttr(acsUrl)}"></saml:SubjectConfirmationData>` +
    `</saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    `<saml:Conditions NotBefore="${escapeXmlAttr(notBefore)}" NotOnOrAfter="${escapeXmlAttr(notOnOrAfter)}">` +
    `<saml:AudienceRestriction>` +
    `<saml:Audience>${escapeXmlText(spEntityId)}</saml:Audience>` +
    `</saml:AudienceRestriction>` +
    `</saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${escapeXmlAttr(issueInstant)}" SessionIndex="${escapeXmlAttr(sessionIndex)}">` +
    `<saml:AuthnContext>` +
    `<saml:AuthnContextClassRef>${escapeXmlText(AUTHN_CTX_PASSWORD)}</saml:AuthnContextClassRef>` +
    `</saml:AuthnContext>` +
    `</saml:AuthnStatement>` +
    `<saml:AttributeStatement>${attributes.join('')}</saml:AttributeStatement>`;

  const assertionClose = `</saml:Assertion>`;

  // 1. Canonical <saml:Assertion> without enveloped <ds:Signature>
  const canonicalAssertionXml = `${assertionOpen}${issuerElement}${assertionBodyAfterIssuer}${assertionClose}`;
  const digestBase64 = crypto
    .createHash('sha256')
    .update(Buffer.from(canonicalAssertionXml, 'utf8'))
    .digest('base64');

  // 2. Canonical <ds:SignedInfo> (visibly utilizes prefix 'ds', so xmlns:ds is emitted on ds:SignedInfo)
  const canonicalSignedInfoXml =
    `<ds:SignedInfo xmlns:ds="${escapeXmlAttr(DS_NS)}">` +
    `<ds:CanonicalizationMethod Algorithm="${escapeXmlAttr(EXC_C14N_ALG)}"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="${escapeXmlAttr(SIG_RSA_SHA256_ALG)}"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${escapeXmlAttr(assertionId)}">` +
    `<ds:Transforms>` +
    `<ds:Transform Algorithm="${escapeXmlAttr(ENVELOPED_SIG_ALG)}"></ds:Transform>` +
    `<ds:Transform Algorithm="${escapeXmlAttr(EXC_C14N_ALG)}"></ds:Transform>` +
    `</ds:Transforms>` +
    `<ds:DigestMethod Algorithm="${escapeXmlAttr(DIGEST_SHA256_ALG)}"></ds:DigestMethod>` +
    `<ds:DigestValue>${escapeXmlText(digestBase64)}</ds:DigestValue>` +
    `</ds:Reference>` +
    `</ds:SignedInfo>`;

  // 3. Sign canonical <ds:SignedInfo> with RSA-SHA256 (PKCS#1 v1.5)
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(Buffer.from(canonicalSignedInfoXml, 'utf8'));
  signer.end();
  const signatureBase64 = signer.sign(privateKeyPem, 'base64');

  const signatureXml =
    `<ds:Signature xmlns:ds="${escapeXmlAttr(DS_NS)}">` +
    canonicalSignedInfoXml +
    `<ds:SignatureValue>${escapeXmlText(signatureBase64)}</ds:SignatureValue>` +
    `<ds:KeyInfo>` +
    `<ds:X509Data>` +
    `<ds:X509Certificate>${escapeXmlText(certDerBase64)}</ds:X509Certificate>` +
    `</ds:X509Data>` +
    `</ds:KeyInfo>` +
    `</ds:Signature>`;

  // 4. Insert enveloped <ds:Signature> immediately after <saml:Issuer> (SAML 2.0 schema order)
  const signedAssertionXml = `${assertionOpen}${issuerElement}${signatureXml}${assertionBodyAfterIssuer}${assertionClose}`;

  // 5. Wrap in <samlp:Response>
  const respInResponseTo = options.inResponseTo
    ? ` InResponseTo="${escapeXmlAttr(options.inResponseTo)}"`
    : '';

  const responseXml =
    `<samlp:Response xmlns:saml="${escapeXmlAttr(SAML_NS)}" xmlns:samlp="${escapeXmlAttr(SAMLP_NS)}"` +
    ` Destination="${escapeXmlAttr(acsUrl)}"` +
    ` ID="${escapeXmlAttr(responseId)}"` +
    `${respInResponseTo}` +
    ` IssueInstant="${escapeXmlAttr(issueInstant)}"` +
    ` Version="2.0">` +
    `<saml:Issuer>${escapeXmlText(idpEntityId)}</saml:Issuer>` +
    `<samlp:Status>` +
    `<samlp:StatusCode Value="${escapeXmlAttr(STATUS_SUCCESS)}"></samlp:StatusCode>` +
    `</samlp:Status>` +
    signedAssertionXml +
    `</samlp:Response>`;

  return Buffer.from(responseXml, 'utf8').toString('base64');
}

/**
 * Submits a real HTML HTTP-POST SAML 2.0 Assertion Consumer Service (<form method="POST" action="/saml/acs">)
 * inside the live Chromium browser so the browser receives the real HttpOnly Set-Cookie header
 * and follows the 302 redirect to '/' (or displays the 401 failure on fail-closed rejection).
 */
export async function loginViaSamlPost(
  page: Page,
  baseUrl: string,
  options: SamlResponseOptions
): Promise<SamlPostResult> {
  const normalizedBaseUrl = baseUrl.replace(/\/+$/, '');
  const acsUrl = options.acsUrl ?? `${normalizedBaseUrl}/saml/acs`;
  const spEntityId = options.spEntityId ?? `${normalizedBaseUrl}/saml/metadata`;
  const relayState = options.relayState ?? '/';

  const samlResponseBase64 = buildSignedSamlResponse({
    ...options,
    acsUrl,
    spEntityId
  });

  // Render an IdP HTTP-POST auto-submit form on a clean document (mimicking Entra ID login.microsoftonline.com)
  await page.goto('about:blank');
  await page.setContent(
    `<!DOCTYPE html>
<html lang="en">
<body>
  <form id="entra-saml-post" method="POST" action="${escapeHtmlAttr(acsUrl)}">
    <input type="hidden" name="SAMLResponse" value="${escapeHtmlAttr(samlResponseBase64)}" />
    <input type="hidden" name="RelayState" value="${escapeHtmlAttr(relayState)}" />
    <button id="entra-saml-submit" type="submit">Continue to NineLives</button>
  </form>
</body>
</html>`
  );

  const [acsResponse] = await Promise.all([
    page.waitForResponse(
      (res) => res.url() === acsUrl && res.request().method() === 'POST',
      { timeout: 15_000 }
    ),
    page.click('#entra-saml-submit')
  ]);

  const acsStatus = acsResponse.status();
  let acsBody: string | null = null;

  if (acsStatus >= 300 && acsStatus < 400) {
    await page.waitForURL((url) => url.origin === normalizedBaseUrl && url.pathname === relayState, {
      timeout: 15_000
    });
    await page.waitForLoadState('networkidle');
  } else {
    try {
      acsBody = await acsResponse.text();
    } catch {
      acsBody = null;
    }
    await page.waitForLoadState('domcontentloaded');
  }

  return {
    acsStatus,
    acsBody,
    finalUrl: page.url()
  };
}

/**
 * Computes the Microsoft Sentinel webhook HMAC-SHA256 signature matching
 * NineLives.Security.Auth.SentinelHmacValidator ("sha256=<64-char lowercase hex>").
 */
export function computeSentinelSignature(
  body: string | Buffer,
  timestamp: string | null | undefined,
  secret: string
): string {
  const hmac = crypto.createHmac('sha256', Buffer.from(secret, 'utf8'));
  const bodyBytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;

  if (timestamp && timestamp.trim().length > 0) {
    hmac.update(Buffer.from(`${timestamp.trim()}.`, 'utf8'));
  }

  hmac.update(bodyBytes);
  return `sha256=${hmac.digest('hex')}`;
}
