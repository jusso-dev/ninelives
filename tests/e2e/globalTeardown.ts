import { cleanupEphemeralIdpCert } from './helpers/ephemeralCert';

export default async function globalTeardown(): Promise<void> {
  cleanupEphemeralIdpCert();
}
