import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export interface PeerIdentity {
  nodeId: string;
  signingPublicKeyPem: string;
  signingPrivateKeyPem: string;
  dhPublicKeyPem: string;
  dhPrivateKeyPem: string;
}

export interface SignedEnvelope<T = unknown> {
  version: 1;
  senderNodeId: string;
  senderSigningPublicKeyPem: string;
  senderDhPublicKeyPem: string;
  timestamp: number;
  nonce: string;
  payloadType: string;
  payload: T;
  signatureBase64: string;
}

export interface EncryptedPayload {
  algorithm: 'aes-256-gcm';
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
  ephemeralDhPublicKeyPem?: string;
}

export function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function deriveNodeIdFromPublicKey(signingPublicKeyPem: string): string {
  return sha256Hex(Buffer.from(signingPublicKeyPem, 'utf8')).slice(0, 40);
}

export function generateIdentity(): PeerIdentity {
  const signKeyPair = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const dhKeyPair = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const signingPublicKeyPem = signKeyPair.publicKey.toString();
  const signingPrivateKeyPem = signKeyPair.privateKey.toString();
  const dhPublicKeyPem = dhKeyPair.publicKey.toString();
  const dhPrivateKeyPem = dhKeyPair.privateKey.toString();

  return {
    nodeId: deriveNodeIdFromPublicKey(signingPublicKeyPem),
    signingPublicKeyPem,
    signingPrivateKeyPem,
    dhPublicKeyPem,
    dhPrivateKeyPem,
  };
}

export function loadOrCreateIdentity(identityFilePath: string): PeerIdentity {
  const dir = path.dirname(identityFilePath);
  fs.mkdirSync(dir, { recursive: true });

  if (fs.existsSync(identityFilePath)) {
    const raw = fs.readFileSync(identityFilePath, 'utf8');
    const parsed = JSON.parse(raw) as PeerIdentity;
    if (
      parsed.signingPublicKeyPem &&
      parsed.signingPrivateKeyPem &&
      parsed.dhPublicKeyPem &&
      parsed.dhPrivateKeyPem
    ) {
      const expectedId = deriveNodeIdFromPublicKey(parsed.signingPublicKeyPem);
      return {
        ...parsed,
        nodeId: expectedId,
      };
    }
  }

  const generated = generateIdentity();
  fs.writeFileSync(identityFilePath, JSON.stringify(generated, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });
  return generated;
}

function canonicalPayloadBytes(
  version: number,
  senderNodeId: string,
  senderSigningPublicKeyPem: string,
  senderDhPublicKeyPem: string,
  timestamp: number,
  nonce: string,
  payloadType: string,
  payload: unknown
): Buffer {
  const canonical = JSON.stringify({
    version,
    senderNodeId,
    senderSigningPublicKeyPem,
    senderDhPublicKeyPem,
    timestamp,
    nonce,
    payloadType,
    payload,
  });
  return Buffer.from(canonical, 'utf8');
}

export function signData(privateKeyPem: string, data: Buffer | string): string {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const sig = crypto.sign(null, buf, crypto.createPrivateKey(privateKeyPem));
  return sig.toString('base64');
}

export function verifySignature(
  publicKeyPem: string,
  data: Buffer | string,
  signatureBase64: string
): boolean {
  try {
    const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
    const sig = Buffer.from(signatureBase64, 'base64');
    return crypto.verify(null, buf, crypto.createPublicKey(publicKeyPem), sig);
  } catch {
    return false;
  }
}

export function createSignedEnvelope<T>(
  identity: PeerIdentity,
  payloadType: string,
  payload: T
): SignedEnvelope<T> {
  const version: 1 = 1;
  const timestamp = Date.now();
  const nonce = crypto.randomBytes(16).toString('hex');
  const bytes = canonicalPayloadBytes(
    version,
    identity.nodeId,
    identity.signingPublicKeyPem,
    identity.dhPublicKeyPem,
    timestamp,
    nonce,
    payloadType,
    payload
  );
  const signatureBase64 = signData(identity.signingPrivateKeyPem, bytes);

  return {
    version,
    senderNodeId: identity.nodeId,
    senderSigningPublicKeyPem: identity.signingPublicKeyPem,
    senderDhPublicKeyPem: identity.dhPublicKeyPem,
    timestamp,
    nonce,
    payloadType,
    payload,
    signatureBase64,
  };
}

export function verifySignedEnvelope<T>(
  envelope: SignedEnvelope<T>,
  maxSkewMs = 5 * 60 * 1000
): { valid: boolean; reason?: string } {
  if (!envelope || envelope.version !== 1) {
    return { valid: false, reason: 'Unsupported envelope version.' };
  }
  if (!envelope.senderNodeId || !envelope.senderSigningPublicKeyPem || !envelope.signatureBase64) {
    return { valid: false, reason: 'Missing envelope identity or signature fields.' };
  }

  const derivedId = deriveNodeIdFromPublicKey(envelope.senderSigningPublicKeyPem);
  if (derivedId !== envelope.senderNodeId) {
    return { valid: false, reason: 'Sender nodeId does not match signing public key hash.' };
  }

  const age = Math.abs(Date.now() - envelope.timestamp);
  if (age > maxSkewMs) {
    return { valid: false, reason: 'Envelope timestamp outside acceptable clock skew window.' };
  }

  const bytes = canonicalPayloadBytes(
    envelope.version,
    envelope.senderNodeId,
    envelope.senderSigningPublicKeyPem,
    envelope.senderDhPublicKeyPem,
    envelope.timestamp,
    envelope.nonce,
    envelope.payloadType,
    envelope.payload
  );

  const ok = verifySignature(envelope.senderSigningPublicKeyPem, bytes, envelope.signatureBase64);
  if (!ok) {
    return { valid: false, reason: 'Ed25519 signature verification failed.' };
  }

  return { valid: true };
}

export function deriveSharedSecretKey(
  localDhPrivateKeyPem: string,
  remoteDhPublicKeyPem: string,
  contextInfo = 'p2p-sync-messaging-e2e-v1'
): Buffer {
  const rawSharedSecret = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(localDhPrivateKeyPem),
    publicKey: crypto.createPublicKey(remoteDhPublicKeyPem),
  });

  const derived = crypto.hkdfSync(
    'sha256',
    Buffer.from(rawSharedSecret),
    Buffer.from('p2p-distributed-log-salt-v1', 'utf8'),
    Buffer.from(contextInfo, 'utf8'),
    32
  );

  return Buffer.from(derived);
}

export function encryptWithSharedKey(
  sharedKey32Bytes: Buffer,
  plaintext: Buffer | string
): EncryptedPayload {
  if (sharedKey32Bytes.length !== 32) {
    throw new Error('AES-256-GCM key must be exactly 32 bytes.');
  }

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', sharedKey32Bytes, iv);
  const plainBuf = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    algorithm: 'aes-256-gcm',
    ivBase64: iv.toString('base64'),
    authTagBase64: authTag.toString('base64'),
    ciphertextBase64: ciphertext.toString('base64'),
  };
}

export function decryptWithSharedKey(
  sharedKey32Bytes: Buffer,
  encrypted: EncryptedPayload
): Buffer {
  if (sharedKey32Bytes.length !== 32) {
    throw new Error('AES-256-GCM key must be exactly 32 bytes.');
  }
  if (encrypted.algorithm !== 'aes-256-gcm') {
    throw new Error(`Unsupported encryption algorithm: ${encrypted.algorithm}`);
  }

  const iv = Buffer.from(encrypted.ivBase64, 'base64');
  const authTag = Buffer.from(encrypted.authTagBase64, 'base64');
  const ciphertext = Buffer.from(encrypted.ciphertextBase64, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', sharedKey32Bytes, iv);
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function encryptForPeer(
  senderIdentity: PeerIdentity,
  recipientDhPublicKeyPem: string,
  plaintext: Buffer | string
): EncryptedPayload {
  const sharedKey = deriveSharedSecretKey(senderIdentity.dhPrivateKeyPem, recipientDhPublicKeyPem);
  const encrypted = encryptWithSharedKey(sharedKey, plaintext);
  return {
    ...encrypted,
    ephemeralDhPublicKeyPem: senderIdentity.dhPublicKeyPem,
  };
}

export function decryptFromPeer(
  recipientIdentity: PeerIdentity,
  senderDhPublicKeyPem: string,
  encrypted: EncryptedPayload
): Buffer {
  const peerDhKey = encrypted.ephemeralDhPublicKeyPem || senderDhPublicKeyPem;
  const sharedKey = deriveSharedSecretKey(recipientIdentity.dhPrivateKeyPem, peerDhKey);
  return decryptWithSharedKey(sharedKey, encrypted);
}