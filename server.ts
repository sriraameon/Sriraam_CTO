import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { createRemoteJWKSet, importX509, jwtVerify } from 'jose';
import { createServer as createViteServer } from 'vite';
import {
  DEFAULT_PRIVACY_SETTINGS,
  formatBirthdayMonthDay,
  isBioVisibleToViewer,
  isValidBirthdayIso,
} from './src/lib/privacy';
import type {
  BioVisibility,
  BubbleStyle,
  GlassIntensity,
  MessageRequestPolicy,
  UserPrivacySettings,
} from './src/types';

const PORT = 3000;
const DATA_DIR = path.resolve(process.cwd(), '.data');
const VOICE_DIR = path.join(DATA_DIR, 'voice');
const STORE_PATH = path.join(DATA_DIR, 'messeeji-vault.json');

const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

const FIREBASE_PROJECT_ID = (
  process.env.VITE_FIREBASE_PROJECT_ID ||
  process.env.FIREBASE_PROJECT_ID ||
  'messeeji-9f973'
).replace(/\s+/g, '');

const RAW_FIREBASE_DATABASE_ID = (
  process.env.VITE_FIREBASE_DATABASE_ID ||
  process.env.FIREBASE_DATABASE_ID ||
  '(default)'
).replace(/\s+/g, '');
const FIREBASE_DATABASE_ID = RAW_FIREBASE_DATABASE_ID || '(default)';

const MAX_PINS_PER_CHAT = 5;
const VALID_CHAT_ID_RE = /^[a-zA-Z0-9_-]{1,160}$/;

interface DeviceSessionRecord {
  sessionId: string;
  deviceLabel: string;
  createdAt: string;
  lastActiveAt: string;
  revoked: boolean;
}

interface UserVaultRecord {
  chatLockHash?: string;
  chatLockTokenVersion?: number;
  lockedChatIds: string[];
  privacy?: UserPrivacySettings;
  knownContactUids?: string[];
  sessions?: DeviceSessionRecord[];
  archivedChatIds?: string[];
  chatReadPositions?: Record<string, number>;
  chatThemes?: Record<string, { bubbleStyle: BubbleStyle | null }>;
  drafts?: Record<string, { text: string; updatedAtMs: number }>;
}

interface PinnedMessageRecord {
  id: string;
  chatId: string;
  messageId: string;
  text: string;
  type: 'text' | 'voice';
  senderId: string;
  senderName: string;
  messageCreatedAtMs: number;
  pinnedByUid: string;
  pinnedByName: string;
  pinnedAtMs: number;
}

interface ScheduledMessageRecord {
  id: string;
  chatId: string;
  senderId: string;
  senderName: string;
  text: string;
  sendAtMs: number;
  status: 'scheduled' | 'dispatching' | 'sent' | 'cancelled' | 'failed';
  createdAtMs: number;
  updatedAtMs: number;
  sentAtMs?: number | null;
  failureReason?: string | null;
  claimToken?: string | null;
}

interface ChatPollOptionRecord {
  id: string;
  label: string;
  voterUids: string[];
}

interface ChatPollRecord {
  id: string;
  chatId: string;
  creatorUid: string;
  creatorName: string;
  question: string;
  allowVoteChange: boolean;
  status: 'open' | 'closed';
  options: ChatPollOptionRecord[];
  createdAtMs: number;
  closedAtMs: number | null;
}

interface VoiceClipRecord {
  id: string;
  ownerUid: string;
  chatId: string;
  participantUids: string[];
  mimeType: string;
  durationMs: number;
  sizeBytes: number;
  fileName: string;
  createdAt: string;
}

interface ModerationReportRecord {
  id: string;
  reporterUid: string;
  reporterUsername: string;
  targetType: 'account' | 'message';
  targetUid: string;
  targetUsername: string;
  chatId?: string;
  messageId?: string;
  messageExcerpt?: string;
  reason: string;
  details: string;
  status: 'open' | 'reviewed' | 'dismissed';
  createdAt: string;
  reviewedAt: string | null;
}

interface FeatureVoter {
  uid: string;
  name: string;
  username: string;
}

interface FeatureRequestRecord {
  id: string;
  title: string;
  description: string;
  category: string;
  authorUid: string;
  authorName: string;
  authorUsername: string;
  authorPrivateId: string;
  status: 'pending' | 'approved' | 'rejected';
  enabled: boolean;
  voters: FeatureVoter[];
  createdAt: string;
  decidedAt: string | null;
}

interface NominationPollOptionRecord {
  id: string;
  label: string;
  voterUids: string[];
}

interface NominationPollRecord {
  id: string;
  question: string;
  description: string;
  options: NominationPollOptionRecord[];
  status: 'open' | 'closed';
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
}

interface ThisOrThatPollRecord {
  id: string;
  question: string;
  optionA: string;
  optionB: string;
  votesA: string[];
  votesB: string[];
  status: 'open' | 'closed';
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
}

interface VaultStore {
  founderPasswordHash: string | null;
  founderEnvPasscodeDigest: string | null;
  founderRecoveryHash: string | null;
  founderTokenVersion: number;
  userVaults: Record<string, UserVaultRecord>;
  featureRequests: FeatureRequestRecord[];
  nominationPolls: NominationPollRecord[];
  thisOrThatPolls: ThisOrThatPollRecord[];
  voiceClips: Record<string, VoiceClipRecord>;
  reports: ModerationReportRecord[];
  pinnedMessages: Record<string, PinnedMessageRecord[]>;
  scheduledMessages: ScheduledMessageRecord[];
  chatPolls: Record<string, ChatPollRecord[]>;
}

function generateRecoveryKey(): string {
  const raw = crypto.randomBytes(12).toString('hex').toUpperCase();
  return `INFI-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}-${raw.slice(16, 20)}`;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(bucket: string, ip: string, maxAttempts: number, windowMs: number): boolean {
  const now = Date.now();
  const key = `${bucket}:${ip || 'unknown'}`;
  const existing = rateBuckets.get(key);
  if (!existing || now > existing.resetAt) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (existing.count >= maxAttempts) {
    return false;
  }
  existing.count += 1;
  return true;
}

function clearRateLimit(bucket: string, ip: string): void {
  rateBuckets.delete(`${bucket}:${ip || 'unknown'}`);
}

function ensureStore(): VaultStore {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(VOICE_DIR)) {
    fs.mkdirSync(VOICE_DIR, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(STORE_PATH)) {
    const initial: VaultStore = {
      founderPasswordHash: null,
      founderEnvPasscodeDigest: null,
      founderRecoveryHash: null,
      founderTokenVersion: 1,
      userVaults: {},
      featureRequests: [],
      nominationPolls: [],
      thisOrThatPolls: [],
      voiceClips: {},
      reports: [],
      pinnedMessages: {},
      scheduledMessages: [],
      chatPolls: {},
    };
    fs.writeFileSync(STORE_PATH, JSON.stringify(initial, null, 2), { mode: 0o600 });
    return initial;
  }
  try {
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<VaultStore>;
    return {
      founderPasswordHash: parsed.founderPasswordHash ?? null,
      founderEnvPasscodeDigest: parsed.founderEnvPasscodeDigest ?? null,
      founderRecoveryHash: parsed.founderRecoveryHash ?? null,
      founderTokenVersion: typeof parsed.founderTokenVersion === 'number' ? parsed.founderTokenVersion : 1,
      userVaults: parsed.userVaults ?? {},
      featureRequests: Array.isArray(parsed.featureRequests) ? parsed.featureRequests : [],
      nominationPolls: Array.isArray(parsed.nominationPolls) ? parsed.nominationPolls : [],
      thisOrThatPolls: Array.isArray(parsed.thisOrThatPolls) ? parsed.thisOrThatPolls : [],
      voiceClips: parsed.voiceClips && typeof parsed.voiceClips === 'object' ? parsed.voiceClips : {},
      reports: Array.isArray(parsed.reports) ? parsed.reports : [],
      pinnedMessages:
        parsed.pinnedMessages && typeof parsed.pinnedMessages === 'object' ? parsed.pinnedMessages : {},
      scheduledMessages: Array.isArray(parsed.scheduledMessages) ? parsed.scheduledMessages : [],
      chatPolls: parsed.chatPolls && typeof parsed.chatPolls === 'object' ? parsed.chatPolls : {},
    };
  } catch {
    return {
      founderPasswordHash: null,
      founderEnvPasscodeDigest: null,
      founderRecoveryHash: null,
      founderTokenVersion: 1,
      userVaults: {},
      featureRequests: [],
      nominationPolls: [],
      thisOrThatPolls: [],
      voiceClips: {},
      reports: [],
      pinnedMessages: {},
      scheduledMessages: [],
      chatPolls: {},
    };
  }
}

function saveStore(store: VaultStore): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
  const tmpPath = `${STORE_PATH}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), { mode: 0o600 });
  fs.renameSync(tmpPath, STORE_PATH);
}

let vaultStore: VaultStore = ensureStore();

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordHash(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

function verifyPlainSecret(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

interface SignedTokenPayload {
  sub: string;
  purpose: 'chat-lock' | 'founder';
  exp: number;
  ver?: number;
}

function signSessionToken(
  sub: string,
  purpose: SignedTokenPayload['purpose'],
  ttlSeconds = 14400,
  ver?: number
): string {
  const payload: SignedTokenPayload = {
    sub,
    purpose,
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
    ...(typeof ver === 'number' ? { ver } : {}),
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(
  token: string | undefined,
  expectedPurpose: SignedTokenPayload['purpose'],
  expectedSub?: string,
  expectedVer?: number
): SignedTokenPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SignedTokenPayload;
    if (payload.purpose !== expectedPurpose) return null;
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    if (expectedSub && payload.sub !== expectedSub) return null;
    if (typeof expectedVer === 'number' && payload.ver !== expectedVer) return null;
    return payload;
  } catch {
    return null;
  }
}

// Cache Google's Firebase securetoken public X.509 certificates
let cachedCerts: { certs: Record<string, string>; expiresAt: number } | null = null;

async function getFirebasePublicCerts(): Promise<Record<string, string>> {
  if (cachedCerts && Date.now() < cachedCerts.expiresAt) {
    return cachedCerts.certs;
  }
  const response = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  );
  if (!response.ok) {
    throw new Error('Failed to fetch Firebase public certificates.');
  }
  const cacheControl = response.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/);
  const maxAgeMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  const certs = (await response.json()) as Record<string, string>;
  cachedCerts = { certs, expiresAt: Date.now() + maxAgeMs };
  return certs;
}

interface AuthedRequest extends Request {
  firebaseUid?: string;
  firebaseEmail?: string;
  firebaseAuthTime?: number;
  firebaseToken?: string;
}

async function verifyFirebaseBearer(req: AuthedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing Firebase authentication token.' });
    return;
  }
  const idToken = authHeader.slice(7).trim();
  try {
    const [headerB64] = idToken.split('.');
    if (!headerB64) {
      res.status(401).json({ error: 'Malformed token.' });
      return;
    }
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as {
      kid?: string;
      alg?: string;
    };
    const certs = await getFirebasePublicCerts();
    const pem = header.kid ? certs[header.kid] : undefined;
    if (!pem) {
      // Fallback check via JWKS endpoint if kid rotated
      const jwks = createRemoteJWKSet(
        new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com')
      );
      const verified = await jwtVerify(idToken, jwks, {
        issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
        audience: FIREBASE_PROJECT_ID,
      });
      if (!verified.payload.sub) {
        res.status(401).json({ error: 'Invalid user subject.' });
        return;
      }
      req.firebaseUid = verified.payload.sub;
      req.firebaseEmail = typeof verified.payload.email === 'string' ? verified.payload.email : undefined;
      req.firebaseAuthTime =
        typeof verified.payload.auth_time === 'number' ? verified.payload.auth_time : undefined;
      req.firebaseToken = idToken;
      next();
      return;
    }

    const publicKey = await importX509(pem, header.alg || 'RS256');
    const verified = await jwtVerify(idToken, publicKey, {
      issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
      audience: FIREBASE_PROJECT_ID,
    });
    if (!verified.payload.sub) {
      res.status(401).json({ error: 'Invalid user subject.' });
      return;
    }
    req.firebaseUid = verified.payload.sub;
    req.firebaseEmail = typeof verified.payload.email === 'string' ? verified.payload.email : undefined;
    req.firebaseAuthTime =
      typeof verified.payload.auth_time === 'number' ? verified.payload.auth_time : undefined;
    req.firebaseToken = idToken;
    next();
  } catch (err) {
    console.error('Firebase token verification error:', err);
    res.status(401).json({ error: 'Firebase session verification failed.' });
  }
}

function getFounderEnvSecrets(): { email: string; passcode: string } {
  const email = (process.env.FOUNDER_EMAIL || '').trim().toLowerCase();
  const passcode = (process.env.FOUNDER_PASSCODE || process.env.FOUNDER_PASSWORD || '').trim();
  return { email, passcode };
}

function hasActiveFounderPasswordOverride(envPasscode: string): boolean {
  return Boolean(
    vaultStore.founderPasswordHash &&
      vaultStore.founderEnvPasscodeDigest &&
      vaultStore.founderEnvPasscodeDigest === sha256Hex(envPasscode)
  );
}

function verifyFounderPasscode(input: string, envPasscode: string): boolean {
  if (hasActiveFounderPasswordOverride(envPasscode) && vaultStore.founderPasswordHash) {
    return verifyPasswordHash(input, vaultStore.founderPasswordHash);
  }
  return verifyPlainSecret(input, envPasscode);
}

function verifyFounderBearer(req: Request, res: Response, next: NextFunction) {
  const { email, passcode } = getFounderEnvSecrets();
  if (!email || !passcode) {
    res.status(503).json({
      error: 'Founder secrets are not configured on the server.',
    });
    return;
  }
  const token = req.headers['x-founder-token'] as string | undefined;
  const payload = verifySessionToken(
    token,
    'founder',
    `founder:${email}`,
    vaultStore.founderTokenVersion
  );
  if (!payload) {
    res.status(401).json({ error: 'Founder authorization required.' });
    return;
  }
  next();
}

function getUserVault(uid: string): UserVaultRecord {
  if (!vaultStore.userVaults[uid]) {
    vaultStore.userVaults[uid] = {
      chatLockTokenVersion: 1,
      lockedChatIds: [],
      privacy: { ...DEFAULT_PRIVACY_SETTINGS, blockedUids: [], mutedChats: {} },
      knownContactUids: [],
      sessions: [],
      archivedChatIds: [],
      chatReadPositions: {},
      chatThemes: {},
      drafts: {},
    };
  }
  const vault = vaultStore.userVaults[uid];
  if (typeof vault.chatLockTokenVersion !== 'number') {
    vault.chatLockTokenVersion = 1;
  }
  if (!vault.privacy) {
    vault.privacy = { ...DEFAULT_PRIVACY_SETTINGS, blockedUids: [], mutedChats: {} };
  }
  if (!Array.isArray(vault.knownContactUids)) {
    vault.knownContactUids = [];
  }
  if (!Array.isArray(vault.sessions)) {
    vault.sessions = [];
  }
  if (!Array.isArray(vault.archivedChatIds)) {
    vault.archivedChatIds = [];
  }
  if (!vault.chatReadPositions || typeof vault.chatReadPositions !== 'object') {
    vault.chatReadPositions = {};
  }
  if (!vault.chatThemes || typeof vault.chatThemes !== 'object') {
    vault.chatThemes = {};
  }
  if (!vault.drafts || typeof vault.drafts !== 'object') {
    vault.drafts = {};
  }
  return vault;
}

interface FirestoreChatMeta {
  id: string;
  type: 'direct' | 'group';
  participantIds: string[];
  adminIds: string[];
  disappearDurationMs: number;
}

interface FirestoreMessageMeta {
  id: string;
  senderId: string;
  senderName: string;
  text: string;
  mediaURL: string;
  createdAtMs: number;
}

interface FirestoreFieldValue {
  stringValue?: string;
  integerValue?: string | number;
  doubleValue?: number;
  timestampValue?: string;
  arrayValue?: { values?: FirestoreFieldValue[] };
}

function readStringArrayField(field?: FirestoreFieldValue): string[] {
  const values = field?.arrayValue?.values;
  if (!Array.isArray(values)) return [];
  return values
    .map((v) => (typeof v?.stringValue === 'string' ? v.stringValue : ''))
    .filter(Boolean);
}

function firestoreDocUrl(docPath: string): string {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(FIREBASE_PROJECT_ID)}/databases/${encodeURIComponent(FIREBASE_DATABASE_ID)}/documents/${docPath}`;
}

async function fetchAuthorizedChat(
  chatId: string,
  bearerToken: string,
  expectedUid: string
): Promise<{ ok: true; chat: FirestoreChatMeta } | { ok: false; status: number; error: string }> {
  if (!VALID_CHAT_ID_RE.test(chatId)) {
    return { ok: false, status: 400, error: 'Invalid chat identifier.' };
  }
  try {
    const resp = await fetch(firestoreDocUrl(`chats/${encodeURIComponent(chatId)}`), {
      headers: { Authorization: `Bearer ${bearerToken}` },
    });
    if (resp.status === 401 || resp.status === 403) {
      return { ok: false, status: 403, error: 'You are not authorized to access this conversation.' };
    }
    if (resp.status === 404) {
      return { ok: false, status: 404, error: 'Conversation not found.' };
    }
    if (!resp.ok) {
      return { ok: false, status: 502, error: 'Unable to verify conversation membership right now.' };
    }
    const payload = (await resp.json()) as { fields?: Record<string, FirestoreFieldValue> };
    const fields = payload.fields || {};
    const participantIds = readStringArrayField(fields.participantIds);
    const adminIds = readStringArrayField(fields.adminIds);
    const rawType = fields.type?.stringValue;
    const type: 'direct' | 'group' = rawType === 'group' ? 'group' : 'direct';
    const rawDisappear = Number(fields.disappearDurationMs?.integerValue ?? 0);

    if (!participantIds.includes(expectedUid)) {
      return { ok: false, status: 403, error: 'You are not a participant in this conversation.' };
    }
    return {
      ok: true,
      chat: {
        id: chatId,
        type,
        participantIds,
        adminIds,
        disappearDurationMs: Number.isFinite(rawDisappear) && rawDisappear >= 0 ? rawDisappear : 0,
      },
    };
  } catch (err) {
    console.error('Firestore chat membership verification failed:', err);
    return { ok: false, status: 502, error: 'Unable to verify conversation permissions.' };
  }
}

async function fetchAuthorizedMessage(
  chatId: string,
  messageId: string,
  bearerToken: string
): Promise<{ ok: true; message: FirestoreMessageMeta } | { ok: false; status: number; error: string }> {
  if (!VALID_CHAT_ID_RE.test(messageId)) {
    return { ok: false, status: 400, error: 'Invalid message identifier.' };
  }
  try {
    const resp = await fetch(
      firestoreDocUrl(`chats/${encodeURIComponent(chatId)}/messages/${encodeURIComponent(messageId)}`),
      { headers: { Authorization: `Bearer ${bearerToken}` } }
    );
    if (resp.status === 403) {
      return { ok: false, status: 403, error: 'Not authorized to access this message.' };
    }
    if (resp.status === 404) {
      return { ok: false, status: 404, error: 'Target message was not found.' };
    }
    if (!resp.ok) {
      return { ok: false, status: 502, error: 'Could not verify target message.' };
    }
    const payload = (await resp.json()) as { fields?: Record<string, FirestoreFieldValue> };
    const fields = payload.fields || {};
    const senderId = fields.senderId?.stringValue || '';
    const senderName = fields.senderName?.stringValue || 'Member';
    const text = fields.text?.stringValue || '';
    const mediaURL = fields.mediaURL?.stringValue || '';
    const createdAtIso = fields.createdAt?.timestampValue || '';
    const parsedMs = createdAtIso ? Date.parse(createdAtIso) : Date.now();

    return {
      ok: true,
      message: {
        id: messageId,
        senderId,
        senderName: senderName.slice(0, 64) || 'Member',
        text: text.slice(0, 4000),
        mediaURL,
        createdAtMs: Number.isFinite(parsedMs) ? parsedMs : Date.now(),
      },
    };
  } catch (err) {
    console.error('Firestore message verification failed:', err);
    return { ok: false, status: 502, error: 'Unable to verify target message.' };
  }
}

function isBlockedInDirectChat(chat: FirestoreChatMeta, senderUid: string): boolean {
  if (chat.type !== 'direct') return false;
  const senderVault = vaultStore.userVaults[senderUid];
  const senderBlocked = senderVault?.privacy?.blockedUids || [];
  for (const peerUid of chat.participantIds) {
    if (peerUid === senderUid) continue;
    if (senderBlocked.includes(peerUid)) return true;
    const peerVault = vaultStore.userVaults[peerUid];
    if (peerVault?.privacy?.blockedUids?.includes(senderUid)) return true;
  }
  return false;
}

interface ParsedServiceAccount {
  client_email: string;
  private_key: string;
}

let cachedServiceAccountToken: { accessToken: string; expiresAtMs: number } | null = null;

function getConfiguredServiceAccount(): ParsedServiceAccount | null {
  const raw = (process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '').trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<ParsedServiceAccount>;
    if (
      typeof parsed.client_email === 'string' &&
      parsed.client_email.includes('@') &&
      typeof parsed.private_key === 'string' &&
      parsed.private_key.includes('BEGIN PRIVATE KEY')
    ) {
      return { client_email: parsed.client_email, private_key: parsed.private_key };
    }
    return null;
  } catch {
    return null;
  }
}

async function getServiceAccountAccessToken(): Promise<string | null> {
  if (cachedServiceAccountToken && Date.now() < cachedServiceAccountToken.expiresAtMs - 60_000) {
    return cachedServiceAccountToken.accessToken;
  }
  const sa = getConfiguredServiceAccount();
  if (!sa) return null;

  const nowSec = Math.floor(Date.now() / 1000);
  const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const claimB64 = Buffer.from(
    JSON.stringify({
      iss: sa.client_email,
      scope: 'https://www.googleapis.com/auth/datastore',
      aud: 'https://oauth2.googleapis.com/token',
      exp: nowSec + 3600,
      iat: nowSec,
    })
  ).toString('base64url');
  const signingInput = `${headerB64}.${claimB64}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingInput);
  signer.end();
  const signatureB64 = signer.sign(sa.private_key).toString('base64url');
  const assertion = `${signingInput}.${signatureB64}`;

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    }).toString(),
  });
  if (!tokenRes.ok) {
    return null;
  }
  const tokenJson = (await tokenRes.json()) as { access_token?: string; expires_in?: number };
  if (!tokenJson.access_token) return null;
  cachedServiceAccountToken = {
    accessToken: tokenJson.access_token,
    expiresAtMs: Date.now() + (tokenJson.expires_in || 3600) * 1000,
  };
  return tokenJson.access_token;
}

function serializeChatPoll(poll: ChatPollRecord, viewerUid: string) {
  const totalVotes = poll.options.reduce((sum, opt) => sum + opt.voterUids.length, 0);
  const viewerOpt = poll.options.find((o) => o.voterUids.includes(viewerUid));
  return {
    id: poll.id,
    chatId: poll.chatId,
    creatorUid: poll.creatorUid,
    creatorName: poll.creatorName,
    question: poll.question,
    allowVoteChange: poll.allowVoteChange,
    status: poll.status,
    totalVotes,
    viewerVotedOptionId: viewerOpt ? viewerOpt.id : null,
    createdAtMs: poll.createdAtMs,
    closedAtMs: poll.closedAtMs,
    options: poll.options.map((opt) => ({
      id: opt.id,
      label: opt.label,
      voteCount: opt.voterUids.length,
      percentage: totalVotes > 0 ? Math.round((opt.voterUids.length / totalVotes) * 100) : 0,
      viewerVoted: opt.voterUids.includes(viewerUid),
    })),
  };
}

function getNormalizedPrivacy(vault: UserVaultRecord): UserPrivacySettings {
  const p = vault.privacy || DEFAULT_PRIVACY_SETTINGS;
  return {
    birthday: typeof p.birthday === 'string' && isValidBirthdayIso(p.birthday) ? p.birthday : null,
    birthdayVisible: Boolean(p.birthdayVisible),
    bioVisibility:
      p.bioVisibility === 'contacts' || p.bioVisibility === 'nobody' ? p.bioVisibility : 'everyone',
    bioPrivate: typeof p.bioPrivate === 'string' ? p.bioPrivate.slice(0, 240) : '',
    messageRequestPolicy: p.messageRequestPolicy === 'nobody' ? 'nobody' : 'everyone',
    blockedUids: Array.isArray(p.blockedUids) ? p.blockedUids : [],
    notificationsEnabled: typeof p.notificationsEnabled === 'boolean' ? p.notificationsEnabled : true,
    mutedChats: p.mutedChats && typeof p.mutedChats === 'object' ? p.mutedChats : {},
    glassIntensity:
      p.glassIntensity === 'subtle' || p.glassIntensity === 'deep' ? p.glassIntensity : 'balanced',
    bubbleStyle:
      p.bubbleStyle === 'classic' || p.bubbleStyle === 'minimal' ? p.bubbleStyle : 'frosted',
  };
}

function hasRecentFirebaseReauth(authTime: number | undefined, maxAgeSeconds = 300): boolean {
  if (typeof authTime !== 'number' || !Number.isFinite(authTime)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  return nowSec - authTime <= maxAgeSeconds;
}

async function startServer() {
  const app = express();
  const voiceJson = express.json({ limit: '950kb' });
  const defaultJson = express.json({ limit: '256kb' });
  app.use((req, res, next) => {
    if (req.path === '/api/voice') {
      voiceJson(req, res, next);
      return;
    }
    defaultJson(req, res, next);
  });

  // =========================================================
  // Health & Config Check
  // =========================================================
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, projectId: FIREBASE_PROJECT_ID });
  });

  // =========================================================
  // Chat Lock Server-Side Security Endpoints
  // =========================================================
  app.get('/api/security/chat-lock/status', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const vault = getUserVault(uid);
    const lockToken = req.headers['x-chat-lock-token'] as string | undefined;
    const tokenVersion = vault.chatLockTokenVersion ?? 1;
    const unlocked = Boolean(verifySessionToken(lockToken, 'chat-lock', uid, tokenVersion));
    res.json({
      hasPassword: Boolean(vault.chatLockHash),
      lockedChatIds: vault.lockedChatIds,
      unlocked,
    });
  });

  app.post('/api/security/chat-lock/setup', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { password } = req.body as { password?: string };
    if (typeof password !== 'string' || password.length < 4 || password.length > 64) {
      res.status(400).json({ error: 'Chat Lock password must be between 4 and 64 characters.' });
      return;
    }
    const vault = getUserVault(uid);
    if (vault.chatLockHash) {
      res.status(409).json({ error: 'Chat Lock password is already configured. Use change-password.' });
      return;
    }
    vault.chatLockHash = hashPassword(password);
    vault.chatLockTokenVersion = (vault.chatLockTokenVersion ?? 1) + 1;
    saveStore(vaultStore);
    const token = signSessionToken(uid, 'chat-lock', 900, vault.chatLockTokenVersion);
    res.json({ ok: true, token, lockedChatIds: vault.lockedChatIds });
  });

  app.post('/api/security/chat-lock/verify', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit('chat-lock-verify', `${uid}:${clientIp}`, 12, 15 * 60 * 1000)) {
      res.status(429).json({
        error: 'Too many Chat Lock attempts. Please wait 15 minutes and try again.',
      });
      return;
    }
    const { password } = req.body as { password?: string };
    if (typeof password !== 'string' || !password) {
      res.status(400).json({ error: 'Password is required.' });
      return;
    }
    const vault = getUserVault(uid);
    if (!vault.chatLockHash) {
      res.status(400).json({ error: 'Chat Lock password has not been set up yet.' });
      return;
    }
    if (!verifyPasswordHash(password, vault.chatLockHash)) {
      res.status(403).json({ error: 'Incorrect Chat Lock password.' });
      return;
    }
    clearRateLimit('chat-lock-verify', `${uid}:${clientIp}`);
    const tokenVersion = vault.chatLockTokenVersion ?? 1;
    const token = signSessionToken(uid, 'chat-lock', 900, tokenVersion);
    res.json({ ok: true, token, lockedChatIds: vault.lockedChatIds });
  });

  app.post('/api/security/chat-lock/seal', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const vault = getUserVault(uid);
    vault.chatLockTokenVersion = (vault.chatLockTokenVersion ?? 1) + 1;
    saveStore(vaultStore);
    res.json({ ok: true });
  });

  app.post('/api/security/chat-lock/change-password', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { currentPassword, newPassword } = req.body as {
      currentPassword?: string;
      newPassword?: string;
    };
    if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
      res.status(400).json({ error: 'Current and new passwords are required.' });
      return;
    }
    if (newPassword.length < 4 || newPassword.length > 64) {
      res.status(400).json({ error: 'New Chat Lock password must be 4–64 characters.' });
      return;
    }
    const vault = getUserVault(uid);
    if (!vault.chatLockHash || !verifyPasswordHash(currentPassword, vault.chatLockHash)) {
      res.status(403).json({ error: 'Current Chat Lock password is incorrect.' });
      return;
    }
    vault.chatLockHash = hashPassword(newPassword);
    vault.chatLockTokenVersion = (vault.chatLockTokenVersion ?? 1) + 1;
    saveStore(vaultStore);
    const token = signSessionToken(uid, 'chat-lock', 900, vault.chatLockTokenVersion);
    res.json({ ok: true, token });
  });

  app.post('/api/security/chat-lock/toggle', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, lock } = req.body as { chatId?: string; lock?: boolean };
    if (typeof chatId !== 'string' || !/^[a-zA-Z0-9_-]{1,160}$/.test(chatId) || typeof lock !== 'boolean') {
      res.status(400).json({ error: 'Invalid chat identifier or lock state.' });
      return;
    }
    const vault = getUserVault(uid);
    if (!vault.chatLockHash) {
      res.status(400).json({ error: 'Configure your Chat Lock password in the Lock section first.' });
      return;
    }
    const lockToken = req.headers['x-chat-lock-token'] as string | undefined;
    const tokenVersion = vault.chatLockTokenVersion ?? 1;
    if (!verifySessionToken(lockToken, 'chat-lock', uid, tokenVersion)) {
      res.status(403).json({ error: 'Chat Lock password verification required to modify locked chats.' });
      return;
    }
    const set = new Set(vault.lockedChatIds);
    if (lock) {
      set.add(chatId);
    } else {
      set.delete(chatId);
    }
    vault.lockedChatIds = Array.from(set);
    saveStore(vaultStore);
    res.json({ ok: true, lockedChatIds: vault.lockedChatIds });
  });

  app.post('/api/security/chat-lock/authorize', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.body as { chatId?: string };
    if (typeof chatId !== 'string') {
      res.status(400).json({ error: 'chatId is required.' });
      return;
    }
    const vault = getUserVault(uid);
    const isLocked = vault.lockedChatIds.includes(chatId);
    if (!isLocked) {
      res.json({ authorized: true, isLocked: false });
      return;
    }
    const lockToken = req.headers['x-chat-lock-token'] as string | undefined;
    const tokenVersion = vault.chatLockTokenVersion ?? 1;
    const valid = Boolean(verifySessionToken(lockToken, 'chat-lock', uid, tokenVersion));
    if (!valid) {
      res.status(403).json({ authorized: false, isLocked: true, error: 'Locked chat requires verification.' });
      return;
    }
    res.json({ authorized: true, isLocked: true });
  });

  // =========================================================
  // Feature Requests & Voting (Authenticated Users ONLY — Never Public Homepage)
  // =========================================================
  app.get('/api/features', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const sanitized = vaultStore.featureRequests
      .slice()
      .sort((a, b) => b.voters.length - a.voters.length || b.createdAt.localeCompare(a.createdAt))
      .map((item) => ({
        id: item.id,
        title: item.title,
        description: item.description,
        category: item.category,
        authorName: item.authorName,
        authorUsername: item.authorUsername,
        status: item.status,
        enabled: item.enabled,
        voteCount: item.voters.length,
        hasVoted: item.voters.some((v) => v.uid === uid),
        createdAt: item.createdAt,
        decidedAt: item.decidedAt,
      }));
    res.json({ requests: sanitized });
  });

  app.post('/api/features', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { title, description, category, authorName, authorUsername, authorPrivateId } = req.body as {
      title?: string;
      description?: string;
      category?: string;
      authorName?: string;
      authorUsername?: string;
      authorPrivateId?: string;
    };
    if (
      typeof title !== 'string' ||
      title.trim().length < 3 ||
      title.trim().length > 80 ||
      typeof description !== 'string' ||
      description.trim().length < 10 ||
      description.trim().length > 500
    ) {
      res.status(400).json({ error: 'Title (3–80 chars) and description (10–500 chars) are required.' });
      return;
    }
    const cleanCategory =
      typeof category === 'string' && ['Messaging', 'Privacy', 'Media', 'Groups', 'Design'].includes(category)
        ? category
        : 'Privacy';
    const cleanAuthorName = typeof authorName === 'string' && authorName.trim() ? authorName.trim().slice(0, 64) : 'Member';
    const cleanUsername =
      typeof authorUsername === 'string' && authorUsername.trim() ? authorUsername.trim().slice(0, 24) : 'member';

    const record: FeatureRequestRecord = {
      id: `feat_${crypto.randomUUID().slice(0, 12)}`,
      title: title.trim(),
      description: description.trim(),
      category: cleanCategory,
      authorUid: uid,
      authorName: cleanAuthorName,
      authorUsername: cleanUsername,
      authorPrivateId: '',
      status: 'pending',
      enabled: false,
      voters: [{ uid, name: cleanAuthorName, username: cleanUsername }],
      createdAt: new Date().toISOString(),
      decidedAt: null,
    };
    vaultStore.featureRequests.unshift(record);
    saveStore(vaultStore);
    res.status(201).json({ ok: true, id: record.id });
  });

  app.post('/api/features/:id/vote', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { id } = req.params;
    const { voterName, voterUsername } = req.body as { voterName?: string; voterUsername?: string };
    const item = vaultStore.featureRequests.find((r) => r.id === id);
    if (!item) {
      res.status(404).json({ error: 'Feature request not found.' });
      return;
    }
    const idx = item.voters.findIndex((v) => v.uid === uid);
    if (idx >= 0) {
      item.voters.splice(idx, 1);
    } else {
      item.voters.push({
        uid,
        name: typeof voterName === 'string' && voterName.trim() ? voterName.trim().slice(0, 64) : 'Member',
        username: typeof voterUsername === 'string' && voterUsername.trim() ? voterUsername.trim().slice(0, 24) : 'member',
      });
    }
    saveStore(vaultStore);
    res.json({ ok: true, voteCount: item.voters.length, hasVoted: idx < 0 });
  });

  // =========================================================
  // Community Voting Boards (Nomination Polls & This or That)
  // =========================================================
  function serializeNominationPoll(poll: NominationPollRecord, uid?: string) {
    const totalVotes = poll.options.reduce((sum, opt) => sum + opt.voterUids.length, 0);
    let userVotedOptionId: string | null = null;
    if (uid) {
      const found = poll.options.find((opt) => opt.voterUids.includes(uid));
      userVotedOptionId = found ? found.id : null;
    }
    return {
      id: poll.id,
      question: poll.question,
      description: poll.description,
      status: poll.status,
      totalVotes,
      ...(uid ? { hasVoted: userVotedOptionId !== null, userVotedOptionId } : {}),
      options: poll.options.map((opt) => {
        const voteCount = opt.voterUids.length;
        const percentage = totalVotes > 0 ? Math.round((voteCount / totalVotes) * 100) : 0;
        return {
          id: opt.id,
          label: opt.label,
          voteCount,
          percentage,
        };
      }),
      createdAt: poll.createdAt,
      updatedAt: poll.updatedAt,
      closedAt: poll.closedAt,
    };
  }

  function serializeThisOrThatPoll(poll: ThisOrThatPollRecord, uid?: string) {
    const votesACount = poll.votesA.length;
    const votesBCount = poll.votesB.length;
    const totalVotes = votesACount + votesBCount;
    const percentageA = totalVotes > 0 ? Math.round((votesACount / totalVotes) * 100) : 0;
    const percentageB = totalVotes > 0 ? 100 - percentageA : 0;
    let userChoice: 'A' | 'B' | null = null;
    if (uid) {
      if (poll.votesA.includes(uid)) userChoice = 'A';
      else if (poll.votesB.includes(uid)) userChoice = 'B';
    }
    return {
      id: poll.id,
      question: poll.question,
      optionA: poll.optionA,
      optionB: poll.optionB,
      status: poll.status,
      votesACount,
      votesBCount,
      totalVotes,
      percentageA,
      percentageB,
      ...(uid ? { hasVoted: userChoice !== null, userChoice } : {}),
      createdAt: poll.createdAt,
      updatedAt: poll.updatedAt,
      closedAt: poll.closedAt,
    };
  }

  app.get('/api/polls', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    res.json({
      nominationPolls: vaultStore.nominationPolls.map((p) => serializeNominationPoll(p, uid)),
      thisOrThatPolls: vaultStore.thisOrThatPolls.map((p) => serializeThisOrThatPoll(p, uid)),
    });
  });

  app.post('/api/polls/nomination/:id/vote', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { id } = req.params;
    const { optionId } = req.body as { optionId?: string };
    const poll = vaultStore.nominationPolls.find((p) => p.id === id);
    if (!poll) {
      res.status(404).json({ error: 'Nomination poll not found.' });
      return;
    }
    if (poll.status !== 'open') {
      res.status(400).json({ error: 'This nomination poll is closed.' });
      return;
    }
    if (poll.options.some((opt) => opt.voterUids.includes(uid))) {
      res.status(409).json({ error: 'You have already voted in this nomination poll.' });
      return;
    }
    if (typeof optionId !== 'string' || !optionId.trim()) {
      res.status(400).json({ error: 'Please select an option to vote.' });
      return;
    }
    const targetOption = poll.options.find((opt) => opt.id === optionId.trim());
    if (!targetOption) {
      res.status(400).json({ error: 'Invalid poll option selected.' });
      return;
    }
    targetOption.voterUids.push(uid);
    poll.updatedAt = new Date().toISOString();
    saveStore(vaultStore);
    res.json({ ok: true, poll: serializeNominationPoll(poll, uid) });
  });

  app.post('/api/polls/this-or-that/:id/vote', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { id } = req.params;
    const { choice } = req.body as { choice?: string };
    const poll = vaultStore.thisOrThatPolls.find((p) => p.id === id);
    if (!poll) {
      res.status(404).json({ error: 'This or That poll not found.' });
      return;
    }
    if (poll.status !== 'open') {
      res.status(400).json({ error: 'This poll is closed.' });
      return;
    }
    if (poll.votesA.includes(uid) || poll.votesB.includes(uid)) {
      res.status(409).json({ error: 'You have already voted in this This or That poll.' });
      return;
    }
    if (choice !== 'A' && choice !== 'B') {
      res.status(400).json({ error: 'Please select Option A or Option B.' });
      return;
    }
    if (choice === 'A') {
      poll.votesA.push(uid);
    } else {
      poll.votesB.push(uid);
    }
    poll.updatedAt = new Date().toISOString();
    saveStore(vaultStore);
    res.json({ ok: true, poll: serializeThisOrThatPoll(poll, uid) });
  });

  // =========================================================
  // Founder Auth & Dashboard Endpoints (S. MUHAMMAD ARSHAD)
  // =========================================================
  app.get('/api/founder/status', (_req, res) => {
    const { email, passcode } = getFounderEnvSecrets();
    const envConfigured = Boolean(email && passcode);
    const envRecovery = process.env.FOUNDER_RECOVERY_KEY?.trim();
    const recoverySource: 'env' | 'vault' | 'none' = envRecovery
      ? 'env'
      : vaultStore.founderRecoveryHash
        ? 'vault'
        : 'none';
    const passwordOverridden = envConfigured && hasActiveFounderPasswordOverride(passcode);

    res.json({
      configured: envConfigured,
      envConfigured,
      recoveryConfigured: recoverySource !== 'none',
      recoverySource,
      passwordOverridden,
    });
  });

  app.post('/api/founder/login', (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit('founder-login', clientIp, 10, 15 * 60 * 1000)) {
      res.status(429).json({
        error: 'Too many Founder login attempts. Please wait 15 minutes and try again.',
      });
      return;
    }

    const { email: founderEmail, passcode: envPasscode } = getFounderEnvSecrets();
    if (!founderEmail || !envPasscode) {
      res.status(503).json({
        error:
          'Founder secrets are not configured yet. Add FOUNDER_EMAIL and FOUNDER_PASSCODE in Google AI Studio -> Settings -> Secrets.',
      });
      return;
    }

    const { email, password } = req.body as { email?: string; password?: string };
    if (typeof email !== 'string' || !email.trim() || typeof password !== 'string' || !password) {
      res.status(400).json({ error: 'Founder email and password are required.' });
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    const emailMatches = verifyPlainSecret(cleanEmail, founderEmail);
    const passwordMatches = verifyFounderPasscode(password, envPasscode);

    if (!emailMatches || !passwordMatches) {
      res.status(401).json({ error: 'Invalid Founder email or password. Access denied.' });
      return;
    }

    clearRateLimit('founder-login', clientIp);
    const token = signSessionToken(
      `founder:${founderEmail}`,
      'founder',
      14400,
      vaultStore.founderTokenVersion
    );
    res.json({ ok: true, token, founder: 'S. MUHAMMAD ARSHAD' });
  });

  app.post('/api/founder/logout', verifyFounderBearer, (_req, res) => {
    vaultStore.founderTokenVersion += 1;
    saveStore(vaultStore);
    res.json({ ok: true });
  });

  app.post('/api/founder/recover', (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit('founder-recover', clientIp, 8, 15 * 60 * 1000)) {
      res.status(429).json({
        error: 'Too many recovery attempts. Please wait 15 minutes and try again.',
      });
      return;
    }

    const { email: founderEmail, passcode: envPasscode } = getFounderEnvSecrets();
    if (!founderEmail || !envPasscode) {
      res.status(503).json({
        error:
          'Founder secrets are not configured yet. Add FOUNDER_EMAIL and FOUNDER_PASSCODE in Google AI Studio -> Settings -> Secrets.',
      });
      return;
    }

    const { email, recoveryKey, newPassword } = req.body as {
      email?: string;
      recoveryKey?: string;
      newPassword?: string;
    };
    if (typeof email !== 'string' || !email.trim()) {
      res.status(400).json({ error: 'Founder email is required.' });
      return;
    }
    if (typeof recoveryKey !== 'string' || !recoveryKey.trim()) {
      res.status(400).json({ error: 'Founder recovery key is required.' });
      return;
    }
    if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 128) {
      res.status(400).json({ error: 'New Founder password must be between 8 and 128 characters.' });
      return;
    }

    const envRecovery = process.env.FOUNDER_RECOVERY_KEY?.trim();
    if (!envRecovery && !vaultStore.founderRecoveryHash) {
      res.status(400).json({
        error:
          'No Founder Recovery Key has been configured yet. Set FOUNDER_RECOVERY_KEY in Settings -> Secrets or configure one inside the Founder Dashboard.',
      });
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    const cleanRecovery = recoveryKey.trim();
    const emailOk = verifyPlainSecret(cleanEmail, founderEmail);
    const recoveryOk = envRecovery
      ? verifyPlainSecret(cleanRecovery, envRecovery)
      : Boolean(vaultStore.founderRecoveryHash && verifyPasswordHash(cleanRecovery, vaultStore.founderRecoveryHash));

    if (!emailOk || !recoveryOk) {
      res.status(401).json({ error: 'Invalid Founder email or recovery key.' });
      return;
    }

    clearRateLimit('founder-recover', clientIp);
    vaultStore.founderPasswordHash = hashPassword(newPassword);
    vaultStore.founderEnvPasscodeDigest = sha256Hex(envPasscode);
    vaultStore.founderTokenVersion += 1;
    saveStore(vaultStore);

    const token = signSessionToken(
      `founder:${founderEmail}`,
      'founder',
      14400,
      vaultStore.founderTokenVersion
    );
    res.json({ ok: true, token, founder: 'S. MUHAMMAD ARSHAD' });
  });

  app.post('/api/founder/recovery-key', verifyFounderBearer, (req, res) => {
    const { passcode: envPasscode } = getFounderEnvSecrets();
    const { currentPassword, mode, customRecoveryKey } = req.body as {
      currentPassword?: string;
      mode?: 'custom' | 'generate';
      customRecoveryKey?: string;
    };

    if (typeof currentPassword !== 'string' || !currentPassword) {
      res.status(400).json({ error: 'Current Founder password is required.' });
      return;
    }
    if (!verifyFounderPasscode(currentPassword, envPasscode)) {
      res.status(403).json({ error: 'Current Founder password verification failed.' });
      return;
    }

    if (mode === 'custom') {
      if (
        typeof customRecoveryKey !== 'string' ||
        customRecoveryKey.trim().length < 16 ||
        customRecoveryKey.trim().length > 128
      ) {
        res.status(400).json({
          error: 'Custom recovery key must be between 16 and 128 characters.',
        });
        return;
      }
      vaultStore.founderRecoveryHash = hashPassword(customRecoveryKey.trim());
      saveStore(vaultStore);
      res.json({ ok: true, recoverySource: 'vault' as const });
      return;
    }

    if (mode === 'generate') {
      const recoveryKey = generateRecoveryKey();
      vaultStore.founderRecoveryHash = hashPassword(recoveryKey);
      saveStore(vaultStore);
      res.json({ ok: true, recoveryKey, recoverySource: 'vault' as const });
      return;
    }

    res.status(400).json({ error: 'Recovery key mode must be "custom" or "generate".' });
  });

  app.post('/api/founder/change-password', verifyFounderBearer, (req, res) => {
    const { email: founderEmail, passcode: envPasscode } = getFounderEnvSecrets();
    const { currentPassword, newPassword } = req.body as {
      currentPassword?: string;
      newPassword?: string;
    };
    if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
      res.status(400).json({ error: 'Current and new passwords are required.' });
      return;
    }
    if (newPassword.length < 8 || newPassword.length > 128) {
      res.status(400).json({ error: 'New Founder password must be between 8 and 128 characters.' });
      return;
    }
    if (!verifyFounderPasscode(currentPassword, envPasscode)) {
      res.status(403).json({ error: 'Current Founder password verification failed.' });
      return;
    }

    vaultStore.founderPasswordHash = hashPassword(newPassword);
    vaultStore.founderEnvPasscodeDigest = sha256Hex(envPasscode);
    vaultStore.founderTokenVersion += 1;
    saveStore(vaultStore);

    const token = signSessionToken(
      `founder:${founderEmail}`,
      'founder',
      14400,
      vaultStore.founderTokenVersion
    );
    res.json({ ok: true, token });
  });

  app.get('/api/founder/features', verifyFounderBearer, (_req, res) => {
    const { passcode: envPasscode } = getFounderEnvSecrets();
    const envRecovery = process.env.FOUNDER_RECOVERY_KEY?.trim();
    const recoverySource: 'env' | 'vault' | 'none' = envRecovery
      ? 'env'
      : vaultStore.founderRecoveryHash
        ? 'vault'
        : 'none';
    res.json({
      founder: 'S. Muhammad Arshad',
      cto: 'Sriraam',
      cpd: 'Elakkiya',
      title: 'Founder & CEO of INFI ∞ CONCEPT',
      team: [
        { name: 'S. Muhammad Arshad', designation: 'Founder & CEO', organization: 'INFI ∞ CONCEPT' },
        { name: 'Sriraam', designation: 'CTO', organization: 'INFI ∞ CONCEPT' },
        { name: 'Elakkiya', designation: 'CPD', organization: 'INFI CONCEPT' },
      ],
      recoveryConfigured: recoverySource !== 'none',
      recoverySource,
      passwordOverridden: hasActiveFounderPasswordOverride(envPasscode),
      requests: vaultStore.featureRequests.map((item) => ({
        id: item.id,
        title: item.title,
        description: item.description,
        category: item.category,
        authorName: item.authorName,
        authorUsername: item.authorUsername,
        status: item.status,
        enabled: item.enabled,
        voters: item.voters,
        createdAt: item.createdAt,
        decidedAt: item.decidedAt,
        voteCount: item.voters.length,
      })),
    });
  });

  app.post('/api/founder/features/:id/decision', verifyFounderBearer, (req, res) => {
    const { id } = req.params;
    if (typeof id !== 'string' || !/^[a-zA-Z0-9_-]{3,80}$/.test(id)) {
      res.status(400).json({ error: 'Invalid feature request identifier.' });
      return;
    }
    const { status, enabled } = req.body as {
      status?: 'approved' | 'rejected' | 'pending';
      enabled?: boolean;
    };
    const item = vaultStore.featureRequests.find((r) => r.id === id);
    if (!item) {
      res.status(404).json({ error: 'Feature request not found.' });
      return;
    }
    if (status && ['approved', 'rejected', 'pending'].includes(status)) {
      item.status = status;
      item.decidedAt = new Date().toISOString();
      if (status === 'rejected' || status === 'pending') {
        item.enabled = false;
      }
    }
    if (typeof enabled === 'boolean') {
      if (enabled && item.status !== 'approved') {
        res.status(400).json({ error: 'Feature must be approved by the Founder before enabling.' });
        return;
      }
      item.enabled = enabled;
    }
    saveStore(vaultStore);
    res.json({ ok: true, request: { ...item, voteCount: item.voters.length } });
  });

  // =========================================================
  // Founder Voting Boards Management
  // =========================================================
  app.get('/api/founder/polls', verifyFounderBearer, (_req, res) => {
    res.json({
      nominationPolls: vaultStore.nominationPolls.map((p) => serializeNominationPoll(p)),
      thisOrThatPolls: vaultStore.thisOrThatPolls.map((p) => serializeThisOrThatPoll(p)),
    });
  });

  app.post('/api/founder/polls/nomination', verifyFounderBearer, (req, res) => {
    const { question, description, options } = req.body as {
      question?: string;
      description?: string;
      options?: unknown;
    };
    if (typeof question !== 'string' || question.trim().length < 3 || question.trim().length > 160) {
      res.status(400).json({ error: 'Poll question must be between 3 and 160 characters.' });
      return;
    }
    const cleanDescription = typeof description === 'string' ? description.trim().slice(0, 500) : '';
    if (!Array.isArray(options)) {
      res.status(400).json({ error: 'Provide at least 2 poll options.' });
      return;
    }
    const seen = new Set<string>();
    const cleanOptions: string[] = [];
    for (const raw of options) {
      if (typeof raw !== 'string') continue;
      const trimmed = raw.trim().slice(0, 80);
      if (!trimmed) continue;
      const key = trimmed.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        cleanOptions.push(trimmed);
      }
    }
    if (cleanOptions.length < 2 || cleanOptions.length > 10) {
      res.status(400).json({ error: 'Nomination poll requires between 2 and 10 unique options.' });
      return;
    }

    const now = new Date().toISOString();
    const record: NominationPollRecord = {
      id: `nom_${crypto.randomUUID().slice(0, 12)}`,
      question: question.trim(),
      description: cleanDescription,
      options: cleanOptions.map((label, index) => ({
        id: `opt_${index + 1}_${crypto.randomUUID().slice(0, 6)}`,
        label,
        voterUids: [],
      })),
      status: 'open',
      createdAt: now,
      updatedAt: now,
      closedAt: null,
    };
    vaultStore.nominationPolls.unshift(record);
    saveStore(vaultStore);
    res.status(201).json({ ok: true, poll: serializeNominationPoll(record) });
  });

  app.post('/api/founder/polls/nomination/:id/status', verifyFounderBearer, (req, res) => {
    const { id } = req.params;
    const { status } = req.body as { status?: string };
    const poll = vaultStore.nominationPolls.find((p) => p.id === id);
    if (!poll) {
      res.status(404).json({ error: 'Nomination poll not found.' });
      return;
    }
    if (status !== 'open' && status !== 'closed') {
      res.status(400).json({ error: 'Status must be "open" or "closed".' });
      return;
    }
    const now = new Date().toISOString();
    poll.status = status;
    poll.updatedAt = now;
    poll.closedAt = status === 'closed' ? now : null;
    saveStore(vaultStore);
    res.json({ ok: true, poll: serializeNominationPoll(poll) });
  });

  app.post('/api/founder/polls/this-or-that', verifyFounderBearer, (req, res) => {
    const { question, optionA, optionB } = req.body as {
      question?: string;
      optionA?: string;
      optionB?: string;
    };
    if (typeof question !== 'string' || question.trim().length < 3 || question.trim().length > 160) {
      res.status(400).json({ error: 'Question must be between 3 and 160 characters.' });
      return;
    }
    if (
      typeof optionA !== 'string' ||
      !optionA.trim() ||
      optionA.trim().length > 80 ||
      typeof optionB !== 'string' ||
      !optionB.trim() ||
      optionB.trim().length > 80
    ) {
      res.status(400).json({ error: 'Exactly two choices (Option A and Option B, max 80 chars each) are required.' });
      return;
    }
    if (optionA.trim().toLowerCase() === optionB.trim().toLowerCase()) {
      res.status(400).json({ error: 'Option A and Option B must be distinct.' });
      return;
    }

    const now = new Date().toISOString();
    const record: ThisOrThatPollRecord = {
      id: `tot_${crypto.randomUUID().slice(0, 12)}`,
      question: question.trim(),
      optionA: optionA.trim(),
      optionB: optionB.trim(),
      votesA: [],
      votesB: [],
      status: 'open',
      createdAt: now,
      updatedAt: now,
      closedAt: null,
    };
    vaultStore.thisOrThatPolls.unshift(record);
    saveStore(vaultStore);
    res.status(201).json({ ok: true, poll: serializeThisOrThatPoll(record) });
  });

  app.post('/api/founder/polls/this-or-that/:id/status', verifyFounderBearer, (req, res) => {
    const { id } = req.params;
    const { status } = req.body as { status?: string };
    const poll = vaultStore.thisOrThatPolls.find((p) => p.id === id);
    if (!poll) {
      res.status(404).json({ error: 'This or That poll not found.' });
      return;
    }
    if (status !== 'open' && status !== 'closed') {
      res.status(400).json({ error: 'Status must be "open" or "closed".' });
      return;
    }
    const now = new Date().toISOString();
    poll.status = status;
    poll.updatedAt = now;
    poll.closedAt = status === 'closed' ? now : null;
    saveStore(vaultStore);
    res.json({ ok: true, poll: serializeThisOrThatPoll(poll) });
  });

  app.delete('/api/founder/polls/this-or-that/:id', verifyFounderBearer, (req, res) => {
    const { id } = req.params;
    const idx = vaultStore.thisOrThatPolls.findIndex((p) => p.id === id);
    if (idx < 0) {
      res.status(404).json({ error: 'This or That poll not found.' });
      return;
    }
    vaultStore.thisOrThatPolls.splice(idx, 1);
    saveStore(vaultStore);
    res.json({ ok: true, id });
  });

  // =========================================================
  // Privacy Dashboard, Birthday Privacy & Block Enforcement
  // =========================================================
  app.get('/api/privacy/me', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const vault = getUserVault(uid);
    res.json({ privacy: getNormalizedPrivacy(vault) });
  });

  app.put('/api/privacy/me', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const vault = getUserVault(uid);
    const current = getNormalizedPrivacy(vault);
    const body = req.body as Partial<UserPrivacySettings>;

    let nextBirthday = current.birthday;
    if (body.birthday !== undefined) {
      if (body.birthday === null || body.birthday === '') {
        nextBirthday = null;
      } else if (typeof body.birthday === 'string' && isValidBirthdayIso(body.birthday.trim())) {
        nextBirthday = body.birthday.trim();
      } else {
        res.status(400).json({ error: 'Invalid birthday format. Use YYYY-MM-DD.' });
        return;
      }
      if (nextBirthday !== current.birthday && !hasRecentFirebaseReauth(req.firebaseAuthTime)) {
        res.status(403).json({
          error: 'Recent account password verification is required before changing your birthday.',
        });
        return;
      }
    }

    let nextBioVisibility: BioVisibility = current.bioVisibility;
    if (body.bioVisibility !== undefined) {
      if (
        body.bioVisibility !== 'everyone' &&
        body.bioVisibility !== 'contacts' &&
        body.bioVisibility !== 'nobody'
      ) {
        res.status(400).json({ error: 'Invalid bio visibility option.' });
        return;
      }
      nextBioVisibility = body.bioVisibility;
    }

    let nextRequestPolicy: MessageRequestPolicy = current.messageRequestPolicy;
    if (body.messageRequestPolicy !== undefined) {
      if (body.messageRequestPolicy !== 'everyone' && body.messageRequestPolicy !== 'nobody') {
        res.status(400).json({ error: 'Invalid message request policy.' });
        return;
      }
      nextRequestPolicy = body.messageRequestPolicy;
    }

    let nextGlassIntensity: GlassIntensity = current.glassIntensity;
    if (body.glassIntensity !== undefined) {
      if (
        body.glassIntensity !== 'subtle' &&
        body.glassIntensity !== 'balanced' &&
        body.glassIntensity !== 'deep'
      ) {
        res.status(400).json({ error: 'Invalid glass intensity preset.' });
        return;
      }
      nextGlassIntensity = body.glassIntensity;
    }

    let nextBubbleStyle: BubbleStyle = current.bubbleStyle;
    if (body.bubbleStyle !== undefined) {
      if (
        body.bubbleStyle !== 'classic' &&
        body.bubbleStyle !== 'frosted' &&
        body.bubbleStyle !== 'minimal'
      ) {
        res.status(400).json({ error: 'Invalid bubble appearance preset.' });
        return;
      }
      nextBubbleStyle = body.bubbleStyle;
    }

    let nextMutedChats = { ...current.mutedChats };
    if (body.mutedChats !== undefined) {
      if (!body.mutedChats || typeof body.mutedChats !== 'object' || Array.isArray(body.mutedChats)) {
        res.status(400).json({ error: 'Invalid mutedChats payload.' });
        return;
      }
      const cleaned: Record<string, number> = {};
      for (const [chatId, untilMs] of Object.entries(body.mutedChats).slice(0, 200)) {
        if (/^[a-zA-Z0-9_-]{1,160}$/.test(chatId) && typeof untilMs === 'number' && untilMs >= 0) {
          cleaned[chatId] = untilMs;
        }
      }
      nextMutedChats = cleaned;
    }

    const updated: UserPrivacySettings = {
      birthday: nextBirthday,
      birthdayVisible:
        typeof body.birthdayVisible === 'boolean' ? body.birthdayVisible : current.birthdayVisible,
      bioVisibility: nextBioVisibility,
      bioPrivate:
        typeof body.bioPrivate === 'string'
          ? body.bioPrivate.trim().slice(0, 240)
          : current.bioPrivate,
      messageRequestPolicy: nextRequestPolicy,
      blockedUids: current.blockedUids,
      notificationsEnabled:
        typeof body.notificationsEnabled === 'boolean'
          ? body.notificationsEnabled
          : current.notificationsEnabled,
      mutedChats: nextMutedChats,
      glassIntensity: nextGlassIntensity,
      bubbleStyle: nextBubbleStyle,
    };

    vault.privacy = updated;
    saveStore(vaultStore);
    res.json({ ok: true, privacy: updated });
  });

  app.post('/api/privacy/sync-contacts', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { contactUids } = req.body as { contactUids?: unknown };
    if (!Array.isArray(contactUids)) {
      res.status(400).json({ error: 'contactUids array is required.' });
      return;
    }
    const cleaned = Array.from(
      new Set(
        contactUids
          .filter((item): item is string => typeof item === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(item))
          .slice(0, 500)
      )
    );
    const vault = getUserVault(uid);
    vault.knownContactUids = cleaned;
    saveStore(vaultStore);
    res.json({ ok: true, count: cleaned.length });
  });

  app.get('/api/privacy/public/:targetUid', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const viewerUid = req.firebaseUid!;
    const { targetUid } = req.params;
    if (!targetUid || !/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid)) {
      res.status(400).json({ error: 'Invalid user identifier.' });
      return;
    }

    const viewerVault = getUserVault(viewerUid);
    const targetVault = vaultStore.userVaults[targetUid];
    const targetPrivacy = targetVault
      ? getNormalizedPrivacy(targetVault)
      : { ...DEFAULT_PRIVACY_SETTINGS, blockedUids: [], mutedChats: {} };
    const viewerPrivacy = getNormalizedPrivacy(viewerVault);

    const blockedByMe = viewerPrivacy.blockedUids.includes(targetUid);
    const blockedMe = targetPrivacy.blockedUids.includes(viewerUid);
    const blockedEitherWay = blockedByMe || blockedMe;

    const isContactOrAcceptedPeer = Boolean(
      targetVault?.knownContactUids?.includes(viewerUid) ||
        viewerVault.knownContactUids?.includes(targetUid)
    );

    const bioAllowed = isBioVisibleToViewer({
      bioVisibility: targetPrivacy.bioVisibility,
      targetUid,
      viewerUid,
      isContactOrAcceptedPeer,
      isBlockedEitherWay: blockedEitherWay,
    });

    const birthdayDisplay =
      !blockedEitherWay && targetPrivacy.birthdayVisible && targetPrivacy.birthday
        ? formatBirthdayMonthDay(targetPrivacy.birthday)
        : null;

    res.json({
      uid: targetUid,
      bio: bioAllowed ? (targetPrivacy.bioPrivate || null) : null,
      bioRestricted: !bioAllowed,
      birthdayDisplay,
      canSendMessageRequest:
        viewerUid !== targetUid && !blockedEitherWay && targetPrivacy.messageRequestPolicy !== 'nobody',
      blockedByMe,
      blockedMe,
      messageRequestPolicy: targetPrivacy.messageRequestPolicy,
    });
  });

  app.post('/api/privacy/check-request/:targetUid', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const requesterUid = req.firebaseUid!;
    const { targetUid } = req.params;
    if (!targetUid || !/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid) || targetUid === requesterUid) {
      res.status(400).json({ allowed: false, reason: 'Invalid recipient.' });
      return;
    }
    const requesterVault = getUserVault(requesterUid);
    const targetVault = vaultStore.userVaults[targetUid];
    const requesterPrivacy = getNormalizedPrivacy(requesterVault);
    const targetPrivacy = targetVault
      ? getNormalizedPrivacy(targetVault)
      : { ...DEFAULT_PRIVACY_SETTINGS, blockedUids: [], mutedChats: {} };

    if (requesterPrivacy.blockedUids.includes(targetUid)) {
      res.status(403).json({
        allowed: false,
        reason: 'You have blocked this user. Unblock them in Privacy Settings before messaging.',
      });
      return;
    }
    if (targetPrivacy.blockedUids.includes(requesterUid)) {
      res.status(403).json({
        allowed: false,
        reason: 'This user is not accepting message requests from your account.',
      });
      return;
    }
    if (targetPrivacy.messageRequestPolicy === 'nobody') {
      res.status(403).json({
        allowed: false,
        reason: 'This user is currently not accepting new message requests.',
      });
      return;
    }
    res.json({ allowed: true });
  });

  app.post('/api/privacy/block', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { targetUid } = req.body as { targetUid?: string };
    if (typeof targetUid !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid) || targetUid === uid) {
      res.status(400).json({ error: 'Valid target user ID required.' });
      return;
    }
    const vault = getUserVault(uid);
    const privacy = getNormalizedPrivacy(vault);
    const set = new Set(privacy.blockedUids);
    if (set.size >= 500 && !set.has(targetUid)) {
      res.status(400).json({ error: 'Block list limit reached.' });
      return;
    }
    set.add(targetUid);
    privacy.blockedUids = Array.from(set);
    vault.privacy = privacy;
    saveStore(vaultStore);
    res.json({ ok: true, blockedUids: privacy.blockedUids });
  });

  app.post('/api/privacy/unblock', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { targetUid } = req.body as { targetUid?: string };
    if (typeof targetUid !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid)) {
      res.status(400).json({ error: 'Valid target user ID required.' });
      return;
    }
    const vault = getUserVault(uid);
    const privacy = getNormalizedPrivacy(vault);
    privacy.blockedUids = privacy.blockedUids.filter((id) => id !== targetUid);
    vault.privacy = privacy;
    saveStore(vaultStore);
    res.json({ ok: true, blockedUids: privacy.blockedUids });
  });

  // =========================================================
  // Authenticated Voice Messaging Storage (Spark-Plan Safe)
  // =========================================================
  const ALLOWED_AUDIO_MIMES = new Set([
    'audio/webm',
    'audio/ogg',
    'audio/mp4',
    'audio/mpeg',
    'audio/wav',
    'audio/aac',
  ]);

  app.post('/api/voice', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    if (!checkRateLimit('voice-upload', uid, 30, 15 * 60 * 1000)) {
      res.status(429).json({ error: 'Voice upload rate limit reached. Please wait a moment.' });
      return;
    }
    const { chatId, participantUids, mimeType, durationMs, audioBase64 } = req.body as {
      chatId?: string;
      participantUids?: unknown;
      mimeType?: string;
      durationMs?: number;
      audioBase64?: string;
    };

    if (typeof chatId !== 'string' || !/^[a-zA-Z0-9_-]{1,160}$/.test(chatId)) {
      res.status(400).json({ error: 'Valid chatId is required.' });
      return;
    }
    const baseMime = typeof mimeType === 'string' ? mimeType.split(';')[0].trim().toLowerCase() : '';
    if (!ALLOWED_AUDIO_MIMES.has(baseMime)) {
      res.status(400).json({ error: 'Unsupported audio format.' });
      return;
    }
    if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 200 || durationMs > 125000) {
      res.status(400).json({ error: 'Voice message duration must be between 0.2s and 120s.' });
      return;
    }
    if (typeof audioBase64 !== 'string' || !audioBase64.trim()) {
      res.status(400).json({ error: 'Audio payload is required.' });
      return;
    }

    const cleanedB64 = audioBase64.replace(/^data:audio\/[a-z0-9.+-]+(?:;codecs=[a-z0-9.+-]+)?;base64,/i, '');
    const buffer = Buffer.from(cleanedB64, 'base64');
    if (buffer.length === 0 || buffer.length > 655360) {
      res.status(400).json({ error: 'Voice clip must be non-empty and under 640 KB.' });
      return;
    }

    const participants = Array.isArray(participantUids)
      ? Array.from(
          new Set(
            [uid, ...participantUids.filter((p): p is string => typeof p === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(p))]
          )
        ).slice(0, 50)
      : [uid];

    if (!fs.existsSync(VOICE_DIR)) {
      fs.mkdirSync(VOICE_DIR, { recursive: true, mode: 0o700 });
    }

    const voiceId = `vc_${crypto.randomUUID().replace(/-/g, '').slice(0, 20)}`;
    const fileName = `${voiceId}.audio`;
    const targetPath = path.resolve(VOICE_DIR, fileName);
    if (!targetPath.startsWith(VOICE_DIR + path.sep)) {
      res.status(400).json({ error: 'Invalid voice path.' });
      return;
    }

    fs.writeFileSync(targetPath, buffer, { mode: 0o600 });
    vaultStore.voiceClips[voiceId] = {
      id: voiceId,
      ownerUid: uid,
      chatId,
      participantUids: participants,
      mimeType: baseMime,
      durationMs: Math.round(durationMs),
      sizeBytes: buffer.length,
      fileName,
      createdAt: new Date().toISOString(),
    };
    saveStore(vaultStore);

    res.status(201).json({
      ok: true,
      voiceId,
      url: `/api/voice/${voiceId}`,
      mimeType: baseMime,
      durationMs: Math.round(durationMs),
      sizeBytes: buffer.length,
    });
  });

  app.get('/api/voice/:voiceId', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { voiceId } = req.params;
    if (!voiceId || !/^vc_[a-zA-Z0-9]{8,40}$/.test(voiceId)) {
      res.status(400).json({ error: 'Invalid voice identifier.' });
      return;
    }
    const clip = vaultStore.voiceClips[voiceId];
    if (!clip) {
      res.status(404).json({ error: 'Voice clip not found.' });
      return;
    }
    if (clip.ownerUid !== uid && !clip.participantUids.includes(uid)) {
      res.status(403).json({ error: 'Access denied for this voice message.' });
      return;
    }
    const resolved = path.resolve(VOICE_DIR, clip.fileName);
    if (!resolved.startsWith(VOICE_DIR + path.sep) || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Voice clip file unavailable.' });
      return;
    }

    res.setHeader('Content-Type', clip.mimeType);
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(resolved);
  });

  // =========================================================
  // Device & Session Management (Non-Token Registry)
  // =========================================================
  app.post('/api/sessions/register', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { sessionId, deviceLabel } = req.body as { sessionId?: string; deviceLabel?: string };
    if (typeof sessionId !== 'string' || !/^[a-zA-Z0-9_-]{8,80}$/.test(sessionId)) {
      res.status(400).json({ error: 'Valid sessionId required.' });
      return;
    }
    const cleanLabel =
      typeof deviceLabel === 'string' && deviceLabel.trim()
        ? deviceLabel.trim().slice(0, 80)
        : 'Web Browser';

    const vault = getUserVault(uid);
    const now = new Date().toISOString();
    const sessions = vault.sessions || [];
    const existing = sessions.find((s) => s.sessionId === sessionId);
    if (existing) {
      existing.deviceLabel = cleanLabel;
      existing.lastActiveAt = now;
    } else {
      sessions.unshift({
        sessionId,
        deviceLabel: cleanLabel,
        createdAt: now,
        lastActiveAt: now,
        revoked: false,
      });
      vault.sessions = sessions.slice(0, 20);
    }
    saveStore(vaultStore);
    const current = vault.sessions!.find((s) => s.sessionId === sessionId);
    res.json({
      ok: true,
      revoked: Boolean(current?.revoked),
      sessions: vault.sessions!.map((s) => ({ ...s, isCurrent: s.sessionId === sessionId })),
    });
  });

  app.get('/api/sessions', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const currentId =
      typeof req.headers['x-device-session-id'] === 'string'
        ? req.headers['x-device-session-id']
        : '';
    const vault = getUserVault(uid);
    const sessions = vault.sessions || [];
    const current = sessions.find((s) => s.sessionId === currentId);
    res.json({
      sessions: sessions.map((s) => ({ ...s, isCurrent: s.sessionId === currentId })),
      currentRevoked: Boolean(current?.revoked),
    });
  });

  app.post('/api/sessions/revoke', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { sessionId } = req.body as { sessionId?: string };
    if (typeof sessionId !== 'string' || !sessionId) {
      res.status(400).json({ error: 'sessionId is required.' });
      return;
    }
    const vault = getUserVault(uid);
    const target = (vault.sessions || []).find((s) => s.sessionId === sessionId);
    if (!target) {
      res.status(404).json({ error: 'Session not found.' });
      return;
    }
    target.revoked = true;
    saveStore(vaultStore);
    res.json({ ok: true });
  });

  app.post('/api/sessions/revoke-others', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { currentSessionId } = req.body as { currentSessionId?: string };
    const vault = getUserVault(uid);
    for (const s of vault.sessions || []) {
      if (s.sessionId !== currentSessionId) {
        s.revoked = true;
      }
    }
    saveStore(vaultStore);
    res.json({ ok: true });
  });

  // =========================================================
  // User Reports & Founder Moderation Queue
  // =========================================================
  app.post('/api/reports', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    if (!checkRateLimit('reports', uid, 10, 15 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many reports submitted recently. Please wait.' });
      return;
    }
    const {
      reporterUsername,
      targetType,
      targetUid,
      targetUsername,
      chatId,
      messageId,
      messageExcerpt,
      reason,
      details,
    } = req.body as {
      reporterUsername?: string;
      targetType?: string;
      targetUid?: string;
      targetUsername?: string;
      chatId?: string;
      messageId?: string;
      messageExcerpt?: string;
      reason?: string;
      details?: string;
    };

    if (targetType !== 'account' && targetType !== 'message') {
      res.status(400).json({ error: 'Report type must be account or message.' });
      return;
    }
    if (typeof targetUid !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(targetUid) || targetUid === uid) {
      res.status(400).json({ error: 'Valid target user ID is required.' });
      return;
    }
    if (typeof reason !== 'string' || reason.trim().length < 2 || reason.trim().length > 80) {
      res.status(400).json({ error: 'A valid report reason is required.' });
      return;
    }

    const record: ModerationReportRecord = {
      id: `rep_${crypto.randomUUID().slice(0, 12)}`,
      reporterUid: uid,
      reporterUsername:
        typeof reporterUsername === 'string' && reporterUsername.trim()
          ? reporterUsername.trim().slice(0, 24)
          : 'member',
      targetType,
      targetUid,
      targetUsername:
        typeof targetUsername === 'string' && targetUsername.trim()
          ? targetUsername.trim().slice(0, 24)
          : 'member',
      ...(typeof chatId === 'string' && /^[a-zA-Z0-9_-]{1,160}$/.test(chatId) ? { chatId } : {}),
      ...(typeof messageId === 'string' && /^[a-zA-Z0-9_-]{1,160}$/.test(messageId)
        ? { messageId }
        : {}),
      ...(typeof messageExcerpt === 'string' && messageExcerpt.trim()
        ? { messageExcerpt: messageExcerpt.trim().slice(0, 180) }
        : {}),
      reason: reason.trim().slice(0, 80),
      details: typeof details === 'string' ? details.trim().slice(0, 500) : '',
      status: 'open',
      createdAt: new Date().toISOString(),
      reviewedAt: null,
    };

    vaultStore.reports.unshift(record);
    vaultStore.reports = vaultStore.reports.slice(0, 500);
    saveStore(vaultStore);
    res.status(201).json({ ok: true, id: record.id });
  });

  app.get('/api/founder/reports', verifyFounderBearer, (_req, res) => {
    res.json({ reports: vaultStore.reports });
  });

  app.post('/api/founder/reports/:id/status', verifyFounderBearer, (req, res) => {
    const { id } = req.params;
    const { status } = req.body as { status?: string };
    const report = vaultStore.reports.find((r) => r.id === id);
    if (!report) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    if (status !== 'open' && status !== 'reviewed' && status !== 'dismissed') {
      res.status(400).json({ error: 'Status must be open, reviewed, or dismissed.' });
      return;
    }
    report.status = status;
    report.reviewedAt = status === 'open' ? null : new Date().toISOString();
    saveStore(vaultStore);
    res.json({ ok: true, report });
  });

  // =========================================================
  // Account Data Export & Account Deletion Cleanup
  // =========================================================
  app.get('/api/account/export', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const vault = getUserVault(uid);
    const privacy = getNormalizedPrivacy(vault);
    const myFeatureRequests = vaultStore.featureRequests
      .filter((f) => f.authorUid === uid)
      .map((f) => ({
        id: f.id,
        title: f.title,
        description: f.description,
        category: f.category,
        status: f.status,
        createdAt: f.createdAt,
      }));
    const myVoiceClips = Object.values(vaultStore.voiceClips)
      .filter((v) => v.ownerUid === uid)
      .map((v) => ({
        id: v.id,
        chatId: v.chatId,
        durationMs: v.durationMs,
        sizeBytes: v.sizeBytes,
        createdAt: v.createdAt,
      }));

    res.json({
      exportedAt: new Date().toISOString(),
      uid,
      email: req.firebaseEmail || null,
      privacy,
      sessions: (vault.sessions || []).map((s) => ({
        deviceLabel: s.deviceLabel,
        createdAt: s.createdAt,
        lastActiveAt: s.lastActiveAt,
        revoked: s.revoked,
      })),
      securitySummary: {
        chatLockConfigured: Boolean(vault.chatLockHash),
        lockedChatsCount: vault.lockedChatIds.length,
      },
      featureRequests: myFeatureRequests,
      voiceClips: myVoiceClips,
    });
  });

  app.post('/api/account/cleanup', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    if (!hasRecentFirebaseReauth(req.firebaseAuthTime)) {
      res.status(403).json({
        error: 'Recent account password verification is required before deleting your account.',
      });
      return;
    }

    delete vaultStore.userVaults[uid];

    for (const [clipId, clip] of Object.entries(vaultStore.voiceClips)) {
      if (clip.ownerUid === uid) {
        const resolved = path.resolve(VOICE_DIR, clip.fileName);
        if (resolved.startsWith(VOICE_DIR + path.sep) && fs.existsSync(resolved)) {
          fs.unlinkSync(resolved);
        }
        delete vaultStore.voiceClips[clipId];
      } else {
        clip.participantUids = clip.participantUids.filter((p) => p !== uid);
      }
    }

    for (const f of vaultStore.featureRequests) {
      f.voters = f.voters.filter((v) => v.uid !== uid);
    }

    for (const poll of vaultStore.nominationPolls) {
      for (const opt of poll.options) {
        opt.voterUids = opt.voterUids.filter((v) => v !== uid);
      }
    }

    for (const poll of vaultStore.thisOrThatPolls) {
      poll.votesA = poll.votesA.filter((v) => v !== uid);
      poll.votesB = poll.votesB.filter((v) => v !== uid);
    }

    // Cancel pending scheduled messages owned by deleted user & scrub chat poll votes
    vaultStore.scheduledMessages = vaultStore.scheduledMessages.filter((s) => s.senderId !== uid);
    for (const list of Object.values(vaultStore.chatPolls)) {
      for (const poll of list) {
        for (const opt of poll.options) {
          opt.voterUids = opt.voterUids.filter((v) => v !== uid);
        }
      }
    }

    saveStore(vaultStore);
    res.json({ ok: true });
  });

  // =========================================================
  // Per-User Chat State: Archives, Read Positions, Themes & Drafts
  // =========================================================
  app.get('/api/chats/state', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const vault = getUserVault(uid);
    res.json({
      archivedChatIds: vault.archivedChatIds || [],
      chatReadPositions: vault.chatReadPositions || {},
      chatThemes: vault.chatThemes || {},
    });
  });

  app.post('/api/chats/:chatId/archive', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { archived } = req.body as { archived?: boolean };
    if (!VALID_CHAT_ID_RE.test(chatId) || typeof archived !== 'boolean') {
      res.status(400).json({ error: 'Valid chat identifier and archived flag are required.' });
      return;
    }
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const vault = getUserVault(uid);
    const set = new Set(vault.archivedChatIds || []);
    if (archived) {
      set.add(chatId);
    } else {
      set.delete(chatId);
    }
    vault.archivedChatIds = Array.from(set).slice(0, 200);
    saveStore(vaultStore);
    res.json({ ok: true, archivedChatIds: vault.archivedChatIds });
  });

  app.post('/api/chats/:chatId/read-position', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { lastReadAtMs } = req.body as { lastReadAtMs?: number };
    if (
      !VALID_CHAT_ID_RE.test(chatId) ||
      typeof lastReadAtMs !== 'number' ||
      !Number.isFinite(lastReadAtMs) ||
      lastReadAtMs < 0
    ) {
      res.status(400).json({ error: 'Valid chat identifier and timestamp are required.' });
      return;
    }
    const vault = getUserVault(uid);
    const prev = vault.chatReadPositions?.[chatId] ?? 0;
    const next = Math.max(prev, Math.min(Math.round(lastReadAtMs), Date.now() + 60_000));
    vault.chatReadPositions![chatId] = next;
    saveStore(vaultStore);
    res.json({ ok: true, lastReadAtMs: next });
  });

  app.put('/api/chats/:chatId/theme', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { bubbleStyle } = req.body as { bubbleStyle?: string | null };
    if (!VALID_CHAT_ID_RE.test(chatId)) {
      res.status(400).json({ error: 'Invalid chat identifier.' });
      return;
    }
    if (
      bubbleStyle !== null &&
      bubbleStyle !== 'default' &&
      bubbleStyle !== 'classic' &&
      bubbleStyle !== 'frosted' &&
      bubbleStyle !== 'minimal'
    ) {
      res.status(400).json({ error: 'Bubble style must be default, classic, frosted, or minimal.' });
      return;
    }
    const vault = getUserVault(uid);
    const normalized: BubbleStyle | null =
      bubbleStyle === 'classic' || bubbleStyle === 'frosted' || bubbleStyle === 'minimal'
        ? bubbleStyle
        : null;
    if (normalized === null) {
      delete vault.chatThemes![chatId];
    } else {
      vault.chatThemes![chatId] = { bubbleStyle: normalized };
    }
    saveStore(vaultStore);
    res.json({ ok: true, bubbleStyle: normalized, chatThemes: vault.chatThemes });
  });

  app.get('/api/chats/:chatId/draft', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    if (!VALID_CHAT_ID_RE.test(chatId)) {
      res.status(400).json({ error: 'Invalid chat identifier.' });
      return;
    }
    const vault = getUserVault(uid);
    const draft = vault.drafts?.[chatId];
    res.json({ text: draft?.text || '', updatedAtMs: draft?.updatedAtMs || null });
  });

  app.put('/api/chats/:chatId/draft', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { text } = req.body as { text?: string };
    if (!VALID_CHAT_ID_RE.test(chatId) || typeof text !== 'string') {
      res.status(400).json({ error: 'Valid chat identifier and text string are required.' });
      return;
    }
    const vault = getUserVault(uid);
    const trimmed = text.slice(0, 4000);
    if (!trimmed) {
      delete vault.drafts![chatId];
      saveStore(vaultStore);
      res.json({ ok: true, text: '' });
      return;
    }
    vault.drafts![chatId] = { text: trimmed, updatedAtMs: Date.now() };
    saveStore(vaultStore);
    res.json({ ok: true, text: trimmed });
  });

  app.delete('/api/chats/:chatId/draft', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    if (!VALID_CHAT_ID_RE.test(chatId)) {
      res.status(400).json({ error: 'Invalid chat identifier.' });
      return;
    }
    const vault = getUserVault(uid);
    if (vault.drafts?.[chatId]) {
      delete vault.drafts[chatId];
      saveStore(vaultStore);
    }
    res.json({ ok: true });
  });

  // =========================================================
  // Pinned Messages Endpoints (Group Admin / Direct Participant Gated)
  // =========================================================
  app.get('/api/chats/:chatId/pins', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const list = (vaultStore.pinnedMessages[chatId] || [])
      .slice()
      .sort((a, b) => b.pinnedAtMs - a.pinnedAtMs);
    res.json({ pins: list, maxPins: MAX_PINS_PER_CHAT });
  });

  app.post('/api/chats/:chatId/pins', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { messageId, pinnedByName } = req.body as {
      messageId?: string;
      pinnedByName?: string;
    };
    if (typeof messageId !== 'string' || !VALID_CHAT_ID_RE.test(messageId)) {
      res.status(400).json({ error: 'Valid message identifier is required.' });
      return;
    }
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    if (authCheck.chat.type === 'group' && !authCheck.chat.adminIds.includes(uid)) {
      res.status(403).json({ error: 'Only group admins can pin messages in a group.' });
      return;
    }

    const existingPins = vaultStore.pinnedMessages[chatId] || [];
    if (existingPins.some((p) => p.messageId === messageId)) {
      res.status(409).json({ error: 'This message is already pinned.' });
      return;
    }
    if (existingPins.length >= MAX_PINS_PER_CHAT) {
      res.status(400).json({
        error: `Pin limit reached (${MAX_PINS_PER_CHAT} max per conversation). Unpin a message first.`,
      });
      return;
    }

    const msgCheck = await fetchAuthorizedMessage(chatId, messageId, req.firebaseToken!);
    if (msgCheck.ok === false) {
      res.status(msgCheck.status).json({ error: msgCheck.error });
      return;
    }

    const msg = msgCheck.message;
    const pinRecord: PinnedMessageRecord = {
      id: msg.id,
      chatId,
      messageId: msg.id,
      text: msg.text || 'Voice message',
      type: msg.mediaURL.startsWith('/api/voice/') ? 'voice' : 'text',
      senderId: msg.senderId,
      senderName: msg.senderName,
      messageCreatedAtMs: msg.createdAtMs,
      pinnedByUid: uid,
      pinnedByName:
        typeof pinnedByName === 'string' && pinnedByName.trim()
          ? pinnedByName.trim().slice(0, 64)
          : 'Member',
      pinnedAtMs: Date.now(),
    };

    vaultStore.pinnedMessages[chatId] = [pinRecord, ...existingPins];
    saveStore(vaultStore);
    res.status(201).json({ ok: true, pin: pinRecord });
  });

  app.delete('/api/chats/:chatId/pins/:messageId', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, messageId } = req.params;
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    if (authCheck.chat.type === 'group' && !authCheck.chat.adminIds.includes(uid)) {
      res.status(403).json({ error: 'Only group admins can unpin messages in a group.' });
      return;
    }
    const existing = vaultStore.pinnedMessages[chatId] || [];
    const next = existing.filter((p) => p.messageId !== messageId);
    if (next.length === existing.length) {
      res.status(404).json({ error: 'Pinned message not found.' });
      return;
    }
    vaultStore.pinnedMessages[chatId] = next;
    saveStore(vaultStore);
    res.json({ ok: true });
  });

  // =========================================================
  // In-Conversation Polls (Participant Vote / Creator or Group Admin Close)
  // =========================================================
  app.get('/api/chats/:chatId/polls', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const list = (vaultStore.chatPolls[chatId] || [])
      .slice()
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .map((p) => serializeChatPoll(p, uid));
    res.json({ polls: list });
  });

  app.post('/api/chats/:chatId/polls', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { question, options, allowVoteChange, creatorName } = req.body as {
      question?: string;
      options?: string[];
      allowVoteChange?: boolean;
      creatorName?: string;
    };
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    if (typeof question !== 'string' || question.trim().length < 3 || question.trim().length > 200) {
      res.status(400).json({ error: 'Poll question must be 3–200 characters.' });
      return;
    }
    if (!Array.isArray(options)) {
      res.status(400).json({ error: 'Poll options must be an array.' });
      return;
    }
    const dedup = new Set<string>();
    const cleanOptions: string[] = [];
    for (const rawOpt of options) {
      if (typeof rawOpt !== 'string') continue;
      const trimmed = rawOpt.trim().slice(0, 80);
      if (!trimmed) continue;
      const key = trimmed.toLowerCase();
      if (!dedup.has(key)) {
        dedup.add(key);
        cleanOptions.push(trimmed);
      }
    }
    if (cleanOptions.length < 2 || cleanOptions.length > 8) {
      res.status(400).json({ error: 'Provide between 2 and 8 distinct poll options.' });
      return;
    }

    const existing = vaultStore.chatPolls[chatId] || [];
    if (existing.length >= 50) {
      res.status(400).json({ error: 'Maximum poll history limit (50) reached for this chat.' });
      return;
    }

    const poll: ChatPollRecord = {
      id: `cpoll_${crypto.randomUUID().slice(0, 12)}`,
      chatId,
      creatorUid: uid,
      creatorName:
        typeof creatorName === 'string' && creatorName.trim()
          ? creatorName.trim().slice(0, 64)
          : 'Member',
      question: question.trim(),
      allowVoteChange: Boolean(allowVoteChange),
      status: 'open',
      options: cleanOptions.map((label, idx) => ({
        id: `opt_${idx + 1}_${crypto.randomUUID().slice(0, 4)}`,
        label,
        voterUids: [],
      })),
      createdAtMs: Date.now(),
      closedAtMs: null,
    };

    vaultStore.chatPolls[chatId] = [poll, ...existing];
    saveStore(vaultStore);
    res.status(201).json({ ok: true, poll: serializeChatPoll(poll, uid) });
  });

  app.post('/api/chats/:chatId/polls/:pollId/vote', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, pollId } = req.params;
    const { optionId } = req.body as { optionId?: string };
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const poll = (vaultStore.chatPolls[chatId] || []).find((p) => p.id === pollId);
    if (!poll) {
      res.status(404).json({ error: 'Poll not found.' });
      return;
    }
    if (poll.status !== 'open') {
      res.status(400).json({ error: 'This poll is closed.' });
      return;
    }
    const targetOption = poll.options.find((o) => o.id === optionId);
    if (!targetOption) {
      res.status(400).json({ error: 'Selected poll option was not found.' });
      return;
    }

    const alreadyVoted = poll.options.some((o) => o.voterUids.includes(uid));
    if (alreadyVoted && !poll.allowVoteChange) {
      res.status(409).json({ error: 'Your vote is already locked on this poll.' });
      return;
    }

    for (const opt of poll.options) {
      opt.voterUids = opt.voterUids.filter((v) => v !== uid);
    }
    targetOption.voterUids.push(uid);
    saveStore(vaultStore);
    res.json({ ok: true, poll: serializeChatPoll(poll, uid) });
  });

  app.post('/api/chats/:chatId/polls/:pollId/close', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, pollId } = req.params;
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const poll = (vaultStore.chatPolls[chatId] || []).find((p) => p.id === pollId);
    if (!poll) {
      res.status(404).json({ error: 'Poll not found.' });
      return;
    }
    const canClose =
      poll.creatorUid === uid ||
      (authCheck.chat.type === 'group' && authCheck.chat.adminIds.includes(uid));
    if (!canClose) {
      res.status(403).json({ error: 'Only the poll creator or a group admin can close this poll.' });
      return;
    }
    poll.status = 'closed';
    poll.closedAtMs = Date.now();
    saveStore(vaultStore);
    res.json({ ok: true, poll: serializeChatPoll(poll, uid) });
  });

  // =========================================================
  // Scheduled Messages (UTC Storage, Edit/Cancel, Deduped Claim + Optional SA Worker)
  // =========================================================
  app.get('/api/chats/:chatId/scheduled', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const items = vaultStore.scheduledMessages
      .filter((s) => s.chatId === chatId && s.senderId === uid && s.status !== 'cancelled')
      .sort((a, b) => a.sendAtMs - b.sendAtMs)
      .map(({ claimToken: _claim, ...rest }) => rest);
    res.json({
      items,
      offlineSchedulerAvailable: Boolean(getConfiguredServiceAccount()),
    });
  });

  app.post('/api/chats/:chatId/scheduled', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const { text, sendAtMs, senderName } = req.body as {
      text?: string;
      sendAtMs?: number;
      senderName?: string;
    };
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    if (isBlockedInDirectChat(authCheck.chat, uid)) {
      res.status(403).json({ error: 'Messaging is disabled because one participant has blocked the other.' });
      return;
    }
    const cleanText = typeof text === 'string' ? text.trim().slice(0, 4000) : '';
    if (!cleanText) {
      res.status(400).json({ error: 'Message text is required.' });
      return;
    }
    const now = Date.now();
    if (typeof sendAtMs !== 'number' || !Number.isFinite(sendAtMs) || sendAtMs <= now + 10_000) {
      res.status(400).json({ error: 'Choose a scheduled time at least 15 seconds in the future.' });
      return;
    }
    if (sendAtMs > now + 365 * 24 * 60 * 60 * 1000) {
      res.status(400).json({ error: 'Scheduled time cannot be more than 1 year ahead.' });
      return;
    }
    const activeCount = vaultStore.scheduledMessages.filter(
      (s) => s.chatId === chatId && s.senderId === uid && s.status === 'scheduled'
    ).length;
    if (activeCount >= 25) {
      res.status(400).json({ error: 'You can keep up to 25 pending scheduled messages per chat.' });
      return;
    }

    const record: ScheduledMessageRecord = {
      id: `sched_${crypto.randomUUID().slice(0, 12)}`,
      chatId,
      senderId: uid,
      senderName:
        typeof senderName === 'string' && senderName.trim()
          ? senderName.trim().slice(0, 64)
          : 'Member',
      text: cleanText,
      sendAtMs: Math.round(sendAtMs),
      status: 'scheduled',
      createdAtMs: now,
      updatedAtMs: now,
      sentAtMs: null,
      failureReason: null,
    };

    vaultStore.scheduledMessages.push(record);
    saveStore(vaultStore);
    res.status(201).json({ ok: true, item: record });
  });

  app.patch('/api/chats/:chatId/scheduled/:id', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, id } = req.params;
    const { text, sendAtMs } = req.body as { text?: string; sendAtMs?: number };
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const item = vaultStore.scheduledMessages.find(
      (s) => s.id === id && s.chatId === chatId && s.senderId === uid
    );
    if (!item) {
      res.status(404).json({ error: 'Scheduled message not found.' });
      return;
    }
    if (item.status !== 'scheduled') {
      res.status(409).json({ error: 'Only pending scheduled messages can be edited.' });
      return;
    }
    if (typeof text === 'string') {
      const cleanText = text.trim().slice(0, 4000);
      if (!cleanText) {
        res.status(400).json({ error: 'Scheduled message text cannot be empty.' });
        return;
      }
      item.text = cleanText;
    }
    if (sendAtMs !== undefined) {
      const now = Date.now();
      if (typeof sendAtMs !== 'number' || !Number.isFinite(sendAtMs) || sendAtMs <= now + 10_000) {
        res.status(400).json({ error: 'Scheduled time must be at least 15 seconds in the future.' });
        return;
      }
      item.sendAtMs = Math.round(sendAtMs);
    }
    item.updatedAtMs = Date.now();
    saveStore(vaultStore);
    const { claimToken: _claim, ...safe } = item;
    res.json({ ok: true, item: safe });
  });

  app.delete('/api/chats/:chatId/scheduled/:id', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, id } = req.params;
    const item = vaultStore.scheduledMessages.find(
      (s) => s.id === id && s.chatId === chatId && s.senderId === uid
    );
    if (!item) {
      res.status(404).json({ error: 'Scheduled message not found.' });
      return;
    }
    if (item.status === 'dispatching') {
      res.status(409).json({ error: 'This scheduled message is currently being dispatched.' });
      return;
    }
    if (item.status === 'sent') {
      res.status(409).json({ error: 'This message was already sent.' });
      return;
    }
    item.status = 'cancelled';
    item.updatedAtMs = Date.now();
    saveStore(vaultStore);
    res.json({ ok: true });
  });

  app.post('/api/chats/:chatId/scheduled/claim-due', verifyFirebaseBearer, async (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId } = req.params;
    const authCheck = await fetchAuthorizedChat(chatId, req.firebaseToken!, uid);
    if (authCheck.ok === false) {
      res.status(authCheck.status).json({ error: authCheck.error });
      return;
    }
    const now = Date.now();
    const blocked = isBlockedInDirectChat(authCheck.chat, uid);
    const claimed: Array<{ id: string; text: string; claimToken: string; sendAtMs: number }> = [];

    for (const item of vaultStore.scheduledMessages) {
      if (
        item.chatId === chatId &&
        item.senderId === uid &&
        item.status === 'scheduled' &&
        item.sendAtMs <= now
      ) {
        if (blocked) {
          item.status = 'failed';
          item.failureReason = 'Blocked conversation peer';
          item.updatedAtMs = now;
        } else {
          const claimToken = crypto.randomBytes(16).toString('hex');
          item.status = 'dispatching';
          item.claimToken = claimToken;
          item.updatedAtMs = now;
          claimed.push({
            id: item.id,
            text: item.text,
            claimToken,
            sendAtMs: item.sendAtMs,
          });
        }
      }
    }
    if (claimed.length > 0 || blocked) {
      saveStore(vaultStore);
    }
    res.json({ claimed, disappearDurationMs: authCheck.chat.disappearDurationMs });
  });

  app.post('/api/chats/:chatId/scheduled/:id/complete', verifyFirebaseBearer, (req: AuthedRequest, res) => {
    const uid = req.firebaseUid!;
    const { chatId, id } = req.params;
    const { claimToken, ok, error } = req.body as {
      claimToken?: string;
      ok?: boolean;
      error?: string;
    };
    const item = vaultStore.scheduledMessages.find(
      (s) => s.id === id && s.chatId === chatId && s.senderId === uid
    );
    if (!item || !item.claimToken || item.claimToken !== claimToken) {
      res.status(409).json({ error: 'Invalid or expired dispatch claim.' });
      return;
    }
    item.claimToken = null;
    item.updatedAtMs = Date.now();
    if (ok) {
      item.status = 'sent';
      item.sentAtMs = Date.now();
      item.failureReason = null;
    } else {
      item.status = 'failed';
      item.failureReason = typeof error === 'string' ? error.slice(0, 240) : 'Dispatch failed';
    }
    saveStore(vaultStore);
    res.json({ ok: true, status: item.status });
  });

  // Background Scheduled Message Worker (runs autonomously when FIREBASE_SERVICE_ACCOUNT_JSON is configured)
  let schedulerRunning = false;
  const runScheduledWorker = async () => {
    if (schedulerRunning) return;
    if (!getConfiguredServiceAccount()) return;
    const now = Date.now();
    const dueItems = vaultStore.scheduledMessages.filter(
      (s) => s.status === 'scheduled' && s.sendAtMs <= now
    );
    if (dueItems.length === 0) return;
    schedulerRunning = true;
    try {
      const accessToken = await getServiceAccountAccessToken();
      if (!accessToken) return;
      for (const item of dueItems) {
        if (item.status !== 'scheduled') continue;
        item.status = 'dispatching';
        item.updatedAtMs = Date.now();
        saveStore(vaultStore);

        try {
          const chatCheck = await fetchAuthorizedChat(item.chatId, accessToken, item.senderId);
          if (chatCheck.ok === false || isBlockedInDirectChat(chatCheck.chat, item.senderId)) {
            item.status = 'failed';
            item.failureReason =
              chatCheck.ok === false ? chatCheck.error : 'Blocked conversation peer';
            item.updatedAtMs = Date.now();
            saveStore(vaultStore);
            continue;
          }

          const messageId = crypto.randomUUID().replace(/-/g, '').slice(0, 20);
          const nowIso = new Date().toISOString();
          const expiresIso =
            chatCheck.chat.disappearDurationMs > 0
              ? new Date(Date.now() + chatCheck.chat.disappearDurationMs).toISOString()
              : null;

          const baseDocPath = `projects/${FIREBASE_PROJECT_ID}/databases/${FIREBASE_DATABASE_ID}/documents`;
          const commitRes = await fetch(
            `https://firestore.googleapis.com/v1/${baseDocPath}:commit`,
            {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${accessToken}`,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                writes: [
                  {
                    update: {
                      name: `${baseDocPath}/chats/${item.chatId}/messages/${messageId}`,
                      fields: {
                        senderId: { stringValue: item.senderId },
                        senderName: { stringValue: item.senderName },
                        senderPhotoURL: { stringValue: '' },
                        type: { stringValue: 'text' },
                        text: { stringValue: item.text },
                        mediaURL: { stringValue: '' },
                        mediaPath: { stringValue: '' },
                        viewLimit: { nullValue: 'NULL_VALUE' },
                        viewedBy: { mapValue: { fields: {} } },
                        reactions: { mapValue: { fields: {} } },
                        expiresAt: expiresIso ? { timestampValue: expiresIso } : { nullValue: 'NULL_VALUE' },
                        createdAt: { timestampValue: nowIso },
                      },
                    },
                    currentDocument: { exists: false },
                  },
                  {
                    update: {
                      name: `${baseDocPath}/chats/${item.chatId}`,
                      fields: {
                        lastMessagePreview: { stringValue: item.text.slice(0, 120) },
                        lastMessageAt: { timestampValue: nowIso },
                        updatedAt: { timestampValue: nowIso },
                      },
                    },
                    updateMask: {
                      fieldPaths: ['lastMessagePreview', 'lastMessageAt', 'updatedAt'],
                    },
                  },
                ],
              }),
            }
          );

          if (!commitRes.ok) {
            item.status = 'failed';
            item.failureReason = `Firestore commit failed (HTTP ${commitRes.status})`;
          } else {
            item.status = 'sent';
            item.sentAtMs = Date.now();
            item.failureReason = null;
          }
        } catch (err) {
          item.status = 'failed';
          item.failureReason = err instanceof Error ? err.message.slice(0, 240) : 'Worker error';
        }
        item.updatedAtMs = Date.now();
        saveStore(vaultStore);
      }
    } finally {
      schedulerRunning = false;
    }
  };
  setInterval(() => {
    void runScheduledWorker();
  }, 15_000);

  // =========================================================
  // Vite Middleware (Dev) or Static Dist (Prod)
  // =========================================================
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`MESSEЕJI 2.0 server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
