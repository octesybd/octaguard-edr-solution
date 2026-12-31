import { initializeApp, getApps, getApp, type FirebaseApp } from 'firebase/app';
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut, type Auth } from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDocFromServer,
  setDoc,
  addDoc,
  collection,
  serverTimestamp,
  type Firestore,
} from 'firebase/firestore';

interface FirebaseClientConfig {
  apiKey?: string;
  authDomain?: string;
  projectId?: string;
  storageBucket?: string;
  messagingSenderId?: string;
  appId?: string;
  firestoreDatabaseId?: string;
}

// Optional local config loaded only when present (never required for Railway/Docker/on-prem builds)
const localConfigModules = import.meta.glob<{ default?: FirebaseClientConfig }>(
  '../../firebase-applet-config.json',
  { eager: true },
);
const localFileConfig: FirebaseClientConfig =
  Object.values(localConfigModules)[0]?.default ?? {};

const envConfig: FirebaseClientConfig = {
  apiKey: import.meta.env['VITE_FIREBASE_API_KEY'],
  authDomain: import.meta.env['VITE_FIREBASE_AUTH_DOMAIN'],
  projectId: import.meta.env['VITE_FIREBASE_PROJECT_ID'],
  storageBucket: import.meta.env['VITE_FIREBASE_STORAGE_BUCKET'],
  messagingSenderId: import.meta.env['VITE_FIREBASE_MESSAGING_SENDER_ID'],
  appId: import.meta.env['VITE_FIREBASE_APP_ID'],
  firestoreDatabaseId: import.meta.env['VITE_FIREBASE_DATABASE_ID'],
};

const firebaseConfig: FirebaseClientConfig = localFileConfig.apiKey ? localFileConfig : envConfig;
export const isFirebaseConfigured = Boolean(firebaseConfig.apiKey && firebaseConfig.projectId);

const app: FirebaseApp | null = isFirebaseConfigured
  ? getApps().length
    ? getApp()
    : initializeApp(firebaseConfig)
  : null;
export const auth: Auth | null = app ? getAuth(app) : null;
export const db: Firestore | null = app
  ? firebaseConfig.firestoreDatabaseId
    ? getFirestore(app, firebaseConfig.firestoreDatabaseId)
    : getFirestore(app)
  : null;
export const googleProvider = new GoogleAuthProvider();

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: Array<{ providerId?: string | null; email?: string | null }>;
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth?.currentUser?.uid,
      email: auth?.currentUser?.email,
      emailVerified: auth?.currentUser?.emailVerified,
      isAnonymous: auth?.currentUser?.isAnonymous,
      tenantId: auth?.currentUser?.tenantId,
      providerInfo:
        auth?.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error:', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<boolean> {
  if (!db) return false;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return true;
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
    return false;
  }
}

if (db) {
  void testConnection();
}

export const signInWithGooglePopup = () => {
  if (!auth) {
    return Promise.reject(new Error('Google SSO is not configured on this server. Use username and password login.'));
  }
  return signInWithPopup(auth, googleProvider);
};
export const signOutFirebase = () => (auth ? signOut(auth) : Promise.resolve());

export async function saveUserPreferenceCloud(pref: {
  theme: 'dark' | 'light';
  soundEnabled: boolean;
  selectedOrgId: string;
}): Promise<void> {
  if (!auth || !db) return;
  const uid = auth.currentUser?.uid;
  if (!uid || !auth.currentUser?.emailVerified) return;
  const path = `userPreferences/${uid}`;
  try {
    await setDoc(doc(db, 'userPreferences', uid), {
      ownerId: uid,
      theme: pref.theme,
      soundEnabled: pref.soundEnabled,
      selectedOrgId: pref.selectedOrgId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) || 'all',
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function saveOrgPolicyCloud(input: {
  orgId: string;
  usbDefaultPolicy: 'block_all' | 'audit_only';
  whiteLabelName: string;
  accentColor: 'emerald' | 'cyan' | 'sky';
  autoIsolateCritical: boolean;
}): Promise<void> {
  if (!auth || !db) return;
  const uid = auth.currentUser?.uid;
  if (!uid || !auth.currentUser?.emailVerified) return;
  const docId = `${uid}_${input.orgId}`.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 120);
  const path = `orgPolicies/${docId}`;
  try {
    await setDoc(doc(db, 'orgPolicies', docId), {
      orgId: input.orgId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64),
      ownerId: uid,
      usbDefaultPolicy: input.usbDefaultPolicy,
      whiteLabelName: input.whiteLabelName.trim().slice(0, 80) || 'OctaGuard',
      accentColor: input.accentColor,
      autoIsolateCritical: input.autoIsolateCritical,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function recordAuditSnapshotCloud(input: {
  orgId: string;
  chainHeadHash: string;
  entryCount: number;
  securityScore: number;
}): Promise<void> {
  if (!auth || !db) return;
  const uid = auth.currentUser?.uid;
  if (!uid || !auth.currentUser?.emailVerified) return;
  if (!/^[a-f0-9]{64}$/.test(input.chainHeadHash)) return;
  const path = 'auditSnapshots';
  try {
    await addDoc(collection(db, 'auditSnapshots'), {
      orgId: input.orgId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) || 'all',
      ownerId: uid,
      chainHeadHash: input.chainHeadHash,
      entryCount: Math.max(0, Math.min(1_000_000, Math.floor(input.entryCount))),
      securityScore: Math.max(0, Math.min(100, Math.round(input.securityScore))),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}
