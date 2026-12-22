import { initializeApp, getApps, getApp } from 'firebase/app';
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut } from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDocFromServer,
  setDoc,
  addDoc,
  collection,
  serverTimestamp,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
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
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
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

void testConnection();

export const signInWithGooglePopup = () => signInWithPopup(auth, googleProvider);
export const signOutFirebase = () => signOut(auth);

export async function saveUserPreferenceCloud(pref: {
  theme: 'dark' | 'light';
  soundEnabled: boolean;
  selectedOrgId: string;
}): Promise<void> {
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
