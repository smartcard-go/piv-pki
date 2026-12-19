import { startAuthentication, startRegistration } from '@simplewebauthn/browser';

export interface PasskeyInfo {
	id: string;
	name: string;
	subject: string;
	created_at: string;
	last_used_at: string;
}

export async function listPasskeys(): Promise<PasskeyInfo[]> {
	const res = await fetch('/auth/webauthn/credentials', { credentials: 'include' });
	if (!res.ok) throw new Error('Failed to load passkeys');
	const data = await res.json();
	return data.credentials ?? [];
}

export async function registerPasskey(name: string): Promise<void> {
	const beginRes = await fetch('/auth/webauthn/register/begin', {
		method: 'POST',
		credentials: 'include',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ name })
	});
	const beginData = await beginRes.json();
	if (!beginRes.ok) throw new Error(beginData.error || 'Failed to start passkey registration');

	const attResp = await startRegistration({ optionsJSON: beginData.options.publicKey });

	const finishRes = await fetch(`/auth/webauthn/register/finish?session_id=${encodeURIComponent(beginData.session_id)}`, {
		method: 'POST',
		credentials: 'include',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(attResp)
	});
	const finishData = await finishRes.json();
	if (!finishRes.ok) throw new Error(finishData.error || 'Passkey registration failed');
}

export async function loginWithPasskey(): Promise<string> {
	const beginRes = await fetch('/auth/webauthn/login/begin', {
		method: 'POST',
		credentials: 'include'
	});
	const beginData = await beginRes.json();
	if (!beginRes.ok) throw new Error(beginData.error || 'Failed to start passkey sign-in');

	const asseResp = await startAuthentication({ optionsJSON: beginData.options.publicKey });

	const finishRes = await fetch(`/auth/webauthn/login/finish?session_id=${encodeURIComponent(beginData.session_id)}`, {
		method: 'POST',
		credentials: 'include',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(asseResp)
	});
	const finishData = await finishRes.json();
	if (!finishRes.ok) throw new Error(finishData.error || 'Passkey sign-in failed');
	return finishData.subject ?? 'passkey';
}

export async function deletePasskey(id: string): Promise<void> {
	const res = await fetch(`/auth/webauthn/credentials/${encodeURIComponent(id)}`, {
		method: 'DELETE',
		credentials: 'include'
	});
	if (!res.ok) {
		const data = await res.json().catch(() => ({}));
		throw new Error(data.error || 'Failed to delete passkey');
	}
}
