import { createClient, ConnectError } from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';
import {
	AuthService,
	PKIService,
	CardholderService,
	CardService,
	EnrollmentService,
	CertificateService,
	AuditService,
	SSHService,
	SelfService
} from './gen/pivpki/v1/pki_pb';

const transport = createConnectTransport({
	baseUrl: '/',
	fetch: (input, init) => fetch(input, { ...init, credentials: 'include' })
});

export const authApi = createClient(AuthService, transport);
export const pkiApi = createClient(PKIService, transport);
export const cardholderApi = createClient(CardholderService, transport);
export const cardApi = createClient(CardService, transport);
export const enrollmentApi = createClient(EnrollmentService, transport);
export const certApi = createClient(CertificateService, transport);
export const auditApi = createClient(AuditService, transport);
export const sshApi = createClient(SSHService, transport);
export const selfApi = createClient(SelfService, transport);

export function errMsg(e: unknown): string {
	if (e instanceof ConnectError) return e.rawMessage || e.message;
	if (e instanceof Error) return e.message;
	return String(e);
}

export function fmtDate(iso: string | undefined): string {
	if (!iso) return '—';
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function downloadBytes(data: Uint8Array | string, filename: string, mime = 'application/octet-stream') {
	const blob = new Blob([data instanceof Uint8Array ? new Uint8Array(data) : data], { type: mime });
	const url = URL.createObjectURL(blob);
	const a = document.createElement('a');
	a.href = url;
	a.download = filename;
	document.body.appendChild(a);
	a.click();
	a.remove();
	URL.revokeObjectURL(url);
}

export function bytesToDataUrl(data: Uint8Array, mime: string): string {
	let bin = '';
	for (let i = 0; i < data.length; i++) bin += String.fromCharCode(data[i]);
	return `data:${mime || 'image/jpeg'};base64,${btoa(bin)}`;
}
