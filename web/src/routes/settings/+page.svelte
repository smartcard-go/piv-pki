<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { authApi, pkiApi, errMsg, fmtDate } from '$lib/api';
	import { listPasskeys, registerPasskey, deletePasskey, type PasskeyInfo } from '$lib/webauthn';
	import type { ACMEAccountInfo, ACMEEABKey, ACMEOrderInfo, APIToken, PKIConfig } from '$lib/gen/pivpki/v1/pki_pb';

	async function copyText(text: string, label: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast.success(`Copied ${label}.`);
		} catch {
			toast.error('Clipboard copy failed.');
		}
	}

	let tokens = $state<APIToken[]>([]);
	let passkeys = $state<PasskeyInfo[]>([]);
	let passkeyName = $state('');
	let registeringPasskey = $state(false);
	let eabKeys = $state<ACMEEABKey[]>([]);
	let acmeAccounts = $state<ACMEAccountInfo[]>([]);
	let acmeOrders = $state<ACMEOrderInfo[]>([]);
	let cfg = $state<PKIConfig | null>(null);
	let name = $state('');
	let expiresInDays = $state(90);
	let newSecret = $state('');
	let eabName = $state('');
	let newEab = $state<{ kid: string; hmacKey: string } | null>(null);
	let error = $state('');

	async function load() {
		try {
			const [t, c, e, acc, ord, pk] = await Promise.all([
				authApi.listAPITokens({}),
				pkiApi.getConfig({}).catch(() => null),
				pkiApi.listACMEEABKeys({}).catch(() => ({ keys: [] as ACMEEABKey[] })),
				pkiApi.listACMEAccounts({}).catch(() => ({ accounts: [] as ACMEAccountInfo[] })),
				pkiApi.listACMEOrders({}).catch(() => ({ orders: [] as ACMEOrderInfo[] })),
				listPasskeys().catch(() => [] as PasskeyInfo[])
			]);
			tokens = t.tokens;
			cfg = c;
			eabKeys = e.keys;
			acmeAccounts = acc.accounts;
			acmeOrders = ord.orders;
			passkeys = pk;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function addPasskey(e: Event) {
		e.preventDefault();
		registeringPasskey = true;
		error = '';
		try {
			await registerPasskey(passkeyName || 'Security Key');
			passkeyName = '';
			toast.success('Passkey registered.');
			await load();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			registeringPasskey = false;
		}
	}

	async function removePasskey(id: string) {
		if (!confirm('Remove this passkey?')) return;
		try {
			await deletePasskey(id);
			toast.success('Passkey removed.');
			await load();
		} catch (err) {
			toast.error(errMsg(err));
		}
	}

	async function create(e: Event) {
		e.preventDefault();
		error = '';
		try {
			const res = await authApi.createAPIToken({ name, expiresInDays });
			newSecret = res.secret;
			name = '';
			await load();
		} catch (err) {
			error = errMsg(err);
		}
	}

	async function revoke(id: string) {
		if (!confirm('Revoke this API token?')) return;
		try {
			await authApi.revokeAPIToken({ id });
			await load();
		} catch (e) {
			error = errMsg(e);
		}
	}

	async function createEAB(e: Event) {
		e.preventDefault();
		error = '';
		try {
			const res = await pkiApi.createACMEEABKey({ name: eabName });
			if (res.key) {
				newEab = { kid: res.key.kid, hmacKey: res.hmacKey };
			}
			eabName = '';
			await load();
		} catch (err) {
			error = errMsg(err);
		}
	}

	async function revokeEAB(kid: string) {
		if (!confirm('Revoke this ACME EAB credential?')) return;
		try {
			await pkiApi.revokeACMEEABKey({ id: kid });
			if (newEab?.kid === kid) newEab = null;
			await load();
		} catch (e) {
			error = errMsg(e);
		}
	}
</script>

<div class="mx-auto max-w-5xl space-y-6">
	<div>
		<h1 class="text-2xl font-semibold text-white">Settings &amp; API Tokens</h1>
		<p class="text-sm text-slate-400">Manage Passkeys, Bearer tokens for <code class="rounded bg-slate-900 px-1">piv-pki login</code>, ACME EAB credentials, and active PKI configuration.</p>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<div>
			<h2 class="text-sm font-semibold text-white">Passkeys &amp; FIDO2 Security Keys</h2>
			<p class="text-xs text-slate-400">Register a hardware security key or platform passkey for passwordless Web UI sign-in.</p>
		</div>
		<form onsubmit={addPasskey} class="flex flex-wrap items-end gap-3">
			<label class="flex flex-col gap-1">
				<span class="text-xs text-slate-400">Key label</span>
				<input bind:value={passkeyName} required placeholder="FIDO2 Security Key" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
			</label>
			<button type="submit" disabled={registeringPasskey} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
				{registeringPasskey ? 'Touch security key…' : 'Register Passkey'}
			</button>
		</form>
		{#if passkeys.length > 0}
			<div class="overflow-x-auto">
				<table class="w-full text-left text-xs">
					<thead class="border-b border-slate-800 text-slate-400">
						<tr>
							<th class="py-2 pr-3">Name</th>
							<th class="py-2 pr-3">Created</th>
							<th class="py-2 pr-3">Last used</th>
							<th class="py-2"></th>
						</tr>
					</thead>
					<tbody class="divide-y divide-slate-800/60">
						{#each passkeys as pk}
							<tr>
								<td class="py-2 pr-3 font-medium text-white">{pk.name}</td>
								<td class="py-2 pr-3 text-slate-400">{fmtDate(pk.created_at)}</td>
								<td class="py-2 pr-3 text-slate-400">{fmtDate(pk.last_used_at)}</td>
								<td class="py-2 text-right">
									<button onclick={() => removePasskey(pk.id)} class="rounded border border-rose-500/40 px-2 py-0.5 text-rose-300 hover:bg-rose-500/15">Remove</button>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{:else}
			<p class="text-xs text-slate-500">No passkeys registered yet.</p>
		{/if}
	</section>

	<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<h2 class="text-sm font-semibold text-white">API Tokens</h2>
		<form onsubmit={create} class="flex flex-wrap items-end gap-3">
			<label class="flex flex-col gap-1">
				<span class="text-xs text-slate-400">Name</span>
				<input bind:value={name} required placeholder="laptop-cli" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
			</label>
			<label class="flex flex-col gap-1">
				<span class="text-xs text-slate-400">Expires (days, 0 = never)</span>
				<input type="number" bind:value={expiresInDays} min="0" class="w-36 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
			</label>
			<button type="submit" class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500">Create Token</button>
		</form>

		{#if newSecret}
			<div class="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3">
				<div class="flex items-center justify-between gap-2">
					<div class="text-xs font-medium text-emerald-200">Copy this token now — it will not be shown again:</div>
					<button type="button" onclick={() => copyText(newSecret, 'API token')} class="rounded border border-emerald-700 px-2 py-0.5 text-xs text-emerald-200 hover:bg-emerald-900/40">Copy</button>
				</div>
				<pre class="mt-1 overflow-x-auto rounded bg-slate-950 p-2 font-mono text-xs text-white">{newSecret}</pre>
			</div>
		{/if}

		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
					<tr>
						<th class="py-2 pr-4">Name</th>
						<th class="py-2 pr-4">Prefix</th>
						<th class="py-2 pr-4">Last Used</th>
						<th class="py-2 pr-4">Expires</th>
						<th class="py-2 pr-4">Status</th>
						<th class="py-2"></th>
					</tr>
				</thead>
				<tbody class="divide-y divide-slate-800/70">
					{#each tokens as t}
						<tr>
							<td class="py-2.5 pr-4 text-white">{t.name}</td>
							<td class="py-2.5 pr-4 font-mono text-xs text-slate-400">{t.prefix}…</td>
							<td class="py-2.5 pr-4 text-xs text-slate-400">{fmtDate(t.lastUsedAt)}</td>
							<td class="py-2.5 pr-4 text-xs text-slate-400">{fmtDate(t.expiresAt)}</td>
							<td class="py-2.5 pr-4 text-xs">{t.revokedAt ? 'Revoked' : 'Active'}</td>
							<td class="py-2.5 text-right">
								{#if !t.revokedAt}
									<button onclick={() => revoke(t.id)} class="rounded border border-rose-800 px-2 py-0.5 text-xs text-rose-300">Revoke</button>
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="py-6 text-center text-slate-500">No API tokens created yet.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<div>
			<h2 class="text-sm font-semibold text-white">ACME External Account Binding (EAB)</h2>
			<p class="mt-0.5 text-xs text-slate-400">One-time credentials for registering ACME clients (Caddy, certbot, Traefik, cert-manager) against <code class="rounded bg-slate-950 px-1">/acme/directory</code> when <code class="rounded bg-slate-950 px-1">--acme</code> is enabled.</p>
		</div>
		<form onsubmit={createEAB} class="flex flex-wrap items-end gap-3">
			<label class="flex flex-col gap-1">
				<span class="text-xs text-slate-400">Client Name</span>
				<input bind:value={eabName} required placeholder="caddy-homelab" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
			</label>
			<button type="submit" class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500">Create EAB Key</button>
		</form>

		{#if newEab}
			{@const eabCmd = `certbot certonly --standalone --server https://<ca-host>/acme/directory --eab-kid ${newEab.kid} --eab-hmac-key ${newEab.hmacKey} -d app.home.arpa`}
			<div class="space-y-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3">
				<div class="flex items-center justify-between gap-2">
					<div class="text-xs font-medium text-emerald-200">Copy these EAB credentials now — the HMAC key will not be shown again:</div>
					<button type="button" onclick={() => copyText(eabCmd, 'certbot EAB command')} class="rounded border border-emerald-700 px-2 py-0.5 text-xs text-emerald-200 hover:bg-emerald-900/40">Copy certbot</button>
				</div>
				<pre class="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-xs text-white">KID:      {newEab.kid}
HMAC Key: {newEab.hmacKey}</pre>
				<div class="text-xs text-slate-300">Example certbot usage:</div>
				<pre class="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-xs text-slate-200">{eabCmd}</pre>
			</div>
		{/if}

		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
					<tr>
						<th class="py-2 pr-4">Name</th>
						<th class="py-2 pr-4">KID</th>
						<th class="py-2 pr-4">Created</th>
						<th class="py-2 pr-4">Used</th>
						<th class="py-2 pr-4">Status</th>
						<th class="py-2"></th>
					</tr>
				</thead>
				<tbody class="divide-y divide-slate-800/70">
					{#each eabKeys as k}
						<tr>
							<td class="py-2.5 pr-4 text-white">{k.name}</td>
							<td class="py-2.5 pr-4 font-mono text-xs text-slate-400">{k.kid}</td>
							<td class="py-2.5 pr-4 text-xs text-slate-400">{fmtDate(k.createdAt)}</td>
							<td class="py-2.5 pr-4 text-xs text-slate-400">{fmtDate(k.usedAt)}</td>
							<td class="py-2.5 pr-4 text-xs">{k.revokedAt ? 'Revoked' : k.usedAt ? 'Used' : 'Active'}</td>
							<td class="py-2.5 text-right">
								{#if !k.revokedAt && !k.usedAt}
									<button onclick={() => revokeEAB(k.kid)} class="rounded border border-rose-800 px-2 py-0.5 text-xs text-rose-300">Revoke</button>
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="py-6 text-center text-slate-500">No ACME EAB keys created yet.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>

		{#if acmeAccounts.length > 0 || acmeOrders.length > 0}
			<div class="grid gap-4 pt-2 sm:grid-cols-2">
				<div class="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
					<h3 class="mb-2 text-xs font-semibold uppercase text-slate-300">ACME Accounts ({acmeAccounts.length})</h3>
					<ul class="space-y-1.5 text-xs">
						{#each acmeAccounts as a}
							<li class="flex items-center justify-between gap-2">
								<span class="truncate font-mono text-slate-200">{a.contact.join(', ') || a.id.slice(0, 12)}</span>
								<span class="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-emerald-300">{a.status}</span>
							</li>
						{/each}
					</ul>
				</div>
				<div class="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
					<h3 class="mb-2 text-xs font-semibold uppercase text-slate-300">Recent ACME Orders ({acmeOrders.length})</h3>
					<ul class="space-y-1.5 text-xs">
						{#each acmeOrders.slice(0, 10) as o}
							<li class="flex items-center justify-between gap-2">
								<span class="truncate font-mono text-slate-200">{o.identifiers.join(', ')}</span>
								<span class="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300">{o.status}</span>
							</li>
						{/each}
					</ul>
				</div>
			</div>
		{/if}
	</section>

	{#if cfg}
		<section class="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
			<h2 class="mb-3 text-sm font-semibold text-white">PKI Configuration</h2>
			<dl class="grid gap-3 text-sm sm:grid-cols-2">
				<div><dt class="text-xs text-slate-400">Organization</dt><dd class="text-white">{cfg.organization}</dd></div>
				<div><dt class="text-xs text-slate-400">Profile</dt><dd class="font-mono uppercase text-white">{cfg.profile}</dd></div>
				<div><dt class="text-xs text-slate-400">Public Base URL</dt><dd class="font-mono text-xs text-slate-200">{cfg.baseUrl || '(none)'}</dd></div>
				<div><dt class="text-xs text-slate-400">Policy OID Arc</dt><dd class="font-mono text-xs text-slate-200">{cfg.policyArc}</dd></div>
				<div><dt class="text-xs text-slate-400">Default Issuing CA</dt><dd class="text-slate-200">{cfg.issuingCa}</dd></div>
				<div><dt class="text-xs text-slate-400">Content Signing</dt><dd class="text-slate-200">{cfg.contentSigning}</dd></div>
				<div><dt class="text-xs text-slate-400">Card Validity</dt><dd class="text-slate-200">{cfg.cardValidityDays} days</dd></div>
				<div><dt class="text-xs text-slate-400">CRL Validity</dt><dd class="text-slate-200">{cfg.crlValidityDays} days</dd></div>
			</dl>
		</section>
	{/if}
</div>
