<script lang="ts">
	import { onMount } from 'svelte';
	import { authApi, pkiApi, errMsg, fmtDate } from '$lib/api';
	import type { APIToken, PKIConfig } from '$lib/gen/pivpki/v1/pki_pb';

	let tokens = $state<APIToken[]>([]);
	let cfg = $state<PKIConfig | null>(null);
	let name = $state('');
	let expiresInDays = $state(90);
	let newSecret = $state('');
	let error = $state('');

	async function load() {
		try {
			const [t, c] = await Promise.all([
				authApi.listAPITokens({}),
				pkiApi.getConfig({}).catch(() => null)
			]);
			tokens = t.tokens;
			cfg = c;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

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
</script>

<div class="mx-auto max-w-5xl space-y-6">
	<div>
		<h1 class="text-2xl font-semibold text-white">Settings & API Tokens</h1>
		<p class="text-sm text-slate-400">Manage Bearer tokens for <code class="rounded bg-slate-900 px-1">piv-pki --token</code> and inspect active PKI configuration.</p>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<h2 class="text-sm font-semibold text-white">API Tokens</h2>
		<form onsubmit={create} class="flex flex-wrap items-end gap-3">
			<label class="space-y-1">
				<span class="text-xs text-slate-400">Name</span>
				<input bind:value={name} required placeholder="laptop-cli" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
			</label>
			<label class="space-y-1">
				<span class="text-xs text-slate-400">Expires (days, 0 = never)</span>
				<input type="number" bind:value={expiresInDays} min="0" class="w-32 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
			</label>
			<button type="submit" class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500">Create Token</button>
		</form>

		{#if newSecret}
			<div class="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3">
				<div class="text-xs font-medium text-emerald-200">Copy this token now — it will not be shown again:</div>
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
					{/each}
				</tbody>
			</table>
		</div>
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
