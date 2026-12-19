<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { pkiApi, errMsg, fmtDate } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import type { DashboardResponse } from '$lib/gen/pivpki/v1/pki_pb';

	let dash = $state<DashboardResponse | null>(null);
	let error = $state('');
	let busy = $state(false);

	// Init PKI form
	let profile = $state('piv-i');
	let organization = $state('');
	let country = $state('');
	let baseUrl = $state('http://localhost:8080');
	let agencyCode = $state(1);
	let systemCode = $state(1);
	let passphrase = $state('');
	let offlineRootCertPem = $state('');
	let issuingCsr = $state('');

	async function load() {
		try {
			dash = await pkiApi.getDashboard({});
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function handleInit(e: Event) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			const res = await pkiApi.initPKI({
				profile,
				organization,
				country,
				baseUrl,
				agencyCode,
				systemCode,
				passphrase,
				offlineRootCertPem
			});
			passphrase = '';
			issuingCsr = res.issuingCsrPem;
			toast.success('PKI initialized.');
			await authStore.refresh();
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}
</script>

<div class="mx-auto max-w-6xl space-y-6">
	<div>
		<h1 class="text-2xl font-semibold tracking-tight text-white">Dashboard</h1>
		<p class="mt-1 text-sm text-slate-400">
			{#if dash?.initialized}
				{dash.organization} · Profile <span class="font-mono uppercase">{dash.profile}</span>
			{:else}
				Initialize your Certification Authority hierarchy to begin issuing PIV cards.
			{/if}
		</p>
	</div>

	{#if error}
		<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">{error}</div>
	{/if}

	{#if issuingCsr}
		<div class="space-y-3 rounded-xl border border-sky-500/40 bg-sky-500/10 p-5">
			<div class="text-sm font-medium text-sky-200">Offline Root Mode — Sign this Issuing CA CSR</div>
			<p class="text-xs text-slate-300">Save to <code class="rounded bg-slate-900 px-1">issuing.csr.pem</code> and sign on your air-gapped machine using <code class="rounded bg-slate-900 px-1">piv-pki root sign-csr</code>.</p>
			<textarea readonly rows="8" class="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200">{issuingCsr}</textarea>
		</div>
	{/if}

	{#if dash && !dash.initialized}
		<form onsubmit={handleInit} class="grid max-w-2xl gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-6 sm:grid-cols-2">
			<div class="sm:col-span-2">
				<h2 class="text-lg font-medium text-white">Initialize PKI</h2>
				<p class="text-xs text-slate-400">Creates your Root CA, Issuing CA, Content Signing certificate, delegated OCSP responder, and initial CRLs.</p>
			</div>

			<label class="space-y-1">
				<span class="text-xs text-slate-400">Profile</span>
				<select bind:value={profile} class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white">
					<option value="piv-i">PIV-I (non-federal / personal)</option>
					<option value="piv">PIV (FIPS 201-3 with FASC-N codes)</option>
				</select>
			</label>

			<label class="space-y-1">
				<span class="text-xs text-slate-400">Organization</span>
				<input bind:value={organization} required placeholder="Homelab" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
			</label>

			<label class="space-y-1">
				<span class="text-xs text-slate-400">Country (2-letter, optional)</span>
				<input bind:value={country} maxlength="2" placeholder="SE" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm uppercase text-white" />
			</label>

			<label class="space-y-1">
				<span class="text-xs text-slate-400">Public Base URL (HTTP only)</span>
				<input bind:value={baseUrl} placeholder="http://pki.home.arpa:8080" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
			</label>

			{#if profile === 'piv'}
				<label class="space-y-1">
					<span class="text-xs text-slate-400">Agency Code (4 digits)</span>
					<input type="number" bind:value={agencyCode} min="0" max="9999" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
				</label>
				<label class="space-y-1">
					<span class="text-xs text-slate-400">System Code (4 digits)</span>
					<input type="number" bind:value={systemCode} min="0" max="9999" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
				</label>
			{/if}

			<label class="space-y-1 sm:col-span-2">
				<span class="text-xs text-slate-400">CA Key Passphrase (PBES2 PKCS#8 encryption, min 8 chars)</span>
				<input type="password" bind:value={passphrase} required minlength="8" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
			</label>

			<label class="space-y-1 sm:col-span-2">
				<span class="text-xs text-slate-400">Offline Root Certificate PEM (optional — leave blank for online Root CA)</span>
				<textarea bind:value={offlineRootCertPem} rows="4" placeholder="-----BEGIN CERTIFICATE-----" class="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white"></textarea>
			</label>

			<div class="sm:col-span-2">
				<button type="submit" disabled={busy} class="rounded-lg bg-sky-600 px-5 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
					{busy ? 'Generating CA hierarchy…' : 'Initialize PKI'}
				</button>
			</div>
		</form>
	{:else if dash}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each [
				{ label: 'Authorities', val: dash.authoritiesCount },
				{ label: 'Cardholders', val: dash.cardholdersCount },
				{ label: 'Active Cards', val: `${dash.activeCardsCount} / ${dash.cardsCount}` },
				{ label: 'Certificates', val: dash.certificatesCount },
				{ label: 'Revoked', val: dash.revokedCount },
				{ label: 'Expiring ≤ 30d', val: dash.expiringSoonCount },
				{ label: 'Escrowed 9D Keys', val: dash.escrowedKeysCount }
			] as stat}
				<div class="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
					<div class="text-xs font-medium uppercase tracking-wider text-slate-400">{stat.label}</div>
					<div class="mt-2 text-2xl font-semibold text-white">{stat.val}</div>
				</div>
			{/each}
		</div>

		<section class="rounded-xl border border-slate-800 bg-slate-900/60">
			<div class="border-b border-slate-800 px-5 py-3.5">
				<h2 class="text-sm font-semibold text-white">Recent Audit Activity</h2>
			</div>
			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
						<tr>
							<th class="px-5 py-2.5">Time</th>
							<th class="px-5 py-2.5">Actor</th>
							<th class="px-5 py-2.5">Action</th>
							<th class="px-5 py-2.5">Target</th>
							<th class="px-5 py-2.5">Detail</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-slate-800/70">
						{#each dash.recentAudit as log}
							<tr class="hover:bg-slate-800/30">
								<td class="whitespace-nowrap px-5 py-2.5 text-xs text-slate-400">{fmtDate(log.createdAt)}</td>
								<td class="px-5 py-2.5 font-mono text-xs text-slate-300">{log.actor}</td>
								<td class="px-5 py-2.5 font-mono text-xs text-sky-300">{log.action}</td>
								<td class="px-5 py-2.5 font-mono text-xs text-slate-400">{log.targetType}:{log.targetId.slice(0, 12)}</td>
								<td class="px-5 py-2.5 text-xs text-slate-300">{log.detail}</td>
							</tr>
						{:else}
							<tr><td colspan="5" class="px-5 py-6 text-center text-slate-500">No audit events yet.</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/if}
</div>
