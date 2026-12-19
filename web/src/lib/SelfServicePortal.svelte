<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { CreditCard, FileBadge2, LogOut, RefreshCw, ShieldCheck } from '@lucide/svelte';
	import { selfApi, errMsg, fmtDate } from '$lib/api';
	import type { SelfProfileResponse } from '$lib/gen/pivpki/v1/pki_pb';

	let { subject, onLogout }: { subject: string; onLogout: () => Promise<void> } = $props();

	let profile = $state<SelfProfileResponse | null>(null);
	let loading = $state(true);
	let error = $state('');
	let renewingCard = $state('');
	let renewalSecret = $state<{ cardUuid: string; secret: string } | null>(null);

	async function load() {
		loading = true;
		error = '';
		try {
			profile = await selfApi.getMyProfile({});
		} catch (e) {
			error = errMsg(e);
		} finally {
			loading = false;
		}
	}

	onMount(load);

	async function requestRenewal(cardUuid: string) {
		renewingCard = cardUuid;
		try {
			const res = await selfApi.requestMyRenewal({ cardUuid, slots: ['9A', '9C', '9D', '9E'] });
			renewalSecret = { cardUuid, secret: res.secret };
			toast.success('Renewal token generated (valid for 1 hour).');
		} catch (e) {
			toast.error(errMsg(e));
		} finally {
			renewingCard = '';
		}
	}

	async function copyCmd(secret: string) {
		const cmd = `piv-pki enroll --server ${window.location.origin} --token ${secret}`;
		try {
			await navigator.clipboard.writeText(cmd);
			toast.success('Copied enrollment command.');
		} catch {
			toast.error('Clipboard copy failed.');
		}
	}
</script>

<div class="mx-auto min-h-screen max-w-4xl space-y-6 p-6">
	<header class="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
		<div class="flex items-center gap-3">
			<span class="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-sky-600 text-white"><ShieldCheck class="h-5 w-5" /></span>
			<div>
				<h1 class="text-xl font-semibold text-white">My PIV Cards</h1>
				<p class="text-xs text-slate-400">Signed in as {subject} (self-service portal)</p>
			</div>
		</div>
		<button onclick={onLogout} class="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800">
			<LogOut class="h-3.5 w-3.5" /> Sign out
		</button>
	</header>

	{#if loading}
		<div class="py-12 text-center text-sm text-slate-400">Loading your PIV profile…</div>
	{:else if error}
		<div class="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 text-sm text-amber-200">
			{error}
		</div>
	{:else if profile}
		{#if renewalSecret}
			<section class="space-y-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-5">
				<div class="text-sm font-semibold text-emerald-200">One-Time Renewal Command (expires in 1 hour)</div>
				<p class="text-xs text-emerald-200/80">Insert your PIV card and run this command on your workstation:</p>
				<pre class="overflow-x-auto rounded-lg bg-slate-950 p-3 text-xs text-emerald-300">piv-pki enroll --server {window.location.origin} --token {renewalSecret.secret}</pre>
				<button onclick={() => copyCmd(renewalSecret!.secret)} class="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500">
					Copy Command
				</button>
			</section>
		{/if}

		<section class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
			<div class="flex items-center gap-2 text-sm font-semibold text-white">
				<CreditCard class="h-4 w-4 text-sky-400" /> PIV Cards ({profile.cards.length})
			</div>
			{#if profile.cards.length === 0}
				<p class="text-sm text-slate-400">No PIV cards are currently assigned to your account.</p>
			{:else}
				<div class="grid gap-3 sm:grid-cols-2">
					{#each profile.cards as card}
						<div class="flex flex-col justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
							<div>
								<div class="flex items-center justify-between gap-2">
									<div class="font-medium text-white">{card.label || card.cardUuid}</div>
									<span class="rounded-full bg-slate-800 px-2 py-0.5 text-xs text-slate-300">{card.status}</span>
								</div>
								<div class="mt-1 font-mono text-xs text-slate-500">{card.cardUuid}</div>
								<div class="mt-2 text-xs text-slate-400">Expires: {fmtDate(card.expiresAt)}</div>
							</div>
							<button
								onclick={() => requestRenewal(card.cardUuid)}
								disabled={renewingCard === card.cardUuid}
								class="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
							>
								<RefreshCw class="h-3.5 w-3.5" />
								{renewingCard === card.cardUuid ? 'Generating…' : 'Renew / Re-enroll Card'}
							</button>
						</div>
					{/each}
				</div>
			{/if}
		</section>

		<section class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
			<div class="flex items-center gap-2 text-sm font-semibold text-white">
				<FileBadge2 class="h-4 w-4 text-sky-400" /> Certificates ({profile.certificates.length})
			</div>
			{#if profile.certificates.length === 0}
				<p class="text-sm text-slate-400">No certificates issued yet.</p>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full text-left text-xs">
						<thead class="border-b border-slate-800 text-slate-400">
							<tr>
								<th class="py-2 pr-3">Kind</th>
								<th class="py-2 pr-3">Serial</th>
								<th class="py-2 pr-3">Expires</th>
								<th class="py-2">Status</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-slate-800/60">
							{#each profile.certificates as cert}
								<tr>
									<td class="py-2 pr-3 font-medium text-white">{cert.kind}</td>
									<td class="py-2 pr-3 font-mono text-slate-400">{cert.serial}</td>
									<td class="py-2 pr-3 text-slate-300">{fmtDate(cert.notAfter)}</td>
									<td class="py-2">
										{#if cert.revokedAt}
											<span class="rounded-full bg-rose-500/15 px-2 py-0.5 text-rose-300">Revoked</span>
										{:else}
											<span class="rounded-full bg-emerald-500/15 px-2 py-0.5 text-emerald-300">Active</span>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>
	{/if}
</div>
