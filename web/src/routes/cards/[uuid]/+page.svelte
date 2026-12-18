<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { toast } from 'svelte-sonner';
	import { Copy } from '@lucide/svelte';
	import { cardApi, errMsg, fmtDate, bytesToDataUrl, downloadBytes } from '$lib/api';
	import type { CardDetail } from '$lib/gen/pivpki/v1/pki_pb';

	let detail = $state<CardDetail | null>(null);
	let error = $state('');
	let busy = $state(false);

	// Enrollment token options
	let slots = $state<string[]>(['9a', '9c', '9d', '9e']);
	let escrow9d = $state(false);
	let issueCvc = $state(false);
	let includeFacial = $state(true);
	let requireAttestation = $state(false);
	let ttlMinutes = $state(30);
	let tokenSecret = $state('');

	async function load() {
		const uuid = page.params.uuid;
		if (!uuid) return;
		try {
			detail = await cardApi.getCard({ cardUuid: uuid });
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	function toggleSlot(s: string) {
		if (slots.includes(s)) slots = slots.filter((x) => x !== s);
		else slots = [...slots, s].sort();
	}

	async function createToken() {
		if (!detail?.card) return;
		busy = true;
		error = '';
		try {
			const res = await cardApi.createEnrollmentToken({
				cardUuid: detail.card.cardUuid,
				slots,
				escrow9d,
				issueCvc,
				includeFacial,
				requireAttestation,
				ttlMinutes
			});
			tokenSecret = res.secret;
		} catch (e) {
			error = errMsg(e);
		} finally {
			busy = false;
		}
	}

	async function revokeCard() {
		if (!detail?.card || !confirm('Revoke this card and ALL its active certificates?')) return;
		try {
			await cardApi.revokeCard({ cardUuid: detail.card.cardUuid, reason: 1 });
			await load();
		} catch (e) {
			error = errMsg(e);
		}
	}

	const enrollCmd = $derived(
		tokenSecret ? `piv-pki enroll --server ${window.location.origin} --token ${tokenSecret}` : ''
	);
</script>

<div class="mx-auto max-w-5xl space-y-6">
	<a href="/cards" class="text-xs text-slate-400 hover:text-white">← Back to PIV Cards</a>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	{#if detail?.card && detail?.cardholder}
		{@const c = detail.card}
		{@const h = detail.cardholder}
		<div class="grid gap-6 lg:grid-cols-2">
			<!-- Visual PIV Badge Mockup -->
			<div class="relative overflow-hidden rounded-2xl border border-slate-700 bg-gradient-to-br from-slate-800 via-slate-900 to-sky-950 p-6 shadow-xl">
				<div class="flex items-start justify-between">
					<div>
						<div class="text-[10px] font-semibold uppercase tracking-[0.2em] text-sky-400">Personal Identity Verification</div>
						<div class="mt-0.5 text-lg font-semibold text-white">{h.orgAffiliation1 || 'piv-pki'}</div>
					</div>
					<span class="rounded-full px-2.5 py-0.5 text-xs font-medium {c.status === 'active' ? 'bg-emerald-500/20 text-emerald-300' : c.status === 'revoked' ? 'bg-rose-500/20 text-rose-300' : 'bg-amber-500/20 text-amber-300'}">{c.status}</span>
				</div>

				<div class="mt-5 flex items-center gap-5">
					{#if h.facialImage && h.facialImage.length > 0}
						<img src={bytesToDataUrl(h.facialImage, h.facialMime)} alt={h.name} class="h-24 w-20 rounded-lg border border-slate-600 object-cover" />
					{:else}
						<div class="flex h-24 w-20 items-center justify-center rounded-lg border border-dashed border-slate-600 bg-slate-900/80 text-xs text-slate-500">No Photo</div>
					{/if}
					<div class="space-y-1">
						<div class="text-xl font-bold text-white">{h.name}</div>
						{#if h.employeeAffiliation}<div class="text-xs text-sky-300">{h.employeeAffiliation}</div>{/if}
						{#if h.email}<div class="text-xs text-slate-400">{h.email}</div>{/if}
						<div class="pt-1 font-mono text-[10px] text-slate-400">UUID {c.cardUuid}</div>
					</div>
				</div>

				<div class="mt-5 flex items-center justify-between border-t border-slate-700/70 pt-3 text-xs text-slate-400">
					<div>Label: <span class="text-slate-200">{c.label || '—'}</span></div>
					<div>Expires: <span class="font-mono text-slate-200">{c.expiresAt.slice(0, 10)}</span></div>
				</div>
			</div>

			<!-- Enrollment Ticket Generator -->
			<div class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
				<div class="flex items-center justify-between">
					<h2 class="text-sm font-semibold text-white">Generate Enrollment Ticket</h2>
					{#if c.status !== 'revoked'}
						<button onclick={revokeCard} class="rounded border border-rose-800 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-900/30">Revoke Card</button>
					{/if}
				</div>
				<div class="flex flex-wrap gap-2">
					{#each ['9a', '9c', '9d', '9e'] as s}
						<button
							type="button"
							onclick={() => toggleSlot(s)}
							class="rounded-lg border px-3 py-1 font-mono text-xs uppercase {slots.includes(s) ? 'border-sky-500 bg-sky-500/20 text-sky-200' : 'border-slate-700 text-slate-400'}"
						>
							{s}
						</button>
					{/each}
				</div>
				<div class="grid grid-cols-2 gap-2 text-xs text-slate-300">
					<label class="flex items-center gap-2"><input type="checkbox" bind:checked={escrow9d} /> Escrow 9D key</label>
					<label class="flex items-center gap-2"><input type="checkbox" bind:checked={issueCvc} /> Issue SM CVC</label>
					<label class="flex items-center gap-2"><input type="checkbox" bind:checked={includeFacial} /> Include facial image</label>
					<label class="flex items-center gap-2"><input type="checkbox" bind:checked={requireAttestation} /> Require attestation</label>
					<label class="flex items-center gap-2">TTL (min): <input type="number" bind:value={ttlMinutes} min="1" max="1440" class="w-16 rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-white" /></label>
				</div>
				<button onclick={createToken} disabled={busy || slots.length === 0} class="w-full rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
					Create One-Time Token
				</button>

				{#if enrollCmd}
					<div class="space-y-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3">
						<div class="text-xs font-medium text-emerald-200">Run on the machine with the PIV card inserted:</div>
						<pre class="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-xs text-slate-100">{enrollCmd}</pre>
						<button onclick={() => { navigator.clipboard.writeText(enrollCmd); toast.success('Enrollment command copied.'); }} class="inline-flex items-center gap-1 text-xs text-emerald-300 underline"><Copy class="h-3 w-3" /> Copy command</button>
					</div>
				{/if}
			</div>
		</div>

		<!-- Certificates -->
		<section class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
			<div class="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">Certificates</div>
			<table class="w-full text-left text-sm">
				<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
					<tr>
						<th class="px-4 py-2.5">Slot</th>
						<th class="px-4 py-2.5">Serial</th>
						<th class="px-4 py-2.5">Subject</th>
						<th class="px-4 py-2.5">Status</th>
						<th class="px-4 py-2.5">Expires</th>
						<th class="px-4 py-2.5"></th>
					</tr>
				</thead>
				<tbody class="divide-y divide-slate-800/70">
					{#each detail.certificates as cert}
						<tr>
							<td class="px-4 py-2.5 font-mono text-xs uppercase text-sky-300">{cert.kind}</td>
							<td class="px-4 py-2.5 font-mono text-xs text-slate-400">{cert.serial.slice(0, 16)}…</td>
							<td class="px-4 py-2.5 text-xs text-slate-200">{cert.subject}</td>
							<td class="px-4 py-2.5 text-xs">{cert.revokedAt ? 'Revoked' : 'Valid'}</td>
							<td class="px-4 py-2.5 text-xs text-slate-400">{fmtDate(cert.notAfter)}</td>
							<td class="px-4 py-2.5 text-right">
								<button onclick={() => downloadBytes(cert.certPem, `${cert.kind}-${cert.serial.slice(0, 8)}.pem`, 'application/x-pem-file')} class="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-200 hover:bg-slate-800">PEM</button>
							</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="px-4 py-6 text-center text-slate-500">No certificates issued yet.</td></tr>
					{/each}
				</tbody>
			</table>
		</section>

		<!-- Escrowed Keys -->
		{#if detail.escrowedKeys.length > 0}
			<section class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
				<div class="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">Escrowed 9D Keys</div>
				<table class="w-full text-left text-sm">
					<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
						<tr>
							<th class="px-4 py-2.5">Key ID</th>
							<th class="px-4 py-2.5">Cert Serial</th>
							<th class="px-4 py-2.5">Algorithm</th>
							<th class="px-4 py-2.5">Created</th>
							<th class="px-4 py-2.5">Last Recovered</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-slate-800/70">
						{#each detail.escrowedKeys as k}
							<tr>
								<td class="px-4 py-2.5 font-mono text-xs text-sky-300">{k.id}</td>
								<td class="px-4 py-2.5 font-mono text-xs text-slate-400">{k.certSerial.slice(0, 16)}…</td>
								<td class="px-4 py-2.5 font-mono text-xs">{k.algorithm}</td>
								<td class="px-4 py-2.5 text-xs text-slate-400">{fmtDate(k.createdAt)}</td>
								<td class="px-4 py-2.5 text-xs text-slate-400">{fmtDate(k.recoveredAt)}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</section>
		{/if}
	{/if}
</div>
