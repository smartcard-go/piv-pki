<script lang="ts">
	import { onMount } from 'svelte';
	import { cardApi, cardholderApi, errMsg, fmtDate } from '$lib/api';
	import type { Card, Cardholder } from '$lib/gen/pivpki/v1/pki_pb';

	let cards = $state<Card[]>([]);
	let holders = $state<Cardholder[]>([]);
	let cardholderId = $state('');
	let label = $state('');
	let maxObjectSize = $state(0);
	let error = $state('');
	let busy = $state(false);

	async function load() {
		try {
			const [c, h] = await Promise.all([cardApi.listCards({}), cardholderApi.listCardholders({})]);
			cards = c.cards;
			holders = h.cardholders;
			if (!cardholderId && holders.length > 0) cardholderId = holders[0].id;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function create(e: Event) {
		e.preventDefault();
		if (!cardholderId) return;
		busy = true;
		error = '';
		try {
			await cardApi.createCard({ cardholderId, label, maxObjectSize });
			label = '';
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	function badgeClass(status: string) {
		switch (status) {
			case 'active':
				return 'bg-emerald-500/15 text-emerald-300';
			case 'revoked':
				return 'bg-rose-500/15 text-rose-300';
			default:
				return 'bg-amber-500/15 text-amber-300';
		}
	}
</script>

<div class="mx-auto max-w-6xl space-y-6">
	<div>
		<h1 class="text-2xl font-semibold text-white">PIV Cards</h1>
		<p class="text-sm text-slate-400">Allocate cards, generate one-time enrollment tickets for <code class="rounded bg-slate-900 px-1">piv-pki enroll</code>, and manage lifecycle.</p>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	<form onsubmit={create} class="grid items-end gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-4">
		<label class="flex flex-col gap-1">
			<span class="text-xs text-slate-400">Cardholder</span>
			<select bind:value={cardholderId} required class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
				<option value="" disabled>Select cardholder…</option>
				{#each holders as h}
					<option value={h.id}>{h.name}</option>
				{/each}
			</select>
		</label>
		<label class="flex flex-col gap-1">
			<span class="text-xs text-slate-400">Label</span>
			<input bind:value={label} placeholder="Primary Key" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		</label>
		<label class="flex flex-col gap-1">
			<span class="text-xs text-slate-400">Max Object Bytes (0 = default)</span>
			<input type="number" bind:value={maxObjectSize} min="0" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		</label>
		<button type="submit" disabled={busy || !cardholderId} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">Allocate Card</button>
	</form>

	<div class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
		<table class="w-full text-left text-sm">
			<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
				<tr>
					<th class="px-4 py-3">Cardholder</th>
					<th class="px-4 py-3">Label</th>
					<th class="px-4 py-3">Status</th>
					<th class="px-4 py-3">Card UUID</th>
					<th class="px-4 py-3">Expires</th>
					<th class="px-4 py-3"></th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-800/70">
				{#each cards as c}
					<tr class="hover:bg-slate-800/30">
						<td class="px-4 py-3 font-medium text-white">{c.cardholderName}</td>
						<td class="px-4 py-3 text-slate-300">{c.label || '—'}</td>
						<td class="px-4 py-3"><span class="rounded-full px-2.5 py-0.5 text-xs font-medium {badgeClass(c.status)}">{c.status}</span></td>
						<td class="px-4 py-3 font-mono text-xs text-slate-400">{c.cardUuid}</td>
						<td class="px-4 py-3 text-xs text-slate-400">{fmtDate(c.expiresAt)}</td>
						<td class="px-4 py-3 text-right">
							<a href="/cards/{c.cardUuid}" class="rounded border border-slate-700 px-2.5 py-1 text-xs text-sky-300 hover:bg-slate-800">Inspect →</a>
						</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="px-4 py-6 text-center text-slate-500">No cards allocated yet.</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>
