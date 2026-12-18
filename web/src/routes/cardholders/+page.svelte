<script lang="ts">
	import { onMount } from 'svelte';
	import { cardholderApi, errMsg } from '$lib/api';
	import type { Cardholder } from '$lib/gen/pivpki/v1/pki_pb';

	let holders = $state<Cardholder[]>([]);
	let error = $state('');
	let name = $state('');
	let email = $state('');
	let upn = $state('');
	let affiliation = $state('');
	let busy = $state(false);

	async function load() {
		try {
			const res = await cardholderApi.listCardholders({});
			holders = res.cardholders;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function create(e: Event) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			await cardholderApi.createCardholder({
				name,
				email,
				upn,
				employeeAffiliation: affiliation
			});
			name = '';
			email = '';
			upn = '';
			affiliation = '';
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function uploadPhoto(id: string, e: Event) {
		const input = e.target as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;
		error = '';
		try {
			const buf = new Uint8Array(await file.arrayBuffer());
			await cardholderApi.setFacialImage({ cardholderId: id, data: buf, mime: file.type || 'image/jpeg' });
			await load();
		} catch (err) {
			error = errMsg(err);
		}
	}

	async function remove(id: string) {
		if (!confirm('Delete this cardholder and any associated cards?')) return;
		try {
			await cardholderApi.deleteCardholder({ id });
			await load();
		} catch (err) {
			error = errMsg(err);
		}
	}
</script>

<div class="mx-auto max-w-6xl space-y-6">
	<div>
		<h1 class="text-2xl font-semibold text-white">Cardholders</h1>
		<p class="text-sm text-slate-400">People who hold PIV cards, including optional portrait photos for CBEFF Facial Image encoding.</p>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	<form onsubmit={create} class="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-5">
		<input bind:value={name} required placeholder="Full name" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		<input bind:value={email} type="email" placeholder="Email" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		<input bind:value={upn} placeholder="UPN (user@domain)" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		<input bind:value={affiliation} placeholder="Affiliation" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		<button type="submit" disabled={busy} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">Add Cardholder</button>
	</form>

	<div class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
		<table class="w-full text-left text-sm">
			<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
				<tr>
					<th class="px-4 py-3">Name</th>
					<th class="px-4 py-3">Email</th>
					<th class="px-4 py-3">UPN</th>
					<th class="px-4 py-3">Portrait</th>
					<th class="px-4 py-3">UUID</th>
					<th class="px-4 py-3">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-800/70">
				{#each holders as h}
					<tr class="hover:bg-slate-800/30">
						<td class="px-4 py-3 font-medium text-white">{h.name}</td>
						<td class="px-4 py-3 text-slate-300">{h.email || '—'}</td>
						<td class="px-4 py-3 font-mono text-xs text-slate-400">{h.upn || '—'}</td>
						<td class="px-4 py-3 text-xs">
							{#if h.hasFacialImage}
								<span class="text-emerald-400">Stored</span>
							{:else}
								<span class="text-slate-500">None</span>
							{/if}
						</td>
						<td class="px-4 py-3 font-mono text-xs text-slate-500">{h.cardholderUuid.slice(0, 8)}…</td>
						<td class="px-4 py-3 space-x-2 whitespace-nowrap">
							<label class="cursor-pointer rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800">
								Photo
								<input type="file" accept="image/jpeg,image/png" class="hidden" onchange={(e) => uploadPhoto(h.id, e)} />
							</label>
							<button onclick={() => remove(h.id)} class="rounded border border-rose-800 px-2 py-1 text-xs text-rose-300 hover:bg-rose-900/30">Delete</button>
						</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="px-4 py-6 text-center text-slate-500">No cardholders yet.</td></tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>
