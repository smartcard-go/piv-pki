<script lang="ts">
	import { onMount } from 'svelte';
	import { pkiApi, errMsg, fmtDate, downloadBytes } from '$lib/api';
	import type { Authority, CRLInfo } from '$lib/gen/pivpki/v1/pki_pb';

	let authorities = $state<Authority[]>([]);
	let crls = $state<CRLInfo[]>([]);
	let error = $state('');
	let notice = $state('');
	let busy = $state(false);

	let newName = $state('');
	let makeDefault = $state(false);

	async function load() {
		try {
			const [a, c] = await Promise.all([pkiApi.listAuthorities({}), pkiApi.listCRLs({})]);
			authorities = a.authorities;
			crls = c.crls;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function regenCRLs() {
		busy = true;
		error = '';
		notice = '';
		try {
			await pkiApi.regenerateCRLs({});
			notice = 'CRLs regenerated.';
			await load();
		} catch (e) {
			error = errMsg(e);
		} finally {
			busy = false;
		}
	}

	async function rotateOCSP(issuerName: string) {
		busy = true;
		error = '';
		try {
			await pkiApi.rotateOCSPResponder({ issuerName });
			notice = `Rotated OCSP responder for ${issuerName}.`;
			await load();
		} catch (e) {
			error = errMsg(e);
		} finally {
			busy = false;
		}
	}

	async function download(caName: string, format: string) {
		try {
			const res = await pkiApi.exportBundle({ caName, format });
			downloadBytes(res.data, res.filename, res.contentType);
		} catch (e) {
			error = errMsg(e);
		}
	}

	async function createIssuing(e: Event) {
		e.preventDefault();
		if (!newName.trim()) return;
		busy = true;
		error = '';
		try {
			await pkiApi.createIssuingCA({ name: newName.trim(), rootName: 'root', makeDefault });
			newName = '';
			makeDefault = false;
			notice = 'Created issuing CA.';
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}
</script>

<div class="mx-auto max-w-6xl space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-2xl font-semibold text-white">Certification Authorities</h1>
			<p class="text-sm text-slate-400">Root, Issuing, Content Signing, delegated OCSP responders, and CRLs.</p>
		</div>
		<button onclick={regenCRLs} disabled={busy} class="rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
			Regenerate CRLs
		</button>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}
	{#if notice}<div class="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-200">{notice}</div>{/if}

	<div class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
		<table class="w-full text-left text-sm">
			<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
				<tr>
					<th class="px-4 py-3">Name</th>
					<th class="px-4 py-3">Role</th>
					<th class="px-4 py-3">Issuer</th>
					<th class="px-4 py-3">Algorithm</th>
					<th class="px-4 py-3">Expires</th>
					<th class="px-4 py-3">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-800/70">
				{#each authorities as a}
					<tr class="hover:bg-slate-800/30">
						<td class="px-4 py-3 font-medium text-white">
							{a.name}
							{#if a.isOffline}<span class="ml-1.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-300">OFFLINE</span>{/if}
						</td>
						<td class="px-4 py-3 font-mono text-xs text-sky-300">{a.role}</td>
						<td class="px-4 py-3 text-slate-300">{a.issuer}</td>
						<td class="px-4 py-3 font-mono text-xs text-slate-400">{a.algorithm}</td>
						<td class="px-4 py-3 text-xs text-slate-400">{fmtDate(a.notAfter)}</td>
						<td class="px-4 py-3 space-x-2 whitespace-nowrap">
							<button onclick={() => download(a.name, 'pem')} class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800">PEM</button>
							<button onclick={() => download(a.name, 'p7c')} class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800">P7C</button>
							{#if a.role === 'issuing'}
								<button onclick={() => rotateOCSP(a.name)} disabled={busy} class="rounded border border-sky-700 px-2 py-1 text-xs text-sky-300 hover:bg-sky-900/40">Rotate OCSP</button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>

	<form onsubmit={createIssuing} class="flex flex-wrap items-end gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
		<label class="space-y-1">
			<span class="text-xs text-slate-400">New Issuing CA Name</span>
			<input bind:value={newName} placeholder="issuing-2" required class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		</label>
		<label class="flex items-center gap-2 pb-1.5 text-sm text-slate-300">
			<input type="checkbox" bind:checked={makeDefault} class="rounded border-slate-600" />
			Make default
		</label>
		<button type="submit" disabled={busy} class="rounded-lg border border-slate-700 bg-slate-800 px-4 py-1.5 text-sm text-white hover:bg-slate-700">Create</button>
	</form>

	<section class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
		<div class="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">Published CRLs</div>
		<table class="w-full text-left text-sm">
			<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
				<tr>
					<th class="px-4 py-2.5">Issuer</th>
					<th class="px-4 py-2.5">Type</th>
					<th class="px-4 py-2.5">Number</th>
					<th class="px-4 py-2.5">This Update</th>
					<th class="px-4 py-2.5">Next Update</th>
					<th class="px-4 py-2.5">Size</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-800/70">
				{#each crls as c}
					<tr>
						<td class="px-4 py-2.5 text-white">{c.issuer}</td>
						<td class="px-4 py-2.5 text-xs">{c.isDelta ? 'Delta' : 'Full'}</td>
						<td class="px-4 py-2.5 font-mono text-xs">{c.crlNumber}</td>
						<td class="px-4 py-2.5 text-xs text-slate-400">{fmtDate(c.thisUpdate)}</td>
						<td class="px-4 py-2.5 text-xs text-slate-400">{fmtDate(c.nextUpdate)}</td>
						<td class="px-4 py-2.5 font-mono text-xs text-slate-400">{c.sizeBytes} B</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="px-4 py-6 text-center text-slate-500">No CRLs generated yet.</td></tr>
				{/each}
			</tbody>
		</table>
	</section>
</div>
