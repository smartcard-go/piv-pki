<script lang="ts">
	import { onMount } from 'svelte';
	import { auditApi, errMsg, fmtDate } from '$lib/api';
	import type { AuditLog, VerifyAuditChainResponse } from '$lib/gen/pivpki/v1/pki_pb';

	let logs = $state<AuditLog[]>([]);
	let offset = $state(0);
	const limit = 50;
	let error = $state('');
	let verifying = $state(false);
	let chainResult = $state<VerifyAuditChainResponse | null>(null);

	async function load() {
		try {
			const res = await auditApi.listAuditLogs({ limit, offset });
			logs = res.logs;
		} catch (e) {
			error = errMsg(e);
		}
	}

	async function verifyChain() {
		verifying = true;
		error = '';
		try {
			chainResult = await auditApi.verifyAuditChain({});
		} catch (e) {
			error = errMsg(e);
		} finally {
			verifying = false;
		}
	}

	onMount(load);

	function prev() {
		offset = Math.max(0, offset - limit);
		load();
	}
	function next() {
		offset += limit;
		load();
	}
</script>

<div class="mx-auto max-w-6xl space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-semibold text-white">Audit Log</h1>
			<p class="text-sm text-slate-400">Append-only, SHA-256 hash-chained record of CA initialization, issuance, enrollment, key recovery, and revocation.</p>
		</div>
		<button
			onclick={verifyChain}
			disabled={verifying}
			class="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3.5 py-2 text-xs font-medium text-sky-200 hover:bg-sky-500/20 disabled:opacity-50"
		>
			{verifying ? 'Verifying…' : 'Verify Integrity'}
		</button>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	{#if chainResult}
		<div
			class="rounded-lg border px-4 py-2.5 text-sm {chainResult.valid
				? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
				: 'border-rose-500/40 bg-rose-500/10 text-rose-200'}"
		>
			<span class="font-semibold">{chainResult.valid ? 'Chain Verified:' : 'Integrity Failure:'}</span>
			{chainResult.message}
			{#if !chainResult.valid && chainResult.brokenAtId}
				(broken at entry #{chainResult.brokenAtId})
			{/if}
		</div>
	{/if}

	<div class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
		<table class="w-full text-left text-sm">
			<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
				<tr>
					<th class="px-4 py-3">ID</th>
					<th class="px-4 py-3">Timestamp</th>
					<th class="px-4 py-3">Actor</th>
					<th class="px-4 py-3">Action</th>
					<th class="px-4 py-3">Target</th>
					<th class="px-4 py-3">Detail</th>
					<th class="px-4 py-3">Hash</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-800/70">
				{#each logs as l}
					<tr class="hover:bg-slate-800/30">
						<td class="px-4 py-2.5 font-mono text-xs text-slate-500">{l.id}</td>
						<td class="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400">{fmtDate(l.createdAt)}</td>
						<td class="px-4 py-2.5 font-mono text-xs text-slate-300">{l.actor}</td>
						<td class="px-4 py-2.5 font-mono text-xs text-sky-300">{l.action}</td>
						<td class="px-4 py-2.5 font-mono text-xs text-slate-400">{l.targetType}:{l.targetId}</td>
						<td class="px-4 py-2.5 text-xs text-slate-300">{l.detail}</td>
						<td class="px-4 py-2.5 font-mono text-xs text-slate-500" title={l.entryHash || 'legacy'}>
							{l.entryHash ? l.entryHash.slice(0, 12) : '—'}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>

	<div class="flex justify-end gap-2">
		<button onclick={prev} disabled={offset === 0} class="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 disabled:opacity-40">Previous</button>
		<button onclick={next} disabled={logs.length < limit} class="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 disabled:opacity-40">Next</button>
	</div>
</div>
