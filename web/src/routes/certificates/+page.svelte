<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { certApi, errMsg, fmtDate, downloadBytes } from '$lib/api';
	import type { Certificate, LintCertificateResponse } from '$lib/gen/pivpki/v1/pki_pb';

	let certs = $state<Certificate[]>([]);
	let includeRevoked = $state(true);
	let error = $state('');
	let csrPem = $state('');
	let csrKind = $state('tls-server');
	let csrDays = $state(397);

	let p12CN = $state('');
	let p12Email = $state('');
	let p12Kind = $state('smime');
	let p12Days = $state(365);
	let p12Pass = $state('');

	let lintResult = $state<LintCertificateResponse | null>(null);
	let busy = $state(false);

	async function load() {
		try {
			const res = await certApi.listCertificates({ includeRevoked });
			certs = res.certificates;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function revoke(serial: string) {
		if (!confirm(`Revoke certificate ${serial}?`)) return;
		try {
			await certApi.revokeCertificate({ serial, reason: 1 });
			await load();
		} catch (e) {
			error = errMsg(e);
		}
	}

	async function lintCert(serial: string) {
		error = '';
		try {
			lintResult = await certApi.lintCertificate({ serial });
		} catch (e) {
			error = errMsg(e);
		}
	}

	async function issueCSR(e: Event) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			const res = await certApi.issueCSR({ csrPem, kind: csrKind, validityDays: csrDays });
			csrPem = '';
			downloadBytes(res.certPem, `${res.serial.slice(0, 12)}.pem`, 'application/x-pem-file');
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function issuePKCS12(e: Event) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			const res = await certApi.issuePKCS12({
				commonName: p12CN.trim(),
				email: p12Email.trim(),
				kind: p12Kind,
				validityDays: p12Days,
				passphrase: p12Pass
			});
			downloadBytes(res.p12Der, res.filename, 'application/x-pkcs12');
			p12CN = '';
			p12Email = '';
			p12Pass = '';
			toast.success(`Issued and downloaded ${res.filename}.`);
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
			<h1 class="text-2xl font-semibold text-white">Certificates</h1>
			<p class="text-sm text-slate-400">All issued CA, PIV slot, TLS, S/MIME, Code Signing, VPN, and Kubernetes certificates.</p>
		</div>
		<label class="flex items-center gap-2 text-sm text-slate-300">
			<input type="checkbox" bind:checked={includeRevoked} onchange={load} />
			Show revoked
		</label>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	{#if lintResult}
		<div class="space-y-2 rounded-xl border border-slate-700 bg-slate-900/80 p-4 text-xs">
			<div class="flex items-center justify-between">
				<span class="font-semibold text-white">
					zlint Report for <code class="text-sky-300">{lintResult.serial.slice(0, 16)}…</code>
					— {lintResult.errorCount} error(s), {lintResult.warnCount} warning(s)
				</span>
				<button onclick={() => (lintResult = null)} class="text-slate-400 hover:text-white">Dismiss</button>
			</div>
			{#if lintResult.findings.length === 0}
				<div class="text-emerald-300">No RFC 5280 errors or warnings found.</div>
			{:else}
				<ul class="max-h-40 space-y-1 overflow-y-auto font-mono">
					{#each lintResult.findings as f}
						<li class={f.status === 'warn' ? 'text-amber-300' : 'text-rose-300'}>
							[{f.status}] {f.name}{f.detail ? `: ${f.detail}` : ''}
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}

	<div class="grid gap-4 lg:grid-cols-2">
		<form onsubmit={issueCSR} class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
			<div class="text-sm font-semibold text-white">Sign CSR</div>
			<div class="grid items-end gap-3 sm:grid-cols-3">
				<label class="flex flex-col gap-1">
					<span class="text-xs text-slate-400">Template</span>
					<select bind:value={csrKind} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
						<option value="tls-server">TLS Server</option>
						<option value="tls-client">TLS Client</option>
						<option value="smime">S/MIME</option>
						<option value="code-signing">Code Signing</option>
						<option value="vpn-client">VPN Client</option>
						<option value="k8s-node">Kubernetes Node</option>
					</select>
				</label>
				<label class="flex flex-col gap-1">
					<span class="text-xs text-slate-400">Validity (days)</span>
					<input type="number" bind:value={csrDays} min="1" max="3650" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
				<button type="submit" disabled={busy || !csrPem.trim()} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">Sign &amp; Download</button>
			</div>
			<textarea bind:value={csrPem} rows="3" placeholder="-----BEGIN CERTIFICATE REQUEST-----" class="w-full rounded-lg border border-slate-700 bg-slate-950 p-2 font-mono text-xs text-white"></textarea>
		</form>

		<form onsubmit={issuePKCS12} class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
			<div class="text-sm font-semibold text-white">Issue PKCS#12 (.p12) for Phones / Mail</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="flex flex-col gap-1">
					<span class="text-xs text-slate-400">Common Name</span>
					<input bind:value={p12CN} required placeholder="Alice iPhone" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
				<label class="flex flex-col gap-1">
					<span class="text-xs text-slate-400">Email (optional)</span>
					<input bind:value={p12Email} type="email" placeholder="alice@example.com" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
				<label class="flex flex-col gap-1">
					<span class="text-xs text-slate-400">Template</span>
					<select bind:value={p12Kind} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
						<option value="smime">S/MIME</option>
						<option value="tls-client">TLS Client</option>
						<option value="vpn-client">VPN Client</option>
						<option value="code-signing">Code Signing</option>
					</select>
				</label>
				<label class="flex flex-col gap-1">
					<span class="text-xs text-slate-400">Export Passphrase (≥8 chars)</span>
					<input bind:value={p12Pass} type="password" required minlength="8" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
			</div>
			<button type="submit" disabled={busy || !p12CN.trim() || p12Pass.length < 8} class="rounded-lg bg-emerald-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50">
				Issue &amp; Download .p12
			</button>
		</form>
	</div>

	<div class="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
		<table class="w-full text-left text-sm">
			<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
				<tr>
					<th class="px-4 py-3">Kind</th>
					<th class="px-4 py-3">Subject</th>
					<th class="px-4 py-3">Issuer</th>
					<th class="px-4 py-3">Serial</th>
					<th class="px-4 py-3">Status</th>
					<th class="px-4 py-3">Expires</th>
					<th class="px-4 py-3">Actions</th>
				</tr>
			</thead>
			<tbody class="divide-y divide-slate-800/70">
				{#each certs as c}
					<tr class="hover:bg-slate-800/30">
						<td class="px-4 py-2.5 font-mono text-xs text-sky-300">{c.kind}</td>
						<td class="px-4 py-2.5 text-white">{c.subject}</td>
						<td class="px-4 py-2.5 text-slate-400">{c.issuer}</td>
						<td class="px-4 py-2.5 font-mono text-xs text-slate-400">{c.serial.slice(0, 14)}…</td>
						<td class="px-4 py-2.5">
							{#if c.revokedAt}
								<span class="rounded-full bg-rose-500/20 px-2 py-0.5 text-xs text-rose-300">revoked</span>
							{:else}
								<span class="rounded-full bg-emerald-500/20 px-2 py-0.5 text-xs text-emerald-300">valid</span>
							{/if}
						</td>
						<td class="px-4 py-2.5 text-xs text-slate-400">{fmtDate(c.notAfter)}</td>
						<td class="px-4 py-2.5 space-x-2 whitespace-nowrap">
							<button onclick={() => downloadBytes(c.certPem, `${c.serial.slice(0, 12)}.pem`, 'application/x-pem-file')} class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800">PEM</button>
							<button onclick={() => lintCert(c.serial)} class="rounded border border-slate-700 px-2 py-1 text-xs text-sky-300 hover:bg-slate-800">Lint</button>
							{#if !c.revokedAt}
								<button onclick={() => revoke(c.serial)} class="rounded border border-rose-500/40 px-2 py-1 text-xs text-rose-300 hover:bg-rose-500/10">Revoke</button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</div>
