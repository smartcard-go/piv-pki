<script lang="ts">
	import { onMount } from 'svelte';
	import { sshApi, errMsg, fmtDate } from '$lib/api';
	import type { SSHAuthority, SSHCertificate } from '$lib/gen/pivpki/v1/pki_pb';

	let authorities = $state<SSHAuthority[]>([]);
	let certs = $state<SSHCertificate[]>([]);
	let initRole = $state('user');
	let initAlg = $state('ed25519');
	let signType = $state('user');
	let signPub = $state('');
	let signPrincipals = $state('');
	let signKeyId = $state('');
	let signTtlHours = $state(12);
	let signedCert = $state('');
	let error = $state('');
	let busy = $state(false);

	async function load() {
		try {
			const [a, c] = await Promise.all([
				sshApi.listSSHAuthorities({}),
				sshApi.listSSHCertificates({ includeRevoked: true })
			]);
			authorities = a.authorities;
			certs = c.certificates;
		} catch (e) {
			error = errMsg(e);
		}
	}

	onMount(load);

	async function initCA(e: Event) {
		e.preventDefault();
		busy = true;
		error = '';
		try {
			await sshApi.initSSHCA({ role: initRole, algorithm: initAlg });
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function signKey(e: Event) {
		e.preventDefault();
		busy = true;
		error = '';
		signedCert = '';
		try {
			const principals = signPrincipals
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean);
			const res = await sshApi.signSSHKey({
				certType: signType,
				publicKey: signPub,
				keyId: signKeyId,
				principals,
				ttlSeconds: BigInt(Math.max(1, signTtlHours) * 3600)
			});
			signedCert = res.certAuthorized;
			signPub = '';
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function revoke(serial: bigint) {
		if (!confirm(`Revoke SSH certificate #${serial}?`)) return;
		try {
			await sshApi.revokeSSHCertificate({ serial });
			await load();
		} catch (e) {
			error = errMsg(e);
		}
	}
</script>

<div class="mx-auto max-w-5xl space-y-6">
	<div>
		<h1 class="text-2xl font-semibold text-white">SSH Certificate Authority</h1>
		<p class="text-sm text-slate-400">Issue short-lived OpenSSH user &amp; host certificates (including PIV 9A keys and OpenSSH 10.6+ post-quantum <code class="rounded bg-slate-900 px-1">mldsa44-ed25519</code>).</p>
	</div>

	{#if error}<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">{error}</div>{/if}

	<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<h2 class="text-sm font-semibold text-white">SSH CAs</h2>
		<form onsubmit={initCA} class="flex flex-wrap items-end gap-3">
			<label class="space-y-1">
				<span class="text-xs text-slate-400">Role</span>
				<select bind:value={initRole} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
					<option value="user">User CA (TrustedUserCAKeys)</option>
					<option value="host">Host CA (@cert-authority)</option>
				</select>
			</label>
			<label class="space-y-1">
				<span class="text-xs text-slate-400">Algorithm</span>
				<select bind:value={initAlg} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
					<option value="ed25519">Ed25519 (default)</option>
					<option value="p384">ECDSA P-384</option>
					<option value="mldsa44-ed25519">ML-DSA-44 + Ed25519 (OpenSSH 10.6+ PQC)</option>
				</select>
			</label>
			<button type="submit" disabled={busy} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">Initialize SSH CA</button>
		</form>

		{#if authorities.length > 0}
			<div class="space-y-3">
				{#each authorities as a}
					<div class="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
						<div class="flex items-center justify-between text-xs">
							<span class="font-semibold uppercase text-sky-300">{a.role} CA</span>
							<span class="font-mono text-slate-400">{a.algorithm}</span>
						</div>
						<pre class="mt-2 overflow-x-auto font-mono text-xs text-slate-200">{a.role === 'host' ? `@cert-authority * ${a.publicKey}` : a.publicKey}</pre>
					</div>
				{/each}
			</div>
		{/if}
	</section>

	<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<h2 class="text-sm font-semibold text-white">Sign SSH Public Key</h2>
		<form onsubmit={signKey} class="space-y-3">
			<div class="flex flex-wrap gap-3">
				<label class="space-y-1">
					<span class="text-xs text-slate-400">Type</span>
					<select bind:value={signType} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
						<option value="user">User</option>
						<option value="host">Host</option>
					</select>
				</label>
				<label class="flex-1 space-y-1">
					<span class="text-xs text-slate-400">Principals (comma-separated)</span>
					<input bind:value={signPrincipals} required placeholder="christopher,root" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
				<label class="space-y-1">
					<span class="text-xs text-slate-400">Key ID (optional)</span>
					<input bind:value={signKeyId} placeholder="laptop-piv" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
				<label class="space-y-1">
					<span class="text-xs text-slate-400">TTL (hours)</span>
					<input type="number" bind:value={signTtlHours} min="1" class="w-24 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
				</label>
			</div>
			<textarea
				bind:value={signPub}
				rows="3"
				required
				placeholder="ssh-ed25519 AAAAC3... user@host"
				class="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100"
			></textarea>
			<button type="submit" disabled={busy} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">Sign SSH Certificate</button>
		</form>

		{#if signedCert}
			<div class="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3">
				<div class="text-xs font-medium text-emerald-200">Signed OpenSSH certificate (save as <code class="rounded bg-slate-950 px-1">id-cert.pub</code>):</div>
				<pre class="mt-1 overflow-x-auto rounded bg-slate-950 p-2 font-mono text-xs text-white">{signedCert}</pre>
			</div>
		{/if}
	</section>

	<section class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
		<h2 class="text-sm font-semibold text-white">Issued SSH Certificates</h2>
		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<thead class="border-b border-slate-800 text-xs uppercase text-slate-400">
					<tr>
						<th class="py-2 pr-4">Serial</th>
						<th class="py-2 pr-4">Type</th>
						<th class="py-2 pr-4">Key ID</th>
						<th class="py-2 pr-4">Principals</th>
						<th class="py-2 pr-4">Expires</th>
						<th class="py-2 pr-4">Status</th>
						<th class="py-2"></th>
					</tr>
				</thead>
				<tbody class="divide-y divide-slate-800/70">
					{#each certs as c}
						<tr>
							<td class="py-2 pr-4 font-mono text-xs text-slate-300">{c.serial}</td>
							<td class="py-2 pr-4 font-mono text-xs text-sky-300">{c.certType}</td>
							<td class="py-2 pr-4 text-white">{c.keyId}</td>
							<td class="py-2 pr-4 font-mono text-xs text-slate-300">{c.principals.join(', ')}</td>
							<td class="py-2 pr-4 text-xs text-slate-400">{fmtDate(c.validBefore)}</td>
							<td class="py-2 pr-4 text-xs">{c.revokedAt ? 'Revoked' : 'Active'}</td>
							<td class="py-2 text-right">
								{#if !c.revokedAt}
									<button onclick={() => revoke(c.serial)} class="rounded border border-rose-800 px-2 py-0.5 text-xs text-rose-300">Revoke</button>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
</div>
