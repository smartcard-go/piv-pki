<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { pkiApi, errMsg, fmtDate, downloadBytes } from '$lib/api';
	import type { Authority, CRLInfo } from '$lib/gen/pivpki/v1/pki_pb';

	let authorities = $state<Authority[]>([]);
	let crls = $state<CRLInfo[]>([]);
	let defaultIssuingCa = $state('');
	let error = $state('');
	let notice = $state('');
	let busy = $state(false);

	let newName = $state('');
	let newAlg = $state('p384');
	let makeDefault = $state(false);

	let importName = $state('issuing');
	let importCertPem = $state('');

	let attestationRootsText = $state('');
	let attestationRootsCount = $state(0);

	const pendingIssuing = $derived(authorities.filter((a) => a.role === 'issuing' && !a.certPem));
	const trustSnippet = `sudo piv-pki --server https://<ca-host>:8443 --token <token> trust install\n# Or using the downloaded root.pem:\nsudo cp root.pem /etc/pki/ca-trust/source/anchors/piv-pki-root.crt && sudo update-ca-trust extract`;

	async function copyTrust() {
		try {
			await navigator.clipboard.writeText(trustSnippet);
			toast.success('Copied Fedora trust commands.');
		} catch {
			toast.error('Clipboard copy failed.');
		}
	}

	async function load() {
		try {
			const [a, c, cfg] = await Promise.all([
				pkiApi.listAuthorities({}),
				pkiApi.listCRLs({}),
				pkiApi.getConfig({})
			]);
			authorities = a.authorities;
			crls = c.crls;
			defaultIssuingCa = cfg.issuingCa;
			attestationRootsCount = cfg.attestationRootsPem.length;
			attestationRootsText = cfg.attestationRootsPem.join('\n');
			const firstPending = a.authorities.find((x) => x.role === 'issuing' && !x.certPem);
			if (firstPending) importName = firstPending.name;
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
			await pkiApi.createIssuingCA({ name: newName.trim(), rootName: 'root', algorithm: newAlg, makeDefault });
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

	async function importIssuing(e: Event) {
		e.preventDefault();
		if (!importCertPem.trim()) return;
		busy = true;
		error = '';
		notice = '';
		try {
			const res = await pkiApi.importIssuingCert({
				name: importName || 'issuing',
				certPem: importCertPem.trim()
			});
			importCertPem = '';
			const extra = res.authorities.map((x) => x.name).join(', ');
			notice = extra
				? `Imported certificate for ${res.issuing?.name} and bootstrapped ${extra}.`
				: `Imported certificate for ${res.issuing?.name}.`;
			await load();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function saveAttestationRoots(e: Event) {
		e.preventDefault();
		busy = true;
		error = '';
		notice = '';
		try {
			const trimmed = attestationRootsText.trim();
			const cfg = await pkiApi.setAttestationRoots({
				rootsPem: trimmed ? [trimmed] : []
			});
			attestationRootsCount = cfg.attestationRootsPem.length;
			attestationRootsText = cfg.attestationRootsPem.join('\n');
			notice =
				cfg.attestationRootsPem.length > 0
					? `Saved ${cfg.attestationRootsPem.length} trusted attestation root CA(s).`
					: 'Cleared trusted attestation roots.';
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

	{#if pendingIssuing.length > 0}
		<form onsubmit={importIssuing} class="space-y-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
			<div>
				<h2 class="text-sm font-semibold text-amber-200">Import Offline-Signed Issuing CA Certificate</h2>
				<p class="text-xs text-amber-100/80">
					Sign the Issuing CA CSR with your offline Root CA (<code class="rounded bg-slate-950/60 px-1">piv-pki root sign-csr</code>) and paste the resulting certificate PEM below to activate Content Signing, OCSP, and CRLs.
				</p>
			</div>
			<div class="flex flex-wrap gap-3">
				<select bind:value={importName} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
					{#each pendingIssuing as a}
						<option value={a.name}>{a.name}</option>
					{/each}
				</select>
			</div>
			<textarea
				bind:value={importCertPem}
				rows="5"
				required
				placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
				class="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100"
			></textarea>
			<button type="submit" disabled={busy || !importCertPem.trim()} class="rounded-lg bg-amber-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-amber-500 disabled:opacity-50">
				Import &amp; Activate Issuing CA
			</button>
		</form>
	{/if}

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
							{#if a.role === 'issuing' && a.name === defaultIssuingCa}<span class="ml-1.5 rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] text-emerald-300">DEFAULT</span>{/if}
							{#if a.isOffline}<span class="ml-1.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-300">OFFLINE</span>{/if}
							{#if !a.certPem}<span class="ml-1.5 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">PENDING CERT</span>{/if}
						</td>
						<td class="px-4 py-3 font-mono text-xs text-sky-300">{a.role}</td>
						<td class="px-4 py-3 text-slate-300">{a.issuer}</td>
						<td class="px-4 py-3 font-mono text-xs text-slate-400">{a.algorithm}</td>
						<td class="px-4 py-3 text-xs text-slate-400">{a.notAfter ? fmtDate(a.notAfter) : 'Pending'}</td>
						<td class="px-4 py-3 space-x-2 whitespace-nowrap">
							{#if a.certPem}
								<button onclick={() => download(a.name, 'pem')} class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800">PEM</button>
								<button onclick={() => download(a.name, 'p7c')} class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800">P7C</button>
								{#if a.role === 'root' || a.role === 'issuing'}
									<button onclick={() => download(a.name, 'mobileconfig')} class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-200 hover:bg-slate-800" title="Apple macOS/iOS Configuration Profile">Apple Profile</button>
								{/if}
								{#if a.role === 'issuing'}
									<button onclick={() => rotateOCSP(a.name)} disabled={busy} class="rounded border border-sky-700 px-2 py-1 text-xs text-sky-300 hover:bg-sky-900/40">Rotate OCSP</button>
								{/if}
							{:else if !a.isOffline}
								<button onclick={() => download(a.name, 'csr')} class="rounded border border-amber-700 px-2 py-1 text-xs text-amber-200 hover:bg-amber-900/40">Download CSR</button>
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
			<input bind:value={newName} placeholder="issuing-pqc" required class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		</label>
		<label class="space-y-1">
			<span class="text-xs text-slate-400">Algorithm</span>
			<select bind:value={newAlg} class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white">
				<option value="p384">ECC P-384 (default)</option>
				<option value="p256">ECC P-256</option>
				<option value="mldsa65">ML-DSA-65 (PQC / FIPS 204)</option>
				<option value="mldsa87">ML-DSA-87 (PQC / FIPS 204)</option>
				<option value="rsa3072">RSA-3072</option>
			</select>
		</label>
		<label class="flex items-center gap-2 pb-1.5 text-sm text-slate-300">
			<input type="checkbox" bind:checked={makeDefault} class="rounded border-slate-600" />
			Make default
		</label>
		<button type="submit" disabled={busy} class="rounded-lg border border-slate-700 bg-slate-800 px-4 py-1.5 text-sm text-white hover:bg-slate-700">Create</button>
	</form>

	<form onsubmit={saveAttestationRoots} class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
		<div class="flex items-center justify-between">
			<div>
				<h2 class="text-sm font-semibold text-white">Hardware Attestation Trust Anchors</h2>
				<p class="text-xs text-slate-400">
					Trusted hardware vendor attestation root CA PEM(s) verified during enrollment when attestation is supplied or required.
				</p>
			</div>
			<span class="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs text-slate-300">
				{attestationRootsCount} configured
			</span>
		</div>
		<textarea
			bind:value={attestationRootsText}
			rows="4"
			placeholder="Paste one or more -----BEGIN CERTIFICATE----- PEM blocks (leave blank to clear)..."
			class="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100"
		></textarea>
		<button type="submit" disabled={busy} class="rounded-lg border border-slate-700 bg-slate-800 px-4 py-1.5 text-sm text-white hover:bg-slate-700 disabled:opacity-50">
			Save Attestation Roots
		</button>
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

	<section class="space-y-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
		<div class="flex items-center justify-between gap-2">
			<h2 class="text-sm font-semibold text-white">Trust Root CA on Fedora / RHEL</h2>
			<button type="button" onclick={copyTrust} class="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-200 hover:bg-slate-800">Copy</button>
		</div>
		<p class="text-xs text-slate-400">Install the Root CA into the system trust store using the CLI or <code class="rounded bg-slate-950 px-1">update-ca-trust</code>:</p>
		<pre class="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-200">{trustSnippet}</pre>
	</section>
</div>
