<script lang="ts">
	import { toast } from 'svelte-sonner';
	import { errMsg, fmtDate } from '$lib/api';
	import { registerPasskey, deletePasskey, type PasskeyInfo } from '$lib/webauthn';

	let { passkeys, onChange }: { passkeys: PasskeyInfo[]; onChange: () => Promise<void> } = $props();

	let passkeyName = $state('');
	let registering = $state(false);

	async function addPasskey(e: Event) {
		e.preventDefault();
		registering = true;
		try {
			await registerPasskey(passkeyName || 'Security Key');
			passkeyName = '';
			toast.success('Passkey registered.');
			await onChange();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			registering = false;
		}
	}

	async function removePasskey(id: string) {
		if (!confirm('Remove this passkey?')) return;
		try {
			await deletePasskey(id);
			toast.success('Passkey removed.');
			await onChange();
		} catch (err) {
			toast.error(errMsg(err));
		}
	}
</script>

<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5">
	<div>
		<h2 class="text-sm font-semibold text-white">Passkeys &amp; FIDO2 Security Keys</h2>
		<p class="text-xs text-slate-400">Register a hardware security key or platform passkey for passwordless Web UI sign-in.</p>
	</div>
	<form onsubmit={addPasskey} class="flex flex-wrap items-end gap-3">
		<label class="flex flex-col gap-1">
			<span class="text-xs text-slate-400">Key label</span>
			<input bind:value={passkeyName} required placeholder="FIDO2 Security Key" class="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white" />
		</label>
		<button type="submit" disabled={registering} class="rounded-lg bg-sky-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
			{registering ? 'Touch security key…' : 'Register Passkey'}
		</button>
	</form>
	{#if passkeys.length > 0}
		<div class="overflow-x-auto">
			<table class="w-full text-left text-xs">
				<thead class="border-b border-slate-800 text-slate-400">
					<tr>
						<th class="py-2 pr-3">Name</th>
						<th class="py-2 pr-3">Created</th>
						<th class="py-2 pr-3">Last used</th>
						<th class="py-2"></th>
					</tr>
				</thead>
				<tbody class="divide-y divide-slate-800/60">
					{#each passkeys as pk}
						<tr>
							<td class="py-2 pr-3 font-medium text-white">{pk.name}</td>
							<td class="py-2 pr-3 text-slate-400">{fmtDate(pk.created_at)}</td>
							<td class="py-2 pr-3 text-slate-400">{fmtDate(pk.last_used_at)}</td>
							<td class="py-2 text-right">
								<button onclick={() => removePasskey(pk.id)} class="rounded border border-rose-500/40 px-2 py-0.5 text-rose-300 hover:bg-rose-500/15">Remove</button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{:else}
		<p class="text-xs text-slate-500">No passkeys registered yet.</p>
	{/if}
</section>
