<script lang="ts">
	import { toast } from 'svelte-sonner';
	import { KeyRound, ShieldCheck } from '@lucide/svelte';
	import { authApi, errMsg } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { loginWithPasskey } from '$lib/webauthn';

	let { nextUrl = '', onSuccess }: { nextUrl?: string; onSuccess: () => Promise<void> } = $props();

	let password = $state('');
	let confirm = $state('');
	let busy = $state(false);

	const oidcLoginHref = $derived(
		nextUrl ? `/auth/oidc/login?next=${encodeURIComponent(nextUrl)}` : '/auth/oidc/login'
	);

	async function handleSetup(e: Event) {
		e.preventDefault();
		if (password.length < 8) {
			toast.error('Password must be at least 8 characters.');
			return;
		}
		if (password !== confirm) {
			toast.error('Passwords do not match.');
			return;
		}
		busy = true;
		try {
			await authApi.setup({ password });
			await authApi.login({ password });
			password = '';
			confirm = '';
			toast.success('Administrator account created.');
			await onSuccess();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			busy = false;
		}
	}

	async function handleLogin(e: Event) {
		e.preventDefault();
		busy = true;
		try {
			await authApi.login({ password });
			password = '';
			toast.success('Signed in.');
			await onSuccess();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			busy = false;
		}
	}

	async function handlePasskeyLogin() {
		busy = true;
		try {
			await loginWithPasskey();
			toast.success('Signed in with passkey.');
			await onSuccess();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			busy = false;
		}
	}
</script>

{#if !authStore.state.adminConfigured}
	<div class="flex min-h-screen items-center justify-center p-4">
		<form onsubmit={handleSetup} class="w-full max-w-md space-y-5 rounded-2xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
			<div class="flex items-center gap-3">
				<span class="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-sky-600 text-white"><ShieldCheck class="h-5 w-5" /></span>
				<div>
					<h1 class="text-xl font-semibold tracking-tight text-white">piv-pki setup</h1>
					<p class="text-xs text-slate-400">Create the initial administrator password.</p>
				</div>
			</div>
			<label class="block space-y-1.5">
				<span class="text-xs font-medium uppercase tracking-wider text-slate-400">Admin password</span>
				<input type="password" bind:value={password} required minlength="8" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none" />
			</label>
			<label class="block space-y-1.5">
				<span class="text-xs font-medium uppercase tracking-wider text-slate-400">Confirm password</span>
				<input type="password" bind:value={confirm} required minlength="8" class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none" />
			</label>
			<button type="submit" disabled={busy} class="w-full rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
				{busy ? 'Creating…' : 'Create Admin Account'}
			</button>
		</form>
	</div>
{:else}
	<div class="flex min-h-screen items-center justify-center p-4">
		<form onsubmit={handleLogin} class="w-full max-w-md space-y-5 rounded-2xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
			<div class="flex items-center gap-3">
				<span class="inline-flex h-10 w-10 items-center justify-center rounded-xl bg-sky-600 text-white"><ShieldCheck class="h-5 w-5" /></span>
				<div>
					<h1 class="text-xl font-semibold tracking-tight text-white">piv-pki</h1>
					<p class="text-xs text-slate-400">Sign in to manage your PIV Certification Authority.</p>
				</div>
			</div>
			<label class="block space-y-1.5">
				<span class="text-xs font-medium uppercase tracking-wider text-slate-400">Password</span>
				<input type="password" bind:value={password} required class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none" />
			</label>
			<button type="submit" disabled={busy} class="w-full rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
				{busy ? 'Signing in…' : 'Sign In'}
			</button>
			{#if authStore.state.oidcEnabled || authStore.state.webauthnEnabled}
				<div class="relative flex items-center py-1">
					<div class="flex-grow border-t border-slate-800"></div>
					<span class="mx-3 shrink text-xs uppercase tracking-wider text-slate-500">or</span>
					<div class="flex-grow border-t border-slate-800"></div>
				</div>
				<div class="space-y-2.5">
					{#if authStore.state.oidcEnabled}
						<a
							href={oidcLoginHref}
							class="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:border-sky-500/60 hover:bg-slate-800"
						>
							Sign in with {authStore.state.oidcDisplayName || 'OpenID Connect'}
						</a>
					{/if}
					{#if authStore.state.webauthnEnabled}
						<button
							type="button"
							onclick={handlePasskeyLogin}
							disabled={busy}
							class="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:border-sky-500/60 hover:bg-slate-800 disabled:opacity-50"
						>
							<KeyRound class="h-4 w-4 text-sky-400" />
							Sign in with Passkey / FIDO2
						</button>
					{/if}
				</div>
			{/if}
		</form>
	</div>
{/if}
