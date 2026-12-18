<script lang="ts">
	import '../app.css';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { authApi, errMsg } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';

	let { children } = $props();

	let password = $state('');
	let confirm = $state('');
	let passphrase = $state('');
	let error = $state('');
	let busy = $state(false);

	onMount(() => {
		authStore.refresh();
	});

	const nav = [
		{ href: '/', label: 'Dashboard' },
		{ href: '/cas', label: 'Authorities' },
		{ href: '/cardholders', label: 'Cardholders' },
		{ href: '/cards', label: 'PIV Cards' },
		{ href: '/certificates', label: 'Certificates' },
		{ href: '/audit', label: 'Audit Log' },
		{ href: '/settings', label: 'Settings & Tokens' }
	];

	async function handleSetup(e: Event) {
		e.preventDefault();
		error = '';
		if (password.length < 8) {
			error = 'Password must be at least 8 characters.';
			return;
		}
		if (password !== confirm) {
			error = 'Passwords do not match.';
			return;
		}
		busy = true;
		try {
			await authApi.setup({ password });
			await authApi.login({ password });
			password = '';
			confirm = '';
			await authStore.refresh();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function handleLogin(e: Event) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			await authApi.login({ password });
			password = '';
			await authStore.refresh();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function handleUnlock(e: Event) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			await authApi.unlock({ passphrase });
			passphrase = '';
			await authStore.refresh();
		} catch (err) {
			error = errMsg(err);
		} finally {
			busy = false;
		}
	}

	async function handleLogout() {
		await authApi.logout({});
		await authStore.refresh();
	}
</script>

{#if authStore.state.loading}
	<div class="flex min-h-screen items-center justify-center text-slate-400">Loading piv-pki…</div>
{:else if !authStore.state.adminConfigured}
	<div class="flex min-h-screen items-center justify-center p-4">
		<form onsubmit={handleSetup} class="w-full max-w-md space-y-5 rounded-2xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-white">piv-pki setup</h1>
				<p class="mt-1 text-sm text-slate-400">Create the initial administrator password for this CA server.</p>
			</div>
			{#if error}
				<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">{error}</div>
			{/if}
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
{:else if !authStore.state.authenticated}
	<div class="flex min-h-screen items-center justify-center p-4">
		<form onsubmit={handleLogin} class="w-full max-w-md space-y-5 rounded-2xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
			<div>
				<h1 class="text-2xl font-semibold tracking-tight text-white">piv-pki</h1>
				<p class="mt-1 text-sm text-slate-400">Sign in to manage your PIV Certification Authority.</p>
			</div>
			{#if error}
				<div class="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">{error}</div>
			{/if}
			<label class="block space-y-1.5">
				<span class="text-xs font-medium uppercase tracking-wider text-slate-400">Password</span>
				<input type="password" bind:value={password} required class="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none" />
			</label>
			<button type="submit" disabled={busy} class="w-full rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50">
				{busy ? 'Signing in…' : 'Sign In'}
			</button>
		</form>
	</div>
{:else}
	<div class="flex min-h-screen">
		<aside class="flex w-64 shrink-0 flex-col border-r border-slate-800/80 bg-slate-900/60 p-4">
			<div class="px-2 py-3">
				<div class="flex items-center gap-2">
					<span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-sky-600 font-mono text-sm font-bold text-white">PKI</span>
					<div>
						<div class="text-sm font-semibold text-white">piv-pki</div>
						<div class="text-xs text-slate-400">FIPS 201-3 CA</div>
					</div>
				</div>
				<div class="mt-3 flex items-center gap-2 text-xs">
					{#if !authStore.state.pkiInitialized}
						<span class="rounded-full bg-amber-500/15 px-2.5 py-0.5 text-amber-300">Uninitialized</span>
					{:else if authStore.state.pkiUnlocked}
						<span class="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-emerald-300">Keys Unlocked</span>
					{:else}
						<span class="rounded-full bg-rose-500/15 px-2.5 py-0.5 text-rose-300">Keys Locked</span>
					{/if}
				</div>
			</div>

			<nav class="mt-4 flex-1 space-y-1">
				{#each nav as item}
					{@const active = page.url.pathname === item.href || (item.href !== '/' && page.url.pathname.startsWith(item.href))}
					<a
						href={item.href}
						class="block rounded-lg px-3 py-2 text-sm font-medium transition-colors {active
							? 'bg-sky-500/15 text-sky-300'
							: 'text-slate-300 hover:bg-slate-800/70 hover:text-white'}"
					>
						{item.label}
					</a>
				{/each}
			</nav>

			<div class="border-t border-slate-800 pt-3">
				<div class="truncate px-2 text-xs text-slate-400">{authStore.state.subject}</div>
				<button onclick={handleLogout} class="mt-2 w-full rounded-lg border border-slate-700 px-3 py-1.5 text-left text-xs text-slate-300 hover:bg-slate-800">
					Sign out
				</button>
			</div>
		</aside>

		<main class="flex-1 overflow-auto p-6 lg:p-8">
			{#if authStore.state.pkiInitialized && !authStore.state.pkiUnlocked}
				<form onsubmit={handleUnlock} class="mb-6 flex flex-wrap items-end gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
					<div class="min-w-60 flex-1">
						<div class="text-sm font-medium text-amber-200">CA private keys are locked</div>
						<div class="text-xs text-amber-200/80">Enter the CA passphrase to enable signing, OCSP responses, and CRL generation.</div>
					</div>
					<input type="password" bind:value={passphrase} placeholder="CA passphrase" required class="w-60 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white focus:border-sky-500 focus:outline-none" />
					<button type="submit" disabled={busy} class="rounded-lg bg-amber-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-amber-500 disabled:opacity-50">
						Unlock
					</button>
					{#if error}
						<div class="w-full text-xs text-rose-300">{error}</div>
					{/if}
				</form>
			{/if}

			{@render children()}
		</main>
	</div>
{/if}
