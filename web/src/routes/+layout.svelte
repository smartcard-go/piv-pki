<script lang="ts">
	import '../app.css';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { Toaster, toast } from 'svelte-sonner';
	import {
		LayoutDashboard,
		ShieldCheck,
		Users,
		CreditCard,
		FileBadge2,
		ScrollText,
		Settings,
		Terminal,
		Menu,
		X,
		Lock,
		Unlock,
		LogOut,
		KeyRound
	} from '@lucide/svelte';
	import { authApi, errMsg } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { loginWithPasskey } from '$lib/webauthn';
	import SelfServicePortal from '$lib/SelfServicePortal.svelte';

	let { children } = $props();

	let password = $state('');
	let confirm = $state('');
	let passphrase = $state('');
	let busy = $state(false);
	let mobileOpen = $state(false);
	let nextUrl = $state('');

	function safeNext(raw: string | null): string {
		if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '';
		return raw;
	}

	onMount(() => {
		nextUrl = safeNext(page.url.searchParams.get('next'));
		const oidcErr = page.url.searchParams.get('oidc_error');
		if (oidcErr) {
			toast.error(oidcErr);
			const clean = new URL(window.location.href);
			clean.searchParams.delete('oidc_error');
			window.history.replaceState({}, '', clean.pathname + clean.search);
		}
		authStore.refresh();
	});

	const nav = [
		{ href: '/', label: 'Dashboard', icon: LayoutDashboard },
		{ href: '/cas', label: 'Authorities', icon: ShieldCheck },
		{ href: '/cardholders', label: 'Cardholders', icon: Users },
		{ href: '/cards', label: 'PIV Cards', icon: CreditCard },
		{ href: '/certificates', label: 'Certificates', icon: FileBadge2 },
		{ href: '/ssh', label: 'SSH CA', icon: Terminal },
		{ href: '/audit', label: 'Audit Log', icon: ScrollText },
		{ href: '/settings', label: 'Settings & Tokens', icon: Settings }
	];

	function finishLoginRedirect(): boolean {
		if (nextUrl) {
			const target = nextUrl;
			nextUrl = '';
			window.location.href = target;
			return true;
		}
		return false;
	}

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
			if (!finishLoginRedirect()) await authStore.refresh();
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
			if (!finishLoginRedirect()) await authStore.refresh();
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
			if (!finishLoginRedirect()) await authStore.refresh();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			busy = false;
		}
	}

	async function handleUnlock(e: Event) {
		e.preventDefault();
		busy = true;
		try {
			await authApi.unlock({ passphrase });
			passphrase = '';
			toast.success('CA keys unlocked.');
			await authStore.refresh();
		} catch (err) {
			toast.error(errMsg(err));
		} finally {
			busy = false;
		}
	}

	async function handleLogout() {
		await authApi.logout({});
		toast('Signed out.');
		await authStore.refresh();
	}

	const oidcLoginHref = $derived(
		nextUrl ? `/auth/oidc/login?next=${encodeURIComponent(nextUrl)}` : '/auth/oidc/login'
	);
</script>

<Toaster theme="dark" position="top-right" richColors />

{#if authStore.state.loading}
	<div class="flex min-h-screen items-center justify-center text-slate-400">Loading piv-pki…</div>
{:else if !authStore.state.adminConfigured}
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
{:else if !authStore.state.authenticated}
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
{:else if authStore.state.role === 'cardholder'}
	<SelfServicePortal subject={authStore.state.subject} onLogout={handleLogout} />
{:else}
	<div class="flex min-h-screen flex-col md:flex-row">
		<header class="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/80 px-4 py-3 md:hidden">
			<div class="flex items-center gap-2.5">
				<span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-sky-600 text-white"><ShieldCheck class="h-4 w-4" /></span>
				<span class="text-sm font-semibold text-white">piv-pki</span>
			</div>
			<button
				type="button"
				onclick={() => (mobileOpen = !mobileOpen)}
				aria-label="Toggle navigation"
				class="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800"
			>
				{#if mobileOpen}<X class="h-5 w-5" />{:else}<Menu class="h-5 w-5" />{/if}
			</button>
		</header>

		{#if mobileOpen}
			<button
				type="button"
				aria-label="Close navigation"
				onclick={() => (mobileOpen = false)}
				class="fixed inset-0 z-30 bg-slate-950/70 md:hidden"
			></button>
		{/if}

		<aside
			class="fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 flex-col border-r border-slate-800/80 bg-slate-900 p-4 transition-transform md:static md:translate-x-0 md:bg-slate-900/60 {mobileOpen
				? 'translate-x-0'
				: '-translate-x-full'}"
		>
			<div class="px-2 py-3">
				<div class="flex items-center gap-2.5">
					<span class="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-sky-600 text-white"><ShieldCheck class="h-4 w-4" /></span>
					<div>
						<div class="text-sm font-semibold text-white">piv-pki</div>
						<div class="text-xs text-slate-400">FIPS 201-3 CA</div>
					</div>
				</div>
				<div class="mt-3 flex items-center gap-2 text-xs">
					{#if !authStore.state.pkiInitialized}
						<span class="rounded-full bg-amber-500/15 px-2.5 py-0.5 text-amber-300">Uninitialized</span>
					{:else if authStore.state.pkiUnlocked}
						<span class="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-emerald-300"><Unlock class="h-3 w-3" /> Unlocked</span>
					{:else}
						<span class="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2.5 py-0.5 text-rose-300"><Lock class="h-3 w-3" /> Locked</span>
					{/if}
				</div>
			</div>

			<nav class="mt-4 flex-1 space-y-1">
				{#each nav as item}
					{@const Icon = item.icon}
					{@const active = page.url.pathname === item.href || (item.href !== '/' && page.url.pathname.startsWith(item.href))}
					<a
						href={item.href}
						onclick={() => (mobileOpen = false)}
						class="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors {active
							? 'bg-sky-500/15 text-sky-300'
							: 'text-slate-300 hover:bg-slate-800/70 hover:text-white'}"
					>
						<Icon class="h-4 w-4 shrink-0" />
						{item.label}
					</a>
				{/each}
			</nav>

			<div class="border-t border-slate-800 pt-3">
				<div class="truncate px-2 text-xs text-slate-400">{authStore.state.subject}</div>
				<button onclick={handleLogout} class="mt-2 flex w-full items-center gap-2 rounded-lg border border-slate-700 px-3 py-1.5 text-left text-xs text-slate-300 hover:bg-slate-800">
					<LogOut class="h-3.5 w-3.5" /> Sign out
				</button>
			</div>
		</aside>

		<main class="min-w-0 flex-1 overflow-auto p-4 sm:p-6 lg:p-8">
			{#if authStore.state.pkiInitialized && !authStore.state.pkiUnlocked}
				<form onsubmit={handleUnlock} class="mb-6 flex flex-wrap items-end gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
					<div class="min-w-60 flex-1">
						<div class="flex items-center gap-1.5 text-sm font-medium text-amber-200"><Lock class="h-4 w-4" /> CA private keys are locked</div>
						<div class="text-xs text-amber-200/80">Enter the CA passphrase to enable signing, OCSP responses, and CRL generation.</div>
					</div>
					<input type="password" bind:value={passphrase} placeholder="CA passphrase" required class="w-60 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white focus:border-sky-500 focus:outline-none" />
					<button type="submit" disabled={busy} class="rounded-lg bg-amber-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-amber-500 disabled:opacity-50">
						Unlock
					</button>
				</form>
			{/if}

			{@render children()}
		</main>
	</div>
{/if}
