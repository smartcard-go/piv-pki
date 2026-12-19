import { authApi } from './api';

export interface AuthState {
	loading: boolean;
	adminConfigured: boolean;
	authenticated: boolean;
	subject: string;
	role: string;
	pkiInitialized: boolean;
	pkiUnlocked: boolean;
	oidcEnabled: boolean;
	oidcDisplayName: string;
	webauthnEnabled: boolean;
}

class AuthStore {
	state = $state<AuthState>({
		loading: true,
		adminConfigured: false,
		authenticated: false,
		subject: '',
		role: '',
		pkiInitialized: false,
		pkiUnlocked: false,
		oidcEnabled: false,
		oidcDisplayName: '',
		webauthnEnabled: false
	});

	async refresh() {
		try {
			const res = await authApi.status({});
			this.state = {
				loading: false,
				adminConfigured: res.adminConfigured,
				authenticated: res.authenticated,
				subject: res.subject,
				role: res.role,
				pkiInitialized: res.pkiInitialized,
				pkiUnlocked: res.pkiUnlocked,
				oidcEnabled: res.oidcEnabled,
				oidcDisplayName: res.oidcDisplayName,
				webauthnEnabled: res.webauthnEnabled
			};
		} catch {
			this.state.loading = false;
		}
	}
}

export const authStore = new AuthStore();
