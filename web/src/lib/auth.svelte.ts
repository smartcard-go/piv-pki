import { authApi } from './api';

export interface AuthState {
	loading: boolean;
	adminConfigured: boolean;
	authenticated: boolean;
	subject: string;
	pkiInitialized: boolean;
	pkiUnlocked: boolean;
}

class AuthStore {
	state = $state<AuthState>({
		loading: true,
		adminConfigured: false,
		authenticated: false,
		subject: '',
		pkiInitialized: false,
		pkiUnlocked: false
	});

	async refresh() {
		try {
			const res = await authApi.status({});
			this.state = {
				loading: false,
				adminConfigured: res.adminConfigured,
				authenticated: res.authenticated,
				subject: res.subject,
				pkiInitialized: res.pkiInitialized,
				pkiUnlocked: res.pkiUnlocked
			};
		} catch {
			this.state.loading = false;
		}
	}
}

export const authStore = new AuthStore();
