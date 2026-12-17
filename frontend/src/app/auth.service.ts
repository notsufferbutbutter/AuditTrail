import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

export interface User {
  email: string;
}

/** Public login settings from GET /api/auth/config; which provider is used is server configuration. */
type AuthConfig =
  | { provider: 'entra'; clientId: string; authority: string; scope: string; redirectUri: string }
  | { provider: 'google'; apiKey: string; authDomain: string; projectId: string };

/**
 * Login flow: provider popup (Microsoft Entra ID in Azure, Google Identity Platform in Google Cloud)
 * -> token -> POST /api/auth/login -> the server answers with a session cookie that the browser
 * sends automatically. The provider token is only needed once and is not kept in the browser.
 */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly http = inject(HttpClient);
  private readonly currentUser = signal<User | null>(null);
  private readonly provider = signal<AuthConfig['provider']>('entra');
  readonly user = this.currentUser.asReadonly();
  readonly providerLabel = computed(() => (this.provider() === 'google' ? 'Google' : 'Microsoft'));
  private config?: AuthConfig;

  /** Asks the server whether the session cookie is still valid (e.g. after a page reload). */
  async restore(): Promise<void> {
    await this.loadConfig();
    this.currentUser.set(await firstValueFrom(this.http.get<User>('/api/auth/session')));
  }

  async login(): Promise<void> {
    const config = await this.loadConfig();
    const token = config.provider === 'google' ? await this.googleToken(config) : await this.entraToken(config);
    const headers = { Authorization: `Bearer ${token}` };
    this.currentUser.set(await firstValueFrom(this.http.post<User>('/api/auth/login', {}, { headers })));
  }

  async logout(): Promise<void> {
    await firstValueFrom(this.http.post<void>('/api/auth/logout', {}));
    this.clear();
  }

  clear(): void {
    this.currentUser.set(null);
  }

  private async entraToken(config: Extract<AuthConfig, { provider: 'entra' }>): Promise<string> {
    const { PublicClientApplication } = await import('@azure/msal-browser');
    const msal = new PublicClientApplication({
      auth: { clientId: config.clientId, authority: config.authority, redirectUri: config.redirectUri },
      cache: { cacheLocation: 'memoryStorage' },
    });
    await msal.initialize();
    const result = await msal.loginPopup({ scopes: [config.scope], prompt: 'select_account' });
    await msal.clearCache();
    return result.accessToken;
  }

  private async googleToken(config: Extract<AuthConfig, { provider: 'google' }>): Promise<string> {
    const { initializeApp, getApps } = await import('firebase/app');
    const { getAuth, GoogleAuthProvider, inMemoryPersistence, setPersistence, signInWithPopup, signOut } =
      await import('firebase/auth');
    const app = getApps()[0] ?? initializeApp({
      apiKey: config.apiKey,
      authDomain: config.authDomain,
      projectId: config.projectId,
    });
    const auth = getAuth(app);
    await setPersistence(auth, inMemoryPersistence);
    const provider = new GoogleAuthProvider();
    provider.setCustomParameters({ prompt: 'select_account' });
    const result = await signInWithPopup(auth, provider);
    const token = await result.user.getIdToken();
    await signOut(auth);
    return token;
  }

  private async loadConfig(): Promise<AuthConfig> {
    if (!this.config) {
      this.config = await firstValueFrom(this.http.get<AuthConfig>('/api/auth/config'));
      this.provider.set(this.config.provider ?? 'entra');
    }
    return this.config;
  }
}
