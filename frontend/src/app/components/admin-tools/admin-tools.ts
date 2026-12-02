import { DatePipe } from '@angular/common';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, OnInit, computed, inject, output, signal } from '@angular/core';
import { HlmButton } from '@spartan-ng/helm/button';
import { HlmCard } from '@spartan-ng/helm/card';
import { firstValueFrom } from 'rxjs';

interface Service {
  id: string;
  source_id: string;
  name: string;
}

interface Application {
  id: string;
  name: string;
  services: Service[];
}

interface ApiKey {
  key_id: string;
  application_id: string;
  environment: string;
  status: 'active' | 'revoked';
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
}

interface UploadResult {
  received: number;
  created: number;
  duplicates: number;
  rejected: { line: number; error: string }[];
}

export const MAX_UPLOAD_BYTES = 1024 * 1024;

function readText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(file);
  });
}

@Component({
  selector: 'app-admin-tools',
  imports: [DatePipe, HlmButton, HlmCard],
  templateUrl: './admin-tools.html',
  styleUrl: './admin-tools.css',
})
export class AdminTools implements OnInit {
  private readonly http = inject(HttpClient);

  /** Tells the dashboard to reload after new events were stored. */
  readonly uploaded = output<void>();

  readonly applications = signal<Application[]>([]);
  readonly keys = signal<ApiKey[]>([]);
  readonly error = signal('');

  readonly applicationId = signal('');
  readonly environment = signal('dev');
  readonly file = signal<File | null>(null);
  readonly uploading = signal(false);
  readonly uploadError = signal('');
  readonly result = signal<UploadResult | null>(null);
  readonly revoking = signal('');

  readonly canUpload = computed(() => !!this.applicationId() && !!this.file() && !this.uploading());

  ngOnInit(): void {
    void this.load();
  }

  async load(): Promise<void> {
    this.error.set('');
    try {
      const [applications, keys] = await Promise.all([
        firstValueFrom(this.http.get<Application[]>('/v1/applications')),
        firstValueFrom(this.http.get<ApiKey[]>('/v1/api-keys')),
      ]);
      this.applications.set(applications);
      this.keys.set(keys);
      if (!this.applicationId() && applications.length) {
        this.applicationId.set(applications[0].id);
      }
    } catch (error) {
      this.error.set(this.message(error, 'Could not load applications and API keys.'));
    }
  }

  applicationName(id: string): string {
    return this.applications().find((app) => app.id === id)?.name ?? id;
  }

  selectFile(input: HTMLInputElement): void {
    this.result.set(null);
    this.uploadError.set('');
    const file = input.files?.[0] ?? null;
    if (file && file.size > MAX_UPLOAD_BYTES) {
      this.uploadError.set('The file is larger than 1 MB.');
      this.file.set(null);
      input.value = '';
      return;
    }
    this.file.set(file);
  }

  async upload(): Promise<void> {
    const file = this.file();
    if (!file || !this.applicationId()) {
      this.uploadError.set('Choose an application and a file first.');
      return;
    }
    this.uploading.set(true);
    this.uploadError.set('');
    this.result.set(null);
    try {
      const format = file.name.toLowerCase().endsWith('.csv') ? 'csv' : 'jsonl';
      const result = await firstValueFrom(
        this.http.post<UploadResult>('/v1/uploads', await readText(file), {
          params: { application_id: this.applicationId(), environment: this.environment(), format },
          headers: { 'Content-Type': 'text/plain' },
        }),
      );
      this.result.set(result);
      if (result.created) {
        this.uploaded.emit();
      }
    } catch (error) {
      this.uploadError.set(this.message(error, 'Upload failed. Check the file and try again.'));
    } finally {
      this.uploading.set(false);
    }
  }

  async revoke(key: ApiKey): Promise<void> {
    if (!confirm(`Revoke API key ${key.key_id}? Sources using it can no longer send events.`)) {
      return;
    }
    this.revoking.set(key.key_id);
    this.error.set('');
    try {
      const updated = await firstValueFrom(
        this.http.post<ApiKey>(`/v1/api-keys/${encodeURIComponent(key.key_id)}/revoke`, null),
      );
      this.keys.update((keys) => keys.map((k) => (k.key_id === updated.key_id ? updated : k)));
    } catch (error) {
      this.error.set(this.message(error, 'Could not revoke the API key.'));
    } finally {
      this.revoking.set('');
    }
  }

  private message(error: unknown, fallback: string): string {
    if (error instanceof HttpErrorResponse) {
      if (error.status === 401) return 'Your session expired. Sign out and sign in again.';
      if (error.status === 403) return 'You need the Admin role for this action.';
      const detail = error.error?.detail;
      if (typeof detail === 'string') return detail;
    }
    return fallback;
  }
}
