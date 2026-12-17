import { DatePipe, JsonPipe } from '@angular/common';
import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, OnInit, inject, signal } from '@angular/core';
import { HlmButton } from '@spartan-ng/helm/button';
import { HlmCard } from '@spartan-ng/helm/card';
import { firstValueFrom } from 'rxjs';

interface Actor {
  type: string;
  id: string;
}

interface AuditEvent {
  id: string;
  event_id: string;
  application_id: string;
  environment: string;
  service_id: string;
  action: string;
  outcome: 'success' | 'failure';
  actor: Actor;
  targets?: Record<string, unknown>[];
  occurred_at: string;
  received_at: string;
  metadata?: Record<string, unknown> | null;
}

interface AuditAlert {
  id: string;
  application_id: string;
  environment: string;
  service_id: string;
  rule_code: string;
  actor_id: string;
  severity: string;
  status: string;
  title: string;
  description?: string;
  failure_count: number;
  window_start?: string;
  window_end?: string;
  first_seen_at?: string;
  last_seen_at: string;
  created_at?: string;
  updated_at?: string;
}

interface CloudAlert {
  id: string;
  rule_name: string;
  severity: string;
  monitor_condition: 'Fired' | 'Resolved';
  description?: string | null;
  environment?: string | null;
  actor_id?: string | null;
  fired_at: string;
  resolved_at?: string | null;
  results_link?: string | null;
}

type Selection = { kind: 'event'; event: AuditEvent } | { kind: 'alert'; alert: AuditAlert };

@Component({
  selector: 'app-audit-dashboard',
  imports: [DatePipe, JsonPipe, HlmButton, HlmCard],
  templateUrl: './audit-dashboard.html',
  styleUrl: './audit-dashboard.css',
})
export class AuditDashboard implements OnInit {
  private readonly http = inject(HttpClient);

  readonly events = signal<AuditEvent[]>([]);
  readonly alerts = signal<AuditAlert[]>([]);
  readonly cloudAlerts = signal<CloudAlert[]>([]);
  readonly cloudAlertsUnavailable = signal(false);
  readonly loading = signal(false);
  readonly error = signal('');
  readonly updating = signal('');
  readonly selected = signal<Selection | null>(null);
  readonly detailLoading = signal(false);
  readonly detailError = signal('');

  ngOnInit(): void {
    void this.refresh();
  }

  async refresh(): Promise<void> {
    this.loading.set(true);
    this.error.set('');
    this.events.set([]);
    this.alerts.set([]);

    try {
      const [events, alerts, cloudAlerts] = await Promise.all([
        firstValueFrom(this.http.get<AuditEvent[]>('/v1/events', { params: { limit: 50 } })),
        firstValueFrom(this.http.get<AuditAlert[]>('/v1/alerts', { params: { limit: 50 } })),
        // Optional: the dashboard still works if the cloud monitoring alerts cannot be loaded.
        firstValueFrom(this.http.get<CloudAlert[]>('/v1/cloud-alerts', { params: { limit: 20 } }))
          .catch(() => null),
      ]);
      this.events.set(events);
      this.alerts.set(alerts);
      this.cloudAlerts.set(cloudAlerts ?? []);
      this.cloudAlertsUnavailable.set(cloudAlerts === null);
    } catch (error) {
      this.error.set(this.errorMessage(error));
    } finally {
      this.loading.set(false);
    }
  }

  /** Mark an alert as handled. The alert stays stored; only its status changes. */
  async resolve(alert: AuditAlert): Promise<void> {
    this.updating.set(alert.id);
    this.error.set('');
    try {
      const updated = await firstValueFrom(
        this.http.patch<AuditAlert>(`/v1/alerts/${alert.id}`, { status: 'resolved' }),
      );
      this.alerts.update((alerts) => alerts.map((a) => (a.id === updated.id ? updated : a)));
    } catch (error) {
      this.error.set(this.errorMessage(error));
    } finally {
      this.updating.set('');
    }
  }

  /** Load one event by id so the detail view always shows the full stored record. */
  async showEvent(event: AuditEvent): Promise<void> {
    await this.loadDetail(async () => {
      const full = await firstValueFrom(this.http.get<AuditEvent>(`/v1/events/${event.id}`));
      this.selected.set({ kind: 'event', event: full });
    });
  }

  /** Load one alert by id; its related events are taken from the loaded event list. */
  async showAlert(alert: AuditAlert): Promise<void> {
    await this.loadDetail(async () => {
      const full = await firstValueFrom(this.http.get<AuditAlert>(`/v1/alerts/${alert.id}`));
      this.selected.set({ kind: 'alert', alert: full });
    });
  }

  closeDetail(): void {
    this.selected.set(null);
    this.detailError.set('');
  }

  /** Events of the same actor and service inside the alert's time window. */
  relatedEvents(alert: AuditAlert): AuditEvent[] {
    const start = alert.window_start ? Date.parse(alert.window_start) : Number.NEGATIVE_INFINITY;
    const end = Date.parse(alert.window_end ?? alert.last_seen_at);
    return this.events().filter((e) => {
      const t = Date.parse(e.received_at);
      return e.actor.id === alert.actor_id && e.service_id === alert.service_id
        && e.environment === alert.environment && t >= start && t <= end;
    });
  }

  private async loadDetail(load: () => Promise<void>): Promise<void> {
    this.detailLoading.set(true);
    this.detailError.set('');
    try {
      await load();
    } catch (error) {
      this.selected.set(null);
      this.detailError.set(
        error instanceof HttpErrorResponse && error.status === 404
          ? 'This record no longer exists or you are not allowed to see it.'
          : this.errorMessage(error),
      );
    } finally {
      this.detailLoading.set(false);
    }
  }

  private errorMessage(error: unknown): string {
    if (error instanceof HttpErrorResponse && error.status === 401) {
      return 'Your session expired. Sign out and sign in again to view audit data.';
    }
    if (error instanceof HttpErrorResponse && error.status === 403) {
      return 'You are signed in, but you do not have the Admin role for audit data.';
    }
    if (error instanceof HttpErrorResponse && error.status === 503) {
      return 'Audit storage is unavailable. The database may not be connected yet.';
    }
    return 'Could not load audit data. Check your connection and try again.';
  }
}
