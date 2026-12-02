import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { AuditDashboard } from './audit-dashboard';

describe('AuditDashboard', () => {
  let fixture: ComponentFixture<AuditDashboard>;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AuditDashboard],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(AuditDashboard);
    fixture.detectChanges();
  });

  afterEach(() => http.verify());

  function expectDashboardRequests() {
    const events = http.expectOne('/v1/events?limit=50');
    const alerts = http.expectOne('/v1/alerts?limit=50');
    return { events, alerts };
  }

    // Wait until the component's async refresh() has finished, then render.
  async function settle() {
    await new Promise((resolve) => setTimeout(resolve));
    fixture.detectChanges();
  }

  it('loads and displays events and alerts', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush([
      {
        id: 'event-1',
        event_id: 'evt-001',
        application_id: 'application-1',
        environment: 'dev',
        service_id: 'service-1',
        action: 'user.login',
        outcome: 'failure',
        actor: { type: 'user', id: 'user-123' },
        occurred_at: '2026-11-27T00:00:00Z',
        received_at: '2026-11-27T00:01:00Z',
      },
    ]);
    alerts.flush([
      {
        id: 'alert-1',
        application_id: 'application-1',
        environment: 'dev',
        service_id: 'service-1',
        rule_code: 'repeated_login_failures',
        actor_id: 'user-123',
        severity: 'high',
        status: 'open',
        title: 'Repeated login failures',
        failure_count: 5,
        last_seen_at: '2026-11-27T00:01:00Z',
      },
    ]);

    await settle();

    const text = fixture.nativeElement.textContent;
    expect(text).toContain('user.login');
    expect(text).toContain('user-123');
    expect(text).toContain('Repeated login failures');
    expect(text).toContain('failure');
  });

  it('shows empty states when the API returns no records', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush([]);
    alerts.flush([]);

    await settle();

    expect(fixture.nativeElement.textContent).toContain('No alerts to show.');
    expect(fixture.nativeElement.textContent).toContain('No events to show yet.');
  });

  it('shows an explicit message when audit storage is unavailable', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush(
      { detail: 'Audit storage is unavailable' },
      { status: 503, statusText: 'Service Unavailable' },
    );
    alerts.flush([]);

    await settle();

    expect(fixture.nativeElement.textContent).toContain('Audit storage is unavailable.');
  });

  it('resolves an alert with a PATCH request', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush([]);
    alerts.flush([
      {
        id: 'alert-1',
        application_id: 'application-1',
        environment: 'dev',
        service_id: 'service-1',
        rule_code: 'repeated_login_failures',
        actor_id: 'user-123',
        severity: 'high',
        status: 'open',
        title: 'Repeated login failures',
        failure_count: 5,
        last_seen_at: '2026-11-27T00:01:00Z',
      },
    ]);
    await settle();

    const resolve = Array.from(fixture.nativeElement.querySelectorAll('button') as NodeListOf<HTMLButtonElement>)
      .find((b) => b.textContent?.includes('Resolve'))!;
    resolve.click();
    await settle();
    const request = http.expectOne('/v1/alerts/alert-1');
    expect(request.request.method).toBe('PATCH');
    expect(request.request.body).toEqual({ status: 'resolved' });
    request.flush({ ...request.request.body, id: 'alert-1', status: 'resolved', title: 'Repeated login failures',
      environment: 'dev', severity: 'high', actor_id: 'user-123', service_id: 'service-1', failure_count: 5,
      last_seen_at: '2026-11-27T00:01:00Z' });
    await settle();

    expect(fixture.nativeElement.textContent).toContain('resolved');
    expect(fixture.nativeElement.textContent).not.toContain('Resolve ');
  });

  it('highlights critical alerts and shows their description', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush([]);
    alerts.flush([
      {
        id: 'alert-2',
        application_id: 'application-1',
        environment: 'prod',
        service_id: 'service-1',
        rule_code: 'login_success_after_failures',
        actor_id: 'eve',
        severity: 'critical',
        status: 'open',
        title: 'Possible account takeover',
        description: 'Successful login for actor eve after 6 failed attempts within five minutes.',
        failure_count: 6,
        last_seen_at: '2026-12-04T09:12:00Z',
      },
    ]);
    await settle();

    const badge = fixture.nativeElement.querySelector('.severity-critical');
    expect(badge?.textContent).toContain('critical');
    expect(fixture.nativeElement.textContent).toContain('after 6 failed attempts');
  });
});
