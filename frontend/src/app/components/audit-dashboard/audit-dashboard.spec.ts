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

  // Reply for the optional cloud monitoring request.
  let cloudAlertsReply: unknown[] = [];

  function expectDashboardRequests() {
    const events = http.expectOne('/v1/events?limit=50');
    const alerts = http.expectOne('/v1/alerts?limit=50');
    http.expectOne('/v1/cloud-alerts?limit=20').flush(cloudAlertsReply);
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

  function buttonWith(label: string): HTMLButtonElement {
    return Array.from(fixture.nativeElement.querySelectorAll('button') as NodeListOf<HTMLButtonElement>)
      .find((b) => b.textContent?.trim() === label)!;
  }

  const storedEvent = {
    id: 'event-1',
    event_id: 'evt-001',
    application_id: 'application-1',
    environment: 'dev',
    service_id: 'service-1',
    action: 'user.login',
    outcome: 'failure',
    actor: { type: 'user', id: 'eve' },
    targets: [],
    occurred_at: '2026-12-04T09:10:00Z',
    received_at: '2026-12-04T09:10:01Z',
    metadata: { ip: '203.0.113.77' },
  };

  it('opens the full record of a single event', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush([storedEvent]);
    alerts.flush([]);
    await settle();

    buttonWith('Details').click();
    await settle();
    http.expectOne('/v1/events/event-1').flush(storedEvent);
    await settle();

    const panel = fixture.nativeElement.querySelector('[role="dialog"]');
    expect(panel?.textContent).toContain('Event details');
    expect(panel?.textContent).toContain('203.0.113.77');
    expect(panel?.textContent).toContain('evt-001');

    buttonWith('Close').click();
    await settle();
    expect(fixture.nativeElement.querySelector('[role="dialog"]')).toBeNull();
  });

  it('shows an alert with its related events', async () => {
    const alert = {
      id: 'alert-9',
      application_id: 'application-1',
      environment: 'dev',
      service_id: 'service-1',
      rule_code: 'login_success_after_failures',
      actor_id: 'eve',
      severity: 'critical',
      status: 'open',
      title: 'Possible account takeover',
      failure_count: 6,
      window_start: '2026-12-04T09:05:00Z',
      window_end: '2026-12-04T09:12:00Z',
      last_seen_at: '2026-12-04T09:12:00Z',
    };
    const { events, alerts } = expectDashboardRequests();
    events.flush([storedEvent, { ...storedEvent, id: 'event-2', actor: { type: 'user', id: 'anna' } }]);
    alerts.flush([alert]);
    await settle();

    Array.from(fixture.nativeElement.querySelectorAll('button') as NodeListOf<HTMLButtonElement>)
      .find((b) => b.getAttribute('aria-label')?.startsWith('Details for Possible'))!.click();
    await settle();
    http.expectOne('/v1/alerts/alert-9').flush(alert);
    await settle();

    const panel = fixture.nativeElement.querySelector('[role="dialog"]') as HTMLElement;
    expect(panel.textContent).toContain('Alert details');
    expect(panel.textContent).toContain('login_success_after_failures');
    expect(panel.querySelectorAll('.related-list li').length).toBe(1);
  });

  it('explains when a record cannot be found', async () => {
    const { events, alerts } = expectDashboardRequests();
    events.flush([storedEvent]);
    alerts.flush([]);
    await settle();

    buttonWith('Details').click();
    await settle();
    http.expectOne('/v1/events/event-1').flush({ detail: 'Event not found' }, { status: 404, statusText: 'Not Found' });
    await settle();

    expect(fixture.nativeElement.textContent).toContain('no longer exists');
    expect(fixture.nativeElement.querySelector('[role="dialog"]')).toBeNull();
  });

  it('shows alerts that the cloud monitoring sent to the webhook', async () => {
    cloudAlertsReply = [{
      id: 'cloud-1',
      rule_name: 'audittrail-login-success-after-failures',
      severity: 'critical',
      monitor_condition: 'Fired',
      description: 'Possible account takeover',
      environment: 'prod',
      actor_id: 'eve',
      fired_at: '2026-12-04T09:12:00Z',
      results_link: 'https://portal.azure.com/#results',
    }];
    const { events, alerts } = expectDashboardRequests();
    events.flush([]);
    alerts.flush([]);
    await settle();
    cloudAlertsReply = [];

    const text = fixture.nativeElement.textContent;
    expect(text).toContain('Cloud monitoring alerts');
    expect(text).toContain('audittrail-login-success-after-failures');
    expect(text).toContain('Fired');
    expect(fixture.nativeElement.querySelector('a[href="https://portal.azure.com/#results"]')).not.toBeNull();
  });
});
