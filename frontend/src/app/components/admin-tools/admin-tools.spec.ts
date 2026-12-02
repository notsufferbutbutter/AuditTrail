import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { AdminTools } from './admin-tools';

const APP = { id: 'app-1', name: 'Demo Shop', services: [{ id: 's-1', source_id: 'auth-service', name: 'Auth' }] };
const KEY = {
  key_id: 'at_demo',
  application_id: 'app-1',
  environment: 'dev',
  status: 'active',
  created_at: '2026-12-02T10:00:00Z',
  expires_at: null,
  revoked_at: null,
};

describe('AdminTools', () => {
  let fixture: ComponentFixture<AdminTools>;
  let http: HttpTestingController;

  // File.text() and HTTP handling are async; give them a few ticks, then render.
  async function settle() {
    for (let i = 0; i < 5; i++) await new Promise((resolve) => setTimeout(resolve, 5));
    fixture.detectChanges();
  }

  beforeEach(async () => {
    TestBed.configureTestingModule({
      imports: [AdminTools],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(AdminTools);
    fixture.detectChanges();
    http.expectOne('/v1/applications').flush([APP]);
    http.expectOne('/v1/api-keys').flush([KEY]);
    await settle();
  });

  afterEach(() => http.verify());

  function button(text: string): HTMLButtonElement {
    const buttons: HTMLButtonElement[] = Array.from(fixture.nativeElement.querySelectorAll('button'));
    return buttons.find((b) => b.textContent?.includes(text))!;
  }

  it('lists applications and API keys without secrets', () => {
    const text = fixture.nativeElement.textContent;
    expect(text).toContain('Demo Shop');
    expect(text).toContain('at_demo');
    expect(text).toContain('active');
  });

  it('keeps upload disabled until a file is chosen', () => {
    expect(button('Upload').disabled).toBe(true);
  });

  it('uploads a file with application, environment and format, then reports the result', async () => {
    const uploaded = vi.fn();
    fixture.componentInstance.uploaded.subscribe(uploaded);
    const file = new File(['event_id,source_id\n'], 'export.csv', { type: 'text/csv' });
    fixture.componentInstance.file.set(file);
    fixture.componentInstance.environment.set('prod');
    fixture.detectChanges();

    button('Upload').click();
    await settle();
    const request = http.expectOne((r) => r.url === '/v1/uploads');
    expect(request.request.method).toBe('POST');
    expect(request.request.params.get('application_id')).toBe('app-1');
    expect(request.request.params.get('environment')).toBe('prod');
    expect(request.request.params.get('format')).toBe('csv');
    request.flush({ received: 3, created: 2, duplicates: 0, rejected: [{ line: 3, error: 'invalid JSON' }] });
    await settle();

    const text = fixture.nativeElement.textContent;
    expect(text).toContain('2 stored');
    expect(text).toContain('Line 3: invalid JSON');
    expect(uploaded).toHaveBeenCalled();
  });

  it('shows the server message when an upload is rejected', async () => {
    fixture.componentInstance.file.set(new File(['x'], 'bad.jsonl'));
    fixture.detectChanges();
    button('Upload').click();
    await settle();
    http.expectOne((r) => r.url === '/v1/uploads')
      .flush({ detail: 'File contains no events' }, { status: 422, statusText: 'Unprocessable' });
    await settle();
    expect(fixture.nativeElement.textContent).toContain('File contains no events');
  });

  it('rejects files over 1 MB before uploading', () => {
    const big = new File([new Uint8Array(1024 * 1024 + 1)], 'big.jsonl');
    const input = { files: [big], value: 'big.jsonl' } as unknown as HTMLInputElement;
    fixture.componentInstance.selectFile(input);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('larger than 1 MB');
    expect(fixture.componentInstance.file()).toBeNull();
  });

  it('revokes a key after confirmation', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    button('Revoke').click();
    await settle();
    const request = http.expectOne('/v1/api-keys/at_demo/revoke');
    expect(request.request.method).toBe('POST');
    request.flush({ ...KEY, status: 'revoked', revoked_at: '2026-12-02T11:00:00Z' });
    await settle();
    expect(fixture.nativeElement.textContent).toContain('revoked');
    expect(button('Revoke')).toBeUndefined();
  });

  it('does nothing when revoking is cancelled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    button('Revoke').click();
    await settle();
    http.expectNone('/v1/api-keys/at_demo/revoke');
  });
});
