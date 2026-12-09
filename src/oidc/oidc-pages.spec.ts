import * as fs from 'fs';
import * as path from 'path';
import { logoutSource, postLogoutSuccessSource, renderError } from './oidc-pages';

// Страницы, которые oidc-provider рисует сам, были белыми, на Roboto с
// fonts.googleapis.com, а страница входа — зелёной. Всё веб-лицо входа
// должно быть в палитре бренд-кита: синий и чёрный.
describe('OIDC web pages', () => {
  const ctx = (lang = 'ru') => ({
    host: 'api.talerid.io',
    acceptsLanguages: (...langs: string[]) => (langs.includes(lang) ? lang : langs[0]),
    oidc: { client: { clientName: 'Taler ID Developer Portal', clientId: 'taler-id-developers' } },
  }) as any;

  const FORM = '<form id="op.logoutForm" method="post" action="/oauth/session/end/confirm"><input type="hidden" name="xsrf" value="X"/></form>';

  it('keeps the logout form and both submit buttons wired to it', async () => {
    const c = ctx();
    await logoutSource(c, FORM);

    expect(c.body).toContain(FORM);
    expect(c.body).toMatch(/<button[^>]*type="submit"[^>]*form="op\.logoutForm"[^>]*name="logout"[^>]*value="yes"/);
    expect(c.body).toMatch(/<button[^>]*type="submit"[^>]*form="op\.logoutForm"(?![^>]*name="logout")[^>]*>/);
    expect(c.body).toContain('api.talerid.io');
  });

  it('speaks English to a browser that prefers it and Russian otherwise', async () => {
    const en = ctx('en');
    const ru = ctx('de');
    await logoutSource(en, FORM);
    await logoutSource(ru, FORM);

    expect(en.body).toContain('<html lang="en">');
    expect(ru.body).toContain('<html lang="ru">');
  });

  it('names the client on the signed-out page', async () => {
    const c = ctx();
    await postLogoutSuccessSource(c);

    expect(c.body).toContain('Taler ID Developer Portal');
  });

  it('escapes whatever the error carries', async () => {
    const c = ctx();
    await renderError(c, { error: 'invalid_request', error_description: '<img src=x onerror=alert(1)>' }, new Error());

    expect(c.type).toBe('html');
    expect(c.body).toContain('invalid_request');
    expect(c.body).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(c.body).not.toContain('<img src=x');
  });

  const GREEN = /22C55E|16A34A|0891B2|10B981|4ADE80|238636|22D3EE|rgba\(\s*(34,\s*197,\s*94|16,\s*185,\s*129)/i;
  const WEB_FONT = /@import\s+url\(\s*['"]?https?:\/\/fonts\.googleapis|href="https?:\/\/fonts\.googleapis/;
  const publicPage = (file: string) =>
    fs.readFileSync(path.resolve(__dirname, '../../public', file), 'utf8');

  it('draws every login page in the brand palette with system fonts only', async () => {
    const pages: string[] = [publicPage('consent.html')];
    for (const render of [
      (c: any) => logoutSource(c, FORM),
      (c: any) => postLogoutSuccessSource(c),
      (c: any) => renderError(c, { error: 'server_error' }, new Error()),
    ]) {
      const c = ctx();
      await render(c);
      pages.push(c.body);
    }

    for (const html of pages) {
      expect(html).toContain('#167EF2');
      expect(html).not.toMatch(GREEN);
      // Страница входа — критический путь: в СНГ Google Fonts часто не отвечает.
      expect(html).not.toMatch(WEB_FONT);
    }
  });

  it('keeps the pages next to login in the same palette', () => {
    for (const file of ['invite.html', 'oauth-guide.html', 'room.html']) {
      const html = publicPage(file);
      expect(html).toContain('#167EF2');
      expect(html).not.toMatch(GREEN);
    }
  });
});
