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

  it('uses the brand palette and no web fonts on any login page', async () => {
    const pages: string[] = [];
    for (const render of [
      (c: any) => logoutSource(c, FORM),
      (c: any) => postLogoutSuccessSource(c),
      (c: any) => renderError(c, { error: 'server_error' }, new Error()),
    ]) {
      const c = ctx();
      await render(c);
      pages.push(c.body);
    }
    pages.push(fs.readFileSync(path.resolve(__dirname, '../../public/consent.html'), 'utf8'));

    for (const html of pages) {
      expect(html).toContain('#167EF2');
      expect(html).not.toMatch(/22C55E|16A34A|0891B2|rgba\(\s*34,\s*197,\s*94/i);
      expect(html).not.toMatch(/@import\s+url\(\s*['"]?https?:\/\/fonts\.googleapis|href="https?:\/\/fonts\.googleapis/);
    }
  });
});
