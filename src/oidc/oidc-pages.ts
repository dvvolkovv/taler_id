// Страницы, которые oidc-provider рисует сам: подтверждение выхода, «вы вышли»
// и ошибка. Встроенные — белые, на Roboto с fonts.googleapis.com — выбивались
// из страницы входа (public/consent.html). Здесь та же палитра бренд-кита и те
// же системные шрифты: в СНГ Google Fonts часто не отвечает, и страница висит
// пустой.

type Lang = 'ru' | 'en';

const TEXT = {
  ru: {
    logoutTitle: 'Выйти из Taler ID?',
    logoutLede: (host: string) => `Вы выйдете из аккаунта Taler ID на ${host}.`,
    logoutYes: 'Выйти',
    logoutNo: 'Остаться',
    doneTitle: 'Вы вышли',
    doneLede: (client?: string) =>
      client ? `Выход из «${client}» выполнен.` : 'Выход выполнен.',
    errorTitle: 'Не получилось войти',
    errorLede: 'Запрос входа не прошёл. Вернитесь на сайт и попробуйте ещё раз.',
  },
  en: {
    logoutTitle: 'Sign out of Taler ID?',
    logoutLede: (host: string) => `You will be signed out of Taler ID on ${host}.`,
    logoutYes: 'Sign out',
    logoutNo: 'Stay signed in',
    doneTitle: 'Signed out',
    doneLede: (client?: string) =>
      client ? `You have signed out of ${client}.` : 'You have signed out.',
    errorTitle: 'Sign-in failed',
    errorLede: 'The sign-in request did not go through. Go back to the site and try again.',
  },
};

function pickLang(ctx: any): Lang {
  return ctx.acceptsLanguages?.('ru', 'en') === 'en' ? 'en' : 'ru';
}

function escapeHtml(value: unknown): string {
  return String(value).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!,
  );
}

const FAVICON =
  "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='8' fill='%23167EF2'/><text x='50%25' y='50%25' dominant-baseline='central' text-anchor='middle' fill='%23FFF' font-size='18' font-weight='700' font-family='sans-serif'>T</text></svg>";

// Токены и знак — как в consent.html; правка палитры — в обоих местах.
const STYLE = `
:root {
  --primary: #167EF2; --primary-dark: #1570D6;
  --bg: #0A0E1A; --card: #161B2C; --inset: #11162A;
  --text: #F5F7FA; --muted: #8A92A6; --faint: #64748B;
  --hair: rgba(148, 163, 184, 0.14);
  --sans: system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
body {
  min-height: 100dvh; display: flex; align-items: center; justify-content: center;
  padding: 20px; font-family: var(--sans); color: var(--text); -webkit-font-smoothing: antialiased;
  background: radial-gradient(38% 30% at 22% 12%, rgba(22, 126, 242, 0.12), transparent 70%), var(--bg);
}
.cred {
  width: 100%; max-width: 420px; overflow: hidden;
  background: linear-gradient(180deg, #1A2034, var(--card));
  border: 1px solid var(--hair); border-radius: 22px;
  box-shadow: 0 1px 0 rgba(255,255,255,.05) inset, 0 24px 60px -20px rgba(0,0,0,.75);
}
.head { display: flex; align-items: center; gap: 10px; padding: 18px 22px 16px; border-bottom: 1px solid var(--hair); }
.mark { width: 26px; height: 26px; flex: none; border-radius: 8px; }
.wordmark { font-size: 11px; font-weight: 700; letter-spacing: .2em; text-transform: uppercase; }
.body { padding: 22px; }
h1 { font-size: 22px; line-height: 1.25; font-weight: 650; letter-spacing: -.01em; }
.lede { margin-top: 8px; font-size: 13.5px; line-height: 1.5; color: var(--muted); }
.actions { display: flex; gap: 10px; margin-top: 22px; }
.btn {
  flex: 1; height: 46px; border-radius: 12px; border: 1px solid transparent;
  font: 600 14.5px/1 var(--sans); cursor: pointer;
}
.btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
.btn-ghost { background: var(--inset); border-color: var(--hair); color: var(--muted); }
.btn-ghost:hover { color: var(--text); }
.btn-primary {
  background: linear-gradient(140deg, var(--primary), var(--primary-dark)); color: #FFFFFF;
  box-shadow: 0 1px 0 rgba(255,255,255,.22) inset, 0 6px 18px -6px rgba(22,126,242,.55);
}
.btn-primary:hover { filter: brightness(1.06); }
.details { margin-top: 16px; padding: 12px 14px; border-radius: 12px; background: var(--inset); border: 1px solid var(--hair); }
.details p { font: 400 12px/1.5 var(--mono); color: var(--faint); overflow-wrap: anywhere; }
.details strong { color: var(--muted); font-weight: 500; }
`;

const MARK = `<svg class="mark" viewBox="0 0 32 32" aria-hidden="true">
  <defs><linearGradient id="m" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#167EF2"/><stop offset="1" stop-color="#1570D6"/></linearGradient></defs>
  <rect width="32" height="32" rx="9" fill="url(#m)"/>
  <path d="M9 11h14M16 11v11" stroke="#FFFFFF" stroke-width="3" stroke-linecap="round"/>
</svg>`;

function page(lang: Lang, title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0A0E1A">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)} · Taler ID</title>
<link rel="icon" href="${FAVICON}">
<style>${STYLE}</style>
</head>
<body>
<main class="cred">
  <header class="head">${MARK}<span class="wordmark">Taler ID</span></header>
  <div class="body">
${body}
  </div>
</main>
</body>
</html>`;
}

// features.rpInitiatedLogout.logoutSource: `form` — форма id="op.logoutForm"
// с xsrf-токеном, кнопки отправляют её атрибутом form. «Выйти» обязано нести
// name="logout" value="yes", иначе провайдер не завершит сессию.
export async function logoutSource(ctx: any, form: string): Promise<void> {
  const lang = pickLang(ctx);
  const t = TEXT[lang];
  ctx.body = page(lang, t.logoutTitle, `
    <h1>${t.logoutTitle}</h1>
    <p class="lede">${escapeHtml(t.logoutLede(ctx.host))}</p>
    ${form}
    <div class="actions">
      <button class="btn btn-ghost" type="submit" form="op.logoutForm">${t.logoutNo}</button>
      <button class="btn btn-primary" autofocus type="submit" form="op.logoutForm" name="logout" value="yes">${t.logoutYes}</button>
    </div>`);
}

// features.rpInitiatedLogout.postLogoutSuccessSource: выход без
// post_logout_redirect_uri — показать, что он состоялся.
export async function postLogoutSuccessSource(ctx: any): Promise<void> {
  const lang = pickLang(ctx);
  const t = TEXT[lang];
  const client = ctx.oidc?.client?.clientName || ctx.oidc?.client?.clientId;
  ctx.body = page(lang, t.doneTitle, `
    <h1>${t.doneTitle}</h1>
    <p class="lede">${escapeHtml(t.doneLede(client))}</p>`);
}

// renderError: код и описание ошибки оставляем видимыми — по ним разбираются
// интеграторы, — но экранированными: description может прийти из запроса.
export async function renderError(ctx: any, out: Record<string, unknown>, _error: unknown): Promise<void> {
  const lang = pickLang(ctx);
  const t = TEXT[lang];
  const details = Object.entries(out)
    .map(([key, value]) => `<p><strong>${escapeHtml(key)}</strong>: ${escapeHtml(value)}</p>`)
    .join('');
  ctx.type = 'html';
  ctx.body = page(lang, t.errorTitle, `
    <h1>${t.errorTitle}</h1>
    <p class="lede">${t.errorLede}</p>
    ${details ? `<div class="details">${details}</div>` : ''}`);
}
