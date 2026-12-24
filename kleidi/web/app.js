/* Общие функции веб-интерфейса Kleidi.
 * Вход — по API-ключу один раз на браузер: шлюз выдаёт cookie сессии (HttpOnly,
 * скрипты страницы её не видят), все вкладки работают под одним пользователем,
 * а «Выйти» завершает сессию во всех вкладках. */
"use strict";

const Kleidi = (() => {
  // Заголовок, без которого шлюз не примет cookie сессии (защита от подделки запросов).
  const UI_HEADERS = { "X-Kleidi-UI": "1" };
  // Другие вкладки узнают о входе и выходе через событие storage и перезагружаются.
  const SIGNAL = "kleidi_auth";
  const signal = () => { try { localStorage.setItem(SIGNAL, String(Date.now())); } catch {} };
  window.addEventListener("storage", (e) => { if (e.key === SIGNAL) location.reload(); });
  let signedIn = false;

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}), ...UI_HEADERS };
    if (options.body && typeof options.body !== "string") {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(path, { ...options, headers, credentials: "same-origin" });
    if (resp.status === 401 && signedIn) { location.reload(); throw new Error("Сессия завершена"); }
    const type = resp.headers.get("content-type") || "";
    const data = type.includes("json") ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const err = new Error((data && data.error && data.error.message) || `Ошибка ${resp.status}`);
      err.status = resp.status;
      err.code = data && data.error && data.error.code;
      throw err;
    }
    return data;
  }

  /** Безопасное создание элемента: текст вставляется через textContent (без HTML). */
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  const ROLE_NAMES = {
    accountant: "бухгалтер", manager: "руководитель", auditor: "аудитор",
    admin: "администратор", service: "сервис", webui: "веб-чат (служебная)",
  };
  const DECISION_NAMES = {
    local: "локально", cloud: "облако", cloud_masked: "облако (маскир.)", block: "блокировка",
    deny: "нет доступа", reject: "отказ (лимит)", error: "ошибка модели", auth_failed: "неверный ключ",
    admin: "администрирование",
  };
  const PII_NAMES = {
    fio: "ФИО", inn: "ИНН", snils: "СНИЛС", passport: "паспорт", card: "карта",
    account: "расч. счёт", phone: "телефон", email: "e-mail",
  };

  /** Значок-ключ (κλειδί — «ключ»). */
  function keyIcon(cls) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 32 32"); svg.setAttribute("aria-hidden", "true");
    if (cls) svg.setAttribute("class", cls);
    const shapes = [
      ["circle", { cx: 10, cy: 16, r: 6.5, fill: "none", stroke: "currentColor", "stroke-width": 2.6 }],
      ["circle", { cx: 10, cy: 16, r: 2, fill: "currentColor" }],
      ["path", { d: "M16.5 16H29M24 16v4.5M28 16v3", fill: "none", stroke: "currentColor", "stroke-width": 2.6, "stroke-linecap": "round" }],
    ];
    for (const [tag, attrs] of shapes) {
      const n = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
      svg.append(n);
    }
    return svg;
  }

  // Разделы и кому они доступны: в меню видны только разделы, разрешённые роли.
  const PAGES = [
    ["index.html", "Мой доступ", () => true],
    ["chat.html", "Чат", (me) => me.models.length > 0],
    ["sandbox.html", "Песочница", (me) => me.models.length > 0],
    ["admin.html", "Панель аудитора", (me) => me.can_read_audit],
    ["users.html", "Сотрудники", (me) => me.can_manage_users],
    ["models.html", "Модели", (me) => me.can_manage_users],
  ];

  function header(active, me) {
    const top = document.querySelector("header.top .wrap");
    const logo = el("a", { class: "logo", href: "index.html", "aria-label": "Kleidi — на главную" }, "Kleidi");
    logo.prepend(keyIcon());
    logo.firstChild.style.color = "#c9a24f";
    const links = me ? PAGES.filter(([, , allowed]) => allowed(me)) : [];
    top.replaceChildren(
      logo,
      el("nav", { class: "main" }, links.map(([href, name]) =>
        el("a", { href, class: href === active ? "active" : "" }, name))),
      el("div", { class: "who" }, me ? [
        el("div", { class: "person" }, el("b", { text: me.name || me.login }),
          el("span", { text: ROLE_NAMES[me.role] || me.role })),
        el("button", { onclick: logout }, "Выйти"),
      ] : []),
    );
  }

  async function logout() {
    try { await fetch("/ui/session", { method: "DELETE", credentials: "same-origin" }); } catch {}
    signal();
    location.href = "index.html";
  }

  async function whoami() {
    try { return await api("/me"); }
    catch { return null; }
  }

  /** Форма ввода ключа; после входа вызывает onReady(me). */
  function loginForm(container, onReady) {
    const input = el("input", { type: "password", placeholder: "kl_xxxxxxxx_…", autocomplete: "off" });
    const msg = el("div");
    const submit = async (ev) => {
      ev.preventDefault();
      try {
        await api("/ui/session", { method: "POST", body: { key: input.value.trim() } });
      } catch (e) {
        msg.replaceChildren(el("div", { class: "notice error", text: e.status === 429
          ? "Слишком много неудачных попыток. Подождите 15 минут."
          : "Ключ не принят: неверный, отозван или истёк." }));
        return;
      }
      signal();
      location.reload();
    };
    container.replaceChildren(el("div", { class: "card login-card" },
      el("h2", { text: "Войдите по API-ключу" }),
      el("p", { class: "muted", text: "Ключ выдаёт администратор на странице «Сотрудники». После входа браузер помнит вас 8 часов во всех вкладках; «Выйти» завершает вход везде." }),
      el("form", { class: "row", onsubmit: submit },
        el("div", {}, el("label", { text: "API-ключ" }), input),
        el("div", { class: "shrink" }, el("button", { type: "submit" }, "Войти"))),
      msg));
  }

  async function start(active, container, onReady) {
    const me = await whoami();
    header(active, me);
    if (!me) {
      // Без входа страница ничего не показывает, кроме формы входа.
      document.querySelectorAll("main > :not(#content)").forEach((n) => { n.hidden = true; });
      loginForm(container, onReady);
      return;
    }
    signedIn = true;
    const page = PAGES.find(([href]) => href === active);
    if (page && !page[2](me)) {
      container.replaceChildren(el("div", { class: "notice warn", text: "Этот раздел недоступен для вашей роли." }));
      return;
    }
    onReady(me);
  }

  /** Рубли; суммы меньше рубля — до 4 знаков, иначе копейки облачных запросов не видны. */
  const fmtRub = (v) => {
    const n = Number(v || 0);
    const digits = n > 0 && n < 1 ? 4 : 2;
    return `${n.toLocaleString("ru-RU", { minimumFractionDigits: 2, maximumFractionDigits: digits })} ₽`;
  };
  const fmtNum = (v) => Number(v || 0).toLocaleString("ru-RU");

  /** Шкала расхода: подпись, значение и полоса; жёлтая от 80 %, красная при превышении. */
  function meter(label, used, limit, fmt = fmtNum) {
    const pct = limit ? Math.min(100, 100 * used / limit) : (used > 0 ? 100 : 0);
    return el("div", { class: "meter" },
      el("div", { class: "meter-row" }, el("b", { text: label }), el("span", { text: `${fmt(used)} из ${fmt(limit)}` })),
      el("div", { class: "meter-track", role: "progressbar", "aria-label": label, "aria-valuenow": Math.round(pct), "aria-valuemin": 0, "aria-valuemax": 100 },
        el("div", { class: "meter-fill" + (pct >= 100 ? " over" : pct >= 80 ? " warn" : ""), style: `width:${pct}%` })));
  }

  const fmtTime = (iso) => new Date(iso).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

  return { api, el, start, keyIcon, meter, ROLE_NAMES, DECISION_NAMES, PII_NAMES, fmtRub, fmtNum, fmtTime };
})();
