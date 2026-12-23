/* Общие функции веб-интерфейса Kleidi.
 * Ключ хранится только в sessionStorage: он стирается при закрытии вкладки
 * и не отправляется никуда, кроме самого шлюза. */
"use strict";

const Kleidi = (() => {
  const STORE = "kleidi_key";
  const getKey = () => { try { return sessionStorage.getItem(STORE) || ""; } catch { return ""; } };
  const setKey = (k) => { try { sessionStorage.setItem(STORE, k); } catch {} };
  const clearKey = () => { try { sessionStorage.removeItem(STORE); } catch {} };

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}), Authorization: `Bearer ${getKey()}` };
    if (options.body && typeof options.body !== "string") {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(path, { ...options, headers });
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

  function header(active) {
    const top = document.querySelector("header.top .wrap");
    const links = [["index.html", "Мой доступ"], ["chat.html", "Чат"], ["sandbox.html", "Песочница"], ["admin.html", "Панель аудитора"]];
    const logo = el("a", { class: "logo", href: "index.html", "aria-label": "Kleidi — на главную" }, "Kleidi");
    logo.prepend(keyIcon());
    logo.firstChild.style.color = "#c9a24f";
    top.replaceChildren(
      logo,
      el("nav", { class: "main" }, links.map(([href, name]) =>
        el("a", { href, class: href === active ? "active" : "" }, name))),
      el("div", { class: "who", id: "who" }),
    );
  }

  async function whoami() {
    const box = document.getElementById("who");
    if (!getKey()) { box.replaceChildren(); return null; }
    try {
      const me = await api("/me");
      const nav = document.querySelector("nav.main");
      if (me.can_manage_users && nav && !nav.querySelector('a[href="users.html"]')) {
        const here = location.pathname.endsWith("users.html");
        nav.append(el("a", { href: "users.html", class: here ? "active" : "" }, "Сотрудники"));
      }
      box.replaceChildren(
        el("div", { class: "person" }, el("b", { text: me.name || me.login }),
          el("span", { text: ROLE_NAMES[me.role] || me.role })),
        el("button", { onclick: () => { clearKey(); location.reload(); } }, "Выйти"),
      );
      return me;
    } catch (e) {
      if (e.status === 401) clearKey();
      box.replaceChildren();
      return null;
    }
  }

  /** Форма ввода ключа; после входа вызывает onReady(me). */
  function loginForm(container, onReady) {
    const input = el("input", { type: "password", placeholder: "kl_xxxxxxxx_…", autocomplete: "off" });
    const msg = el("div");
    const submit = async (ev) => {
      ev.preventDefault();
      setKey(input.value.trim());
      const me = await whoami();
      if (me) { container.replaceChildren(); onReady(me); }
      else msg.replaceChildren(el("div", { class: "notice error", text: "Ключ не принят: неверный, отозван или истёк." }));
    };
    container.replaceChildren(el("div", { class: "card login-card" },
      el("h2", { text: "Войдите по API-ключу" }),
      el("p", { class: "muted", text: "Ключ выдаёт администратор на странице «Сотрудники». Он хранится только в этой вкладке и стирается, когда вы её закрываете." }),
      el("form", { class: "row", onsubmit: submit },
        el("div", {}, el("label", { text: "API-ключ" }), input),
        el("div", { class: "shrink" }, el("button", { type: "submit" }, "Войти"))),
      msg));
  }

  async function start(active, container, onReady) {
    header(active);
    const me = await whoami();
    if (me) onReady(me); else loginForm(container, onReady);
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
