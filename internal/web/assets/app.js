'use strict';
// Les alertes contiennent du texte choisi par l'attaquant : il n'entre dans la
// page que par textContent, jamais comme du HTML.

const $ = (id) => document.getElementById(id);
const SVG = 'http://www.w3.org/2000/svg';
const LEVELS = ['info', 'warning', 'critical'];
const LABELS = { info: 'Information', warning: 'Avertissement', critical: 'Critique' };
const PLURALS = { info: 'Informations', warning: 'Avertissements', critical: 'Critiques' };
const SCREENS = ['etat', 'alertes', 'blocages', 'tendances'];
const DEFAULTS = { days: '7', min: 'warning', host: '', rule: '', q: '' };
const PAGE = 100;

const number = new Intl.NumberFormat('fr');
const clock = new Intl.DateTimeFormat('fr', { hour: '2-digit', minute: '2-digit' });
const dayTime = new Intl.DateTimeFormat('fr', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
const longDay = new Intl.DateTimeFormat('fr', { weekday: 'long', day: 'numeric', month: 'long' });
const relative = new Intl.RelativeTimeFormat('fr', { numeric: 'auto' });

function el(tag, props = {}, ...children) {
	const e = document.createElement(tag);
	for (const [k, v] of Object.entries(props)) k in e ? e[k] = v : e.setAttribute(k, v);
	e.append(...children.filter((c) => c !== null && c !== undefined));
	return e;
}

function svg(tag, attrs = {}, text) {
	const e = document.createElementNS(SVG, tag);
	for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
	if (text !== undefined) e.textContent = text;
	return e;
}

function icon(name) {
	const e = svg('svg', { class: 'icon s-' + name, 'aria-hidden': 'true' });
	e.append(svg('use', { href: '#' + name }));
	return e;
}

const plural = (n, one, many) => `${number.format(n)} ${n > 1 ? many : one}`;

function ago(date) {
	const s = (date - Date.now()) / 1000;
	for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]]) {
		if (Math.abs(s) >= size) return relative.format(Math.trunc(s / size), unit);
	}
	return s > 0 ? "dans moins d'une minute" : "à l'instant";
}

// --- Adresse de la page : #ecran?filtres

function route() {
	const [name, query = ''] = location.hash.slice(1).split('?');
	const params = new URLSearchParams(query);
	const filters = { ...DEFAULTS };
	for (const k of Object.keys(DEFAULTS)) if (params.has(k)) filters[k] = params.get(k);
	return { screen: SCREENS.includes(name) ? name : 'etat', filters };
}

function link(screen, filters) {
	const p = new URLSearchParams();
	for (const [k, v] of Object.entries(filters)) if (v !== DEFAULTS[k]) p.set(k, v);
	return '#' + screen + (p.size ? '?' + p : '');
}

// --- Échanges avec IDSLite

const cache = new Map(); // dernière réponse affichée, pour ne redessiner que si elle change

async function get(path) {
	const r = await fetch(path);
	if (r.status === 401) {
		location.href = '/login';
		throw new Error('session expirée');
	}
	if (!r.ok) throw new Error((await r.text()).trim() || 'erreur ' + r.status);
	return r.text();
}

let noticeTimer;
function notice(text, bad = false) {
	clearTimeout(noticeTimer);
	$('notice').textContent = text;
	$('notice').classList.toggle('bad', bad);
	$('notice').hidden = !text;
	if (text && !bad) noticeTimer = setTimeout(() => notice(''), 12000);
}

let limit = PAGE, turn = 0, lost = false, lastGood = new Date();

async function refresh() {
	const mine = ++turn;
	const { screen, filters } = route();
	const load = {
		etat: () => Promise.all([get('/api/state'), get('/api/alerts?days=1&min=warning&limit=5')]),
		alertes: () => Promise.all([get(`/api/alerts?${new URLSearchParams(filters)}&limit=${limit}`)]),
		tendances: () => Promise.all([get(`/api/alerts?${new URLSearchParams(filters)}&limit=1`)]),
		blocages: () => Promise.all([get('/api/bans'), get('/api/state')]),
	}[screen];
	const main = document.querySelector('main');
	main.setAttribute('aria-busy', 'true');
	try {
		const texts = await load();
		if (mine !== turn) return; // une demande plus récente est partie
		lastGood = new Date();
		if (lost) { lost = false; notice(''); }
		// Les durées relatives vieillissent : redessiner au moins chaque minute.
		const key = texts.join('\n') + Math.floor(Date.now() / 60000) + JSON.stringify(filters);
		if (cache.get(screen) !== key) {
			cache.set(screen, key);
			draw[screen](...texts.map((t) => JSON.parse(t)), filters);
		}
		$('host').textContent ||= JSON.parse(await get('/api/state')).host;
	} catch (e) {
		if (mine !== turn) return;
		lost = true;
		notice(`IDSLite ne répond pas (${e.message}). Données de ${clock.format(lastGood)}.`, true);
	} finally {
		if (mine === turn) main.removeAttribute('aria-busy');
	}
}

// --- Écrans

const draw = {
	etat(state, recent) {
		const bad = state.problems.length;
		const box = document.querySelector('.verdict');
		box.querySelector('.icon').replaceWith(icon(bad ? 'critical' : 'ok'));
		box.querySelector('h1').textContent = bad ? plural(bad, 'problème à corriger', 'problèmes à corriger') : 'Tout fonctionne';
		box.querySelector('p').textContent = `Démarré le ${dayTime.format(new Date(state.started))}, blocage ${state.blocking ? 'activé' : 'désactivé'}`;
		$('problems').replaceChildren(...state.problems.map((p) => el('li', { textContent: p })));

		LEVELS.forEach((l, i) => {
			$('n-' + l).textContent = number.format(recent.counts[i]);
			$('n-' + l).href = link('alertes', { ...DEFAULTS, days: '1', min: l });
		});
		$('n-banned').textContent = state.blocking ? number.format(state.banned) : '–';

		$('latest').replaceChildren(...(recent.alerts.length ? recent.alerts.map((a) => alertRow(a, true))
			: [el('p', { className: 'empty', textContent: 'Aucun avertissement ni alerte critique depuis 24 heures.' })]));
		$('agents').hidden = !state.machines.length;
		$('machines').tBodies[0].replaceChildren(...state.machines.map((m) => {
			const seen = m.seen && new Date(m.seen);
			const [level, text] = m.silent ? ['warning', 'Muette'] : !seen ? ['info', 'Jamais connectée'] : m.problems.length ? ['warning', 'À corriger'] : ['ok', 'Fonctionne'];
			return el('tr', {},
				el('td', { textContent: m.name }),
				el('td', {}, el('span', { className: 'state' }, icon(level), text), ...m.problems.map((p) => el('div', { className: 'note', textContent: p }))),
				el('td', { textContent: seen ? `${ago(seen)} (${dayTime.format(seen)})` : '–' }));
		}));
		$('sources').tBodies[0].replaceChildren(...state.sources.map((s) => el('tr', {},
			el('td', { textContent: s.name }),
			el('td', { textContent: s.host || state.host }),
			s.last ? el('td', { textContent: `${ago(new Date(s.last))} (${dayTime.format(new Date(s.last))})` }) : el('td', {}, 'Aucune depuis le démarrage'),
			el('td', { className: 'n', textContent: number.format(s.lines) }))));
	},

	alertes(res, filters) {
		filterBar(res, filters);
		const rows = [];
		let day = '';
		for (const a of res.alerts) {
			const d = dayName(new Date(a.time));
			if (d !== day) rows.push(el('h2', { className: 'day', textContent: day = d }));
			rows.push(alertRow(a, false));
		}
		if (!rows.length) rows.push(el('p', { className: 'empty', textContent: 'Aucune alerte ne correspond à ces filtres.' }));
		$('list').replaceChildren(...rows);
		$('more').hidden = res.alerts.length >= res.total || limit >= 1000;
	},

	blocages(bans, state) {
		const lists = state.public_ranges ? ` S'y ajoutent ${number.format(state.public_ranges)} plages des listes publiques.` : '';
		$('ban-intro').textContent = !state.blocking
			? 'Le blocage est désactivé. Pour l\'activer : blocking.enabled dans config.yaml.'
			: (bans.length ? `${plural(bans.length, 'adresse bloquée', 'adresses bloquées')} par les règles.` : 'Aucune adresse bloquée par les règles.') + lists;
		$('bans').hidden = !bans.length;
		$('bans').tBodies[0].replaceChildren(...bans.map((b) => {
			const name = b.prefix.endsWith('/32') ? b.ip : b.prefix;
			const button = el('button', { type: 'button', textContent: 'Débloquer', 'aria-label': 'Débloquer ' + name });
			button.addEventListener('click', () => unban(b.ip, name, button));
			return el('tr', {},
				el('td', {}, el('a', { href: link('alertes', { ...DEFAULTS, days: '30', min: 'info', q: name }), textContent: name, title: 'Voir ses alertes' })),
				el('td', { textContent: b.reason }),
				el('td', { textContent: `${ago(new Date(b.until))} (${dayTime.format(new Date(b.until))})` }),
				el('td', { className: 'n' }, button));
		}));
	},

	tendances(res, filters) {
		filterBar(res, filters);
		$('chart-title').textContent = filters.days === '1' ? 'Alertes par heure' : 'Alertes par jour';
		chart.show(res.buckets, LEVELS.slice(LEVELS.indexOf(filters.min)).reverse(), filters.days === '1');
		const bars = (id, items, row) => {
			const max = Math.max(...items.map((i) => i.n));
			$(id).replaceChildren(...(items.length ? items.map((i) => {
				const fill = el('div', { className: 'fill' });
				fill.style.width = `${100 * i.n / max}%`;
				return el('li', {}, row(i), el('span', { className: 'value', textContent: number.format(i.n) }), el('div', { className: 'track' }, fill));
			}) : [el('li', { className: 'empty', textContent: 'Rien sur cette période.' })]));
		};
		bars('top-ips', res.ips, (i) => el('span', { className: 'label' },
			el('a', { href: link('alertes', { ...filters, q: i.name }), textContent: i.name }),
			i.local ? el('span', { className: 'tag', textContent: 'réseau local' }) : null,
			i.blocked ? el('span', { className: 'tag', textContent: 'bloquée' }) : null,
			el('small', { textContent: `Dernière alerte ${ago(new Date(i.last))}` })));
		bars('top-rules', res.rules, (r) => el('span', { className: 'label' },
			el('a', { href: link('alertes', { ...filters, rule: r.name }), textContent: r.name }),
			el('small', { textContent: r.title })));
	},
};

function dayName(d) {
	const midnight = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate());
	const days = Math.round((midnight(new Date()) - midnight(d)) / 86400000);
	return (days < 2 ? relative.format(-days, 'day') + ', ' : '') + longDay.format(d);
}

function alertRow(a, withDay) {
	const date = new Date(a.time);
	const { screen, filters } = route();
	const base = screen === 'alertes' ? filters : { ...DEFAULTS, min: a.severity };
	const filter = (key, value, title) => value ? el('a', { href: link('alertes', { ...base, [key]: value }), textContent: value, title }) : null;
	return el('article', { className: 'alert' },
		el('span', {}, icon(a.severity), ' ' + LABELS[a.severity]),
		el('time', { dateTime: a.time, textContent: (withDay ? dayTime : clock).format(date), title: date.toLocaleString('fr') }),
		el('div', { className: 'text' },
			el('strong', { textContent: a.title }),
			a.banned ? el('span', { className: 'tag', textContent: 'adresse bloquée' }) : null,
			a.detail ? el('div', { className: 'detail', textContent: a.detail }) : null),
		el('div', { className: 'meta' },
			filter('q', a.ip, 'Alertes de cette adresse'),
			filter('host', a.host, 'Alertes de cette machine'),
			filter('rule', a.rule, 'Alertes de cette règle')));
}

async function unban(ip, name, button) {
	if (!confirm(`Débloquer ${name} ?`)) return;
	button.disabled = true;
	try {
		const r = await fetch('/api/unban', { method: 'POST', body: new URLSearchParams({ ip }) });
		if (r.status === 401) { location.href = '/login'; return; }
		if (!r.ok) throw new Error((await r.text()).trim() || 'erreur ' + r.status);
		notice((await r.json()).message);
	} catch (e) {
		notice('Déblocage impossible : ' + e.message, true);
		button.disabled = false;
	}
	refresh();
}

// --- Filtres

function options(id, all, values, current) {
	if (current && !values.includes(current)) values = [...values, current].sort();
	const wanted = ['', ...values];
	const s = $(id);
	if (wanted.join('\n') !== [...s.options].map((o) => o.value).join('\n')) {
		s.replaceChildren(...wanted.map((v) => el('option', { value: v, textContent: v || all })));
	}
	s.value = current;
}

function filterBar(res, filters) {
	options('f-host', 'Toutes', res.hosts, filters.host);
	options('f-rule', 'Toutes', res.rule_names, filters.rule);
	const hidden = res.counts.reduce((a, b) => a + b, 0) - res.total;
	const parts = [plural(res.total, 'alerte', 'alertes')];
	if (res.total > res.alerts.length && res.alerts.length > 1) parts[0] += `, ${number.format(res.alerts.length)} affichées`;
	if (res.oldest && new Date(res.oldest) > new Date(res.buckets[0].start)) parts.push(`l'historique commence le ${dayTime.format(new Date(res.oldest))}`);
	$('count').replaceChildren(parts.join(', ') + '. ');
	if (hidden) {
		const b = el('button', { type: 'button', textContent: 'Les afficher' });
		b.addEventListener('click', () => { location.hash = link(route().screen, { ...route().filters, min: 'info' }); });
		$('count').append(`${number.format(hidden)} moins graves ${hidden > 1 ? 'sont masquées' : 'est masquée'}. `, b);
	}
}

const FIELDS = { days: 'f-days', min: 'f-min', host: 'f-host', rule: 'f-rule', q: 'f-q' };

function applyFilters() {
	const filters = {};
	for (const [k, id] of Object.entries(FIELDS)) filters[k] = $(id).value;
	history.replaceState(null, '', link(route().screen, filters));
	limit = PAGE;
	show();
}

let typing;
$('filters').addEventListener('input', (e) => {
	clearTimeout(typing);
	typing = setTimeout(applyFilters, e.target.id === 'f-q' ? 300 : 0);
});
$('filters').addEventListener('submit', (e) => { e.preventDefault(); applyFilters(); });
$('clear').addEventListener('click', () => { location.hash = link(route().screen, DEFAULTS); });
$('more').addEventListener('click', () => { limit += PAGE; refresh(); });

// --- Graphique : une bande par gravité, chacune avec son échelle. Empilées, les
// informations, très nombreuses, écraseraient les alertes critiques.

const chart = {
	buckets: [], levels: [], hourly: false, at: -1,
	PLOT: 88, BAND: 136, LEFT: 44, TOP: 30,

	show(buckets, levels, hourly) {
		Object.assign(this, { buckets, levels, hourly });
		if (this.at >= buckets.length) this.at = -1;
		this.draw();
		$('figures').tHead.replaceChildren(el('tr', {}, el('th', { textContent: hourly ? 'Heure' : 'Jour' }),
			...levels.map((l) => el('th', { className: 'n', textContent: PLURALS[l] }))));
		$('figures').tBodies[0].replaceChildren(...buckets.map((b) => el('tr', {}, el('td', { textContent: this.name(b) }),
			...levels.map((l) => el('td', { className: 'n', textContent: number.format(b.n[LEVELS.indexOf(l)]) })))).reverse());
	},

	// La date est celle du serveur, quel que soit le fuseau du navigateur.
	name(b, short = false) {
		const [, y, m, d, h] = b.start.match(/^(\d+)-(\d+)-(\d+)T(\d+)/);
		if (this.hourly) return short ? `${h} h` : `${d}/${m}, ${h} h à ${String((+h + 1) % 24).padStart(2, '0')} h`;
		return short ? `${d}/${m}` : longDay.format(new Date(y, m - 1, d));
	},

	draw() {
		const box = $('chart'), width = box.clientWidth;
		if (!width || !this.buckets.length) return;
		const { PLOT, BAND, LEFT, TOP } = this, count = this.buckets.length;
		const step = (width - LEFT) / count, bar = Math.max(1, Math.min(24, step - 2));
		const height = BAND * this.levels.length + 22;
		const root = svg('svg', { height, viewBox: `0 0 ${width} ${height}` });
		this.slot = svg('rect', { class: 'slot', y: 0, width: step, height: height - 22, visibility: 'hidden' });
		root.append(this.slot);
		this.levels.forEach((level, row) => {
			const i = LEVELS.indexOf(level), top = row * BAND + TOP, base = top + PLOT;
			const values = this.buckets.map((b) => b.n[i]), max = nice(Math.max(...values));
			const g = svg('g', { class: 's-' + level });
			g.append(svg('use', { href: '#' + level, x: LEFT, y: top - 23, width: 14, height: 14 }),
				svg('text', { class: 'name', x: LEFT + 20, y: top - 11 }, `${PLURALS[level]} : ${number.format(values.reduce((a, b) => a + b, 0))}`));
			for (const t of max % 2 ? [0, max] : [0, max / 2, max]) {
				const y = Math.round(base - PLOT * t / max) + .5;
				g.append(svg('line', { class: t ? 'grid' : 'base', x1: LEFT, x2: width, y1: y, y2: y }),
					svg('text', { x: LEFT - 8, y: y + 4, 'text-anchor': 'end' }, number.format(t)));
			}
			values.forEach((v, k) => {
				if (!v) return;
				const h = Math.max(2, PLOT * v / max), r = Math.min(4, bar / 2, h), x = LEFT + k * step + (step - bar) / 2;
				g.append(svg('path', { class: 'col', d: `M${x} ${base}v${r - h}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}v${h - r}z` }));
			});
			root.append(g);
		});
		const every = Math.ceil(52 / step);
		for (let k = count - 1; k >= 0; k -= every) {
			const x = LEFT + (k + .5) * step;
			if (x < LEFT + 12) break;
			root.append(svg('text', { x: Math.min(x, width - 18), y: height - 4, 'text-anchor': 'middle' }, this.name(this.buckets[k], true)));
		}
		this.step = step;
		box.replaceChildren(root);
		this.point(this.at);
	},

	point(k) {
		this.at = k;
		const tip = $('tip');
		tip.hidden = k < 0;
		this.slot.setAttribute('visibility', k < 0 ? 'hidden' : 'visible');
		if (k < 0) return;
		const b = this.buckets[k], x = this.LEFT + k * this.step;
		this.slot.setAttribute('x', x);
		tip.replaceChildren(el('div', { textContent: this.name(b) }),
			...this.levels.map((l) => el('div', {}, icon(l), el('b', { textContent: number.format(b.n[LEVELS.indexOf(l)]) }), PLURALS[l])));
		const right = x + this.step + 10;
		tip.style.left = `${right + tip.offsetWidth > $('chart').clientWidth ? Math.max(0, x - tip.offsetWidth - 10) : right}px`;
		tip.style.top = `${$('chart').offsetTop + 28}px`;
	},
};

function nice(max) {
	for (let p = 1; ; p *= 10) for (const m of [1, 2, 4, 5, 6, 8]) if (max <= m * p) return m * p;
}

$('chart').addEventListener('pointermove', (e) => {
	const x = e.clientX - $('chart').getBoundingClientRect().left - chart.LEFT;
	chart.point(x < 0 ? -1 : Math.min(chart.buckets.length - 1, Math.floor(x / chart.step)));
});
$('chart').addEventListener('pointerleave', () => chart.point(-1));
$('chart').addEventListener('focus', () => { if (chart.at < 0 && $('chart').matches(':focus-visible')) chart.point(chart.buckets.length - 1); });
$('chart').addEventListener('blur', () => chart.point(-1));
$('chart').addEventListener('keydown', (e) => {
	const move = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
	if (!move) return;
	e.preventDefault();
	chart.point(Math.max(0, Math.min(chart.buckets.length - 1, chart.at + move)));
});
new ResizeObserver(() => chart.draw()).observe($('chart'));

// --- Navigation

let screenShown = '';
function show() {
	const { screen, filters } = route();
	for (const s of SCREENS) $('screen-' + s).hidden = s !== screen; // « #etat » ne doit désigner aucun élément, sinon la page défile
	const filtered = screen === 'alertes' || screen === 'tendances';
	$('filters').hidden = $('count').hidden = !filtered;
	for (const a of document.querySelectorAll('nav a')) {
		const name = a.hash.slice(1).split('?')[0];
		if (name === screen) a.setAttribute('aria-current', 'page');
		else a.removeAttribute('aria-current');
		// Les filtres suivent entre les alertes et les tendances.
		if (name === 'alertes' || name === 'tendances') a.href = link(name, filters);
	}
	for (const [k, id] of Object.entries(FIELDS)) {
		if (k === 'host' || k === 'rule') options(id, 'Toutes', [...$(id).options].map((o) => o.value).filter(Boolean), filters[k]);
		else if ($(id) !== document.activeElement || k !== 'q') $(id).value = filters[k];
	}
	document.title = document.querySelector('nav a[aria-current]').textContent + ' · IDSLite';
	if (screenShown !== screen) { screenShown = screen; scrollTo(0, 0); }
	refresh();
}

addEventListener('hashchange', () => { limit = PAGE; show(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
// Redessiner ferait perdre le texte sélectionné et la position au clavier.
const busy = () => !getSelection().isCollapsed || document.querySelector('main section :focus-visible, #count :focus-visible');
setInterval(() => { if (!document.hidden && !busy()) refresh(); }, 30000);
show();
