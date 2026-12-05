
// ==========================================
// ARCADE-ZONE - SERVEUR PRINCIPAL
// Compatible Render
// Fichiers à la racine : index.html, server.js, package.json
// ==========================================

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const session = require('express-session');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = Number(process.env.PORT) || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'database.json');

const SESSION_SECRET = process.env.SESSION_SECRET ||
    (!IS_PRODUCTION ? 'dev-secret-change-this-before-deploying' : '');

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

if (!SESSION_SECRET || !ADMIN_PASSWORD) {
    console.error('ERREUR : configure SESSION_SECRET et ADMIN_PASSWORD.');
    process.exit(1);
}

app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '2mb' }));

// ==========================================
// SESSIONS ADMIN
// ==========================================

app.use(session({
    name: 'arcade.sid',
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: IS_PRODUCTION,
        sameSite: 'lax',
        maxAge: 8 * 60 * 60 * 1000
    }
}));

// ==========================================
// BASE DE DONNÉES
// ==========================================

const emptyDatabase = () => ({
    games: [],
    ads: [],
    announcement: ''
});

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadDatabase() {
    try {
        if (!fs.existsSync(DB_FILE)) {
            fs.writeFileSync(
                DB_FILE,
                JSON.stringify(emptyDatabase(), null, 2)
            );
        }

        const data = JSON.parse(
            fs.readFileSync(DB_FILE, 'utf8')
        );

        return {
            games: Array.isArray(data.games) ? data.games : [],
            ads: Array.isArray(data.ads) ? data.ads : [],
            announcement: typeof data.announcement === 'string'
                ? data.announcement
                : ''
        };

    } catch (error) {
        console.error('Erreur base de données :', error);
        return emptyDatabase();
    }
}

let database = loadDatabase();

function saveDatabase() {
    const tempFile = DB_FILE + '.tmp';

    fs.writeFileSync(
        tempFile,
        JSON.stringify(database, null, 2)
    );

    fs.renameSync(tempFile, DB_FILE);
}

// ==========================================
// SÉCURITÉ
// ==========================================

function sameOrigin(req, res, next) {
    const origin = req.get('origin');

    if (!origin) return next();

    try {
        if (new URL(origin).host !== req.get('host')) {
            return res.status(403).json({
                error: 'Origine refusée.'
            });
        }
    } catch {
        return res.status(403).json({
            error: 'Origine invalide.'
        });
    }

    next();
}

function requireAdmin(req, res, next) {
    if (req.session && req.session.isAdmin === true) {
        return next();
    }

    res.status(401).json({
        error: 'Connexion administrateur requise.'
    });
}

const attempts = new Map();

function loginRateLimit(req, res, next) {
    const key = req.ip;
    const entry = attempts.get(key);

    if (entry && entry.blockedUntil > Date.now()) {
        return res.status(429).json({
            error: 'Trop de tentatives. Réessaie dans 5 minutes.'
        });
    }

    if (entry && entry.blockedUntil <= Date.now()) {
        attempts.delete(key);
    }

    next();
}

function passwordIsValid(input) {
    const expected = Buffer.from(
        crypto.createHash('sha256')
            .update(ADMIN_PASSWORD)
            .digest('hex')
    );

    const received = Buffer.from(
        crypto.createHash('sha256')
            .update(input)
            .digest('hex')
    );

    return expected.length === received.length &&
        crypto.timingSafeEqual(expected, received);
}

// ==========================================
// ROUTES PUBLIQUES
// ==========================================

app.get('/health', (req, res) => {
    res.json({ status: 'ok' });
});

app.get('/api/games', (req, res) => {
    res.json({
        games: database.games.filter(game => !game.maintenance)
    });
});

app.get('/api/announcement', (req, res) => {
    res.json({
        announcement: database.announcement
    });
});

app.get('/api/ads/random', (req, res) => {
    if (!database.ads.length) {
        return res.json({ ad: null });
    }

    const ad = database.ads[
        Math.floor(Math.random() * database.ads.length)
    ];

    res.json({ ad });
});

// ==========================================
// CONNEXION ADMIN
// ==========================================

app.post(
    '/api/admin/login',
    sameOrigin,
    loginRateLimit,
    (req, res) => {
        const password =
            typeof req.body.password === 'string'
                ? req.body.password
                : '';

        if (!passwordIsValid(password)) {
            const entry = attempts.get(req.ip) || {
                count: 0,
                blockedUntil: 0
            };

            entry.count++;

            if (entry.count >= 5) {
                entry.count = 0;
                entry.blockedUntil = Date.now() + 5 * 60 * 1000;
            }

            attempts.set(req.ip, entry);

            return res.status(401).json({
                error: 'Mot de passe incorrect.'
            });
        }

        attempts.delete(req.ip);

        req.session.regenerate(error => {
            if (error) {
                return res.status(500).json({
                    error: 'Impossible de créer la session.'
                });
            }

            req.session.isAdmin = true;

            req.session.save(saveError => {
                if (saveError) {
                    return res.status(500).json({
                        error: 'Impossible de sauvegarder la session.'
                    });
                }

                res.json({ success: true });
            });
        });
    }
);

app.get('/api/admin/check', (req, res) => {
    res.json({
        authenticated: req.session?.isAdmin === true
    });
});

app.post(
    '/api/admin/logout',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        req.session.destroy(() => {
            res.clearCookie('arcade.sid', {
                httpOnly: true,
                secure: IS_PRODUCTION,
                sameSite: 'lax'
            });

            res.json({ success: true });
        });
    }
);

// ==========================================
// GESTION DES JEUX
// ==========================================

app.get('/api/admin/games', requireAdmin, (req, res) => {
    res.json({ games: database.games });
});

app.post(
    '/api/admin/games',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const body = req.body || {};

        if (
            typeof body.title !== 'string' ||
            !body.title.trim()
        ) {
            return res.status(400).json({
                error: 'Le nom du jeu est obligatoire.'
            });
        }

        const game = {
            id: crypto.randomUUID(),
            title: body.title.trim().slice(0, 100),
            description: typeof body.description === 'string'
                ? body.description.slice(0, 1000)
                : '',
            category: typeof body.category === 'string'
                ? body.category.slice(0, 60)
                : 'Autre',
            cover: typeof body.cover === 'string'
                ? body.cover.slice(0, 2000)
                : '',
            html: typeof body.html === 'string' ? body.html : '',
            css: typeof body.css === 'string' ? body.css : '',
            js: typeof body.js === 'string' ? body.js : '',
            maintenance: Boolean(body.maintenance),
            createdAt: new Date().toISOString()
        };

        database.games.push(game);
        saveDatabase();

        res.status(201).json({
            success: true,
            game
        });
    }
);

app.put(
    '/api/admin/games/:id',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const game = database.games.find(
            item => item.id === req.params.id
        );

        if (!game) {
            return res.status(404).json({
                error: 'Jeu introuvable.'
            });
        }

        const body = req.body || {};

        for (const field of [
            'title',
            'description',
            'category',
            'cover',
            'html',
            'css',
            'js'
        ]) {
            if (typeof body[field] === 'string') {
                game[field] = body[field];
            }
        }

        if (typeof body.maintenance === 'boolean') {
            game.maintenance = body.maintenance;
        }

        game.title = String(game.title || '')
            .trim()
            .slice(0, 100);

        if (!game.title) {
            return res.status(400).json({
                error: 'Le nom du jeu est obligatoire.'
            });
        }

        game.updatedAt = new Date().toISOString();

        saveDatabase();

        res.json({
            success: true,
            game
        });
    }
);

app.patch(
    '/api/admin/games/:id/maintenance',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const game = database.games.find(
            item => item.id === req.params.id
        );

        if (!game) {
            return res.status(404).json({
                error: 'Jeu introuvable.'
            });
        }

        if (typeof req.body.maintenance !== 'boolean') {
            return res.status(400).json({
                error: 'Valeur de maintenance invalide.'
            });
        }

        game.maintenance = req.body.maintenance;

        saveDatabase();

        res.json({
            success: true,
            game
        });
    }
);

app.delete(
    '/api/admin/games/:id',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const before = database.games.length;

        database.games = database.games.filter(
            game => game.id !== req.params.id
        );

        if (before === database.games.length) {
            return res.status(404).json({
                error: 'Jeu introuvable.'
            });
        }

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// ANNONCE
// ==========================================

app.get(
    '/api/admin/announcement',
    requireAdmin,
    (req, res) => {
        res.json({
            announcement: database.announcement
        });
    }
);

app.put(
    '/api/admin/announcement',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        if (typeof req.body.announcement !== 'string') {
            return res.status(400).json({
                error: 'Annonce invalide.'
            });
        }

        database.announcement =
            req.body.announcement.slice(0, 2000);

        saveDatabase();

        res.json({
            success: true,
            announcement: database.announcement
        });
    }
);

app.delete(
    '/api/admin/announcement',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        database.announcement = '';

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// PUBLICITÉS
// ==========================================

app.get(
    '/api/admin/ads',
    requireAdmin,
    (req, res) => {
        res.json({ ads: database.ads });
    }
);

app.post(
    '/api/admin/ads',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const body = req.body || {};

        if (
            typeof body.title !== 'string' ||
            !body.title.trim()
        ) {
            return res.status(400).json({
                error: 'Le titre de la publicité est obligatoire.'
            });
        }

        const ad = {
            id: crypto.randomUUID(),
            title: body.title.trim().slice(0, 100),
            text: typeof body.text === 'string'
                ? body.text.slice(0, 1000)
                : '',
            image: typeof body.image === 'string'
                ? body.image.slice(0, 2000)
                : '',
            link: typeof body.link === 'string'
                ? body.link.slice(0, 2000)
                : ''
        };

        database.ads.push(ad);
        saveDatabase();

        res.status(201).json({
            success: true,
            ad
        });
    }
);

app.delete(
    '/api/admin/ads/:id',
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const before = database.ads.length;

        database.ads = database.ads.filter(
            ad => ad.id !== req.params.id
        );

        if (before === database.ads.length) {
            return res.status(404).json({
                error: 'Publicité introuvable.'
            });
        }

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// INTERFACE ADMIN INTÉGRÉE
// Aucun fichier admin.html nécessaire
// ==========================================

const ADMIN_PAGE = `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Arcade-Zone | Administration</title>

<style>
:root {
    color-scheme: dark;
    --bg: #090811;
    --panel: #151322;
    --purple: #8b5cf6;
    --text: #f4f0ff;
    --muted: #aaa2bd;
    --line: #302944;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background:
        radial-gradient(circle at 20% 0%, #24163d, transparent 38%),
        var(--bg);
    color: var(--text);
    font: 15px Arial, sans-serif;
    min-height: 100vh;
}

.wrap {
    max-width: 1100px;
    margin: auto;
    padding: 28px 18px;
}

.top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 24px;
}

.brand {
    font-size: 23px;
    font-weight: 800;
}

.brand span {
    color: #b69aff;
}

.card {
    background: rgba(21,19,34,.96);
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 22px;
    margin-bottom: 18px;
}

.login {
    max-width: 430px;
    margin: 9vh auto;
}

.hidden {
    display: none !important;
}

h1 {
    font-size: 25px;
    margin: 0 0 8px;
}

h2 {
    font-size: 19px;
    margin: 0 0 16px;
}

.muted {
    color: var(--muted);
}

label {
    display: block;
    margin: 13px 0 6px;
}

input, textarea {
    width: 100%;
    padding: 12px;
    border-radius: 9px;
    border: 1px solid var(--line);
    background: #0d0b16;
    color: white;
    font: inherit;
}

textarea {
    min-height: 100px;
    resize: vertical;
}

textarea.code {
    font-family: Consolas, monospace;
    min-height: 130px;
}

button {
    border: 0;
    border-radius: 9px;
    padding: 11px 15px;
    background: var(--purple);
    color: white;
    font-weight: 700;
    cursor: pointer;
}

button.secondary {
    background: #302944;
}

button.danger {
    background: #8f2638;
}

.row {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
}

.row > * {
    flex: 1;
}

.tabs {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 18px;
}

.tab.active {
    background: #a78bfa;
    color: #170e2b;
}

.item {
    border: 1px solid var(--line);
    background: #100e1a;
    border-radius: 12px;
    padding: 14px;
    margin: 10px 0;
}

.itemhead {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    align-items: center;
}

.status {
    font-size: 12px;
    color: #c4b5fd;
}

.msg {
    min-height: 22px;
    margin-top: 12px;
    color: #fca5a5;
}

.msg.ok {
    color: #86efac;
}

.small {
    font-size: 13px;
}

.grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
}

@media(max-width:650px) {
    .grid {
        grid-template-columns: 1fr;
    }

    .top {
        align-items: flex-start;
        flex-direction: column;
    }
}
</style>
</head>

<body>
<main class="wrap">

<div class="top">
    <div class="brand">
        ARCADE<span>-ZONE</span>
        <small class="muted">/ ADMIN</small>
    </div>

    <a href="/" class="muted">← Retour au site</a>
</div>

<section id="login" class="card login">
    <h1>Administration</h1>
    <p class="muted">Connecte-toi pour gérer ton site.</p>

    <form id="loginForm">
        <label>Mot de passe administrateur</label>
        <input
            id="password"
            type="password"
            autocomplete="current-password"
            required
        >

        <p>
            <button type="submit">Se connecter</button>
        </p>
    </form>

    <div id="loginMsg" class="msg"></div>
</section>

<section id="dashboard" class="hidden">

    <div class="card">
        <div class="itemhead">
            <div>
                <h1>Tableau de bord</h1>
                <p class="muted">Gestion d'Arcade-Zone</p>
            </div>

            <button id="logout" class="secondary">
                Déconnexion
            </button>
        </div>
    </div>

    <div class="tabs">
        <button class="tab active" data-tab="games">Jeux</button>
        <button class="tab secondary" data-tab="announcement">Annonce</button>
        <button class="tab secondary" data-tab="ads">Publicités</button>
    </div>

    <section id="tab-games" class="card">

        <h2>Ajouter un jeu</h2>

        <form id="gameForm">

            <div class="grid">
                <div>
                    <label>Nom du jeu *</label>
                    <input name="title" required maxlength="100">
                </div>

                <div>
                    <label>Catégorie</label>
                    <input name="category" placeholder="Arcade, réflexion...">
                </div>
            </div>

            <label>Description</label>
            <textarea name="description"></textarea>

            <label>URL de l'image de couverture</label>
            <input name="cover" placeholder="https://...">

            <label>Code HTML du jeu</label>
            <textarea class="code" name="html"></textarea>

            <label>CSS</label>
            <textarea class="code" name="css"></textarea>

            <label>JavaScript</label>
            <textarea class="code" name="js"></textarea>

            <p>
                <button type="submit">Ajouter le jeu</button>
            </p>
        </form>

        <h2>Jeux enregistrés</h2>
        <div id="gamesList" class="muted">Chargement...</div>

    </section>

    <section id="tab-announcement" class="card hidden">

        <h2>Annonce du site</h2>

        <p class="muted">
            Gère ici le texte de ton annonce.
        </p>

        <textarea
            id="announcement"
            placeholder="Écris ton annonce..."
        ></textarea>

        <p class="row">
            <button id="saveAnnouncement">Publier l'annonce</button>
            <button id="deleteAnnouncement" class="danger">Supprimer</button>
        </p>

    </section>

    <section id="tab-ads" class="card hidden">

        <h2>Ajouter une publicité</h2>

        <form id="adForm">

            <label>Titre *</label>
            <input name="title" required>

            <label>Texte</label>
            <textarea name="text"></textarea>

            <label>URL de l'image</label>
            <input name="image" placeholder="https://...">

            <label>Lien au clic</label>
            <input name="link" placeholder="https://...">

            <p>
                <button type="submit">Ajouter la publicité</button>
            </p>
        </form>

        <h2>Publicités enregistrées</h2>
        <div id="adsList" class="muted">Chargement...</div>

    </section>

    <div id="dashMsg" class="msg"></div>

</section>
</main>

<script>
const $ = selector => document.querySelector(selector);

const loginBox = $('#login');
const dash = $('#dashboard');

async function api(url, options = {}) {
    const response = await fetch(url, {
        credentials: 'same-origin',
        headers: {
            'Content-Type': 'application/json',
            ...(options.headers || {})
        },
        ...options
    });

    let data = {};

    try {
        data = await response.json();
    } catch {}

    if (!response.ok) {
        throw new Error(data.error || 'Erreur HTTP ' + response.status);
    }

    return data;
}

function message(text, ok = false) {
    const el = $('#dashMsg');
    el.textContent = text;
    el.className = 'msg' + (ok ? ' ok' : '');
}

function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, c => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    }[c]));
}

async function loadGames() {
    const { games } = await api('/api/admin/games');

    $('#gamesList').innerHTML = games.length
        ? games.map(g => `
            <div class="item">
                <div class="itemhead">
                    <strong>${esc(g.title)}</strong>
                    <span class="status">
                        ${g.maintenance ? 'En maintenance' : 'Publié'}
                    </span>
                </div>

                <p class="muted small">
                    ${esc(g.category || 'Autre')} ·
                    ${esc(g.description || '')}
                </p>

                <div class="row">
                    <button
                        class="secondary"
                        data-maint="${g.id}"
                        data-value="${!g.maintenance}"
                    >
                        ${g.maintenance
                            ? 'Remettre en ligne'
                            : 'Mettre en maintenance'}
                    </button>

                    <button
                        class="danger"
                        data-delete-game="${g.id}"
                    >
                        Supprimer
                    </button>
                </div>
            </div>
        `).join('')
        : 'Aucun jeu ajouté.';
}

async function loadAds() {
    const { ads } = await api('/api/admin/ads');

    $('#adsList').innerHTML = ads.length
        ? ads.map(a => `
            <div class="item">
                <div class="itemhead">
                    <strong>${esc(a.title)}</strong>

                    <button
                        class="danger"
                        data-delete-ad="${a.id}"
                    >
                        Supprimer
                    </button>
                </div>

                <p class="muted small">${esc(a.text || '')}</p>
            </div>
        `).join('')
        : 'Aucune publicité.';
}

async function loadAll() {
    const [announcement] = await Promise.all([
        api('/api/admin/announcement'),
        loadGames(),
        loadAds()
    ]);

    $('#announcement').value =
        announcement.announcement || '';
}

async function showDashboard() {
    loginBox.classList.add('hidden');
    dash.classList.remove('hidden');

    try {
        await loadAll();
    } catch (error) {
        message(error.message);
    }
}

async function check() {
    try {
        const result = await api('/api/admin/check');

        if (result.authenticated) {
            await showDashboard();
        }
    } catch {}
}

// CONNEXION

$('#loginForm').addEventListener('submit', async event => {
    event.preventDefault();

    $('#loginMsg').textContent = 'Connexion...';

    try {
        await api('/api/admin/login', {
            method: 'POST',
            body: JSON.stringify({
                password: $('#password').value
            })
        });

        $('#password').value = '';

        await showDashboard();

    } catch (error) {
        $('#loginMsg').textContent = error.message;
    }
});

// DÉCONNEXION

$('#logout').addEventListener('click', async () => {
    try {
        await api('/api/admin/logout', {
            method: 'POST'
        });

        dash.classList.add('hidden');
        loginBox.classList.remove('hidden');

    } catch (error) {
        message(error.message);
    }
});

// ONGLETS

document.querySelectorAll('.tab').forEach(button => {
    button.addEventListener('click', () => {

        document.querySelectorAll('.tab').forEach(tab => {
            tab.classList.toggle('active', tab === button);
        });

        ['games', 'announcement', 'ads'].forEach(name => {
            $('#tab-' + name).classList.toggle(
                'hidden',
                name !== button.dataset.tab
            );
        });
    });
});

// AJOUTER UN JEU

$('#gameForm').addEventListener('submit', async event => {
    event.preventDefault();

    const body = Object.fromEntries(
        new FormData(event.target).entries()
    );

    try {
        await api('/api/admin/games', {
            method: 'POST',
            body: JSON.stringify(body)
        });

        event.target.reset();

        await loadGames();

        message('Jeu ajouté.', true);

    } catch (error) {
        message(error.message);
    }
});

// AJOUTER UNE PUBLICITÉ

$('#adForm').addEventListener('submit', async event => {
    event.preventDefault();

    const body = Object.fromEntries(
        new FormData(event.target).entries()
    );

    try {
        await api('/api/admin/ads', {
            method: 'POST',
            body: JSON.stringify(body)
        });

        event.target.reset();

        await loadAds();

        message('Publicité ajoutée.', true);

    } catch (error) {
        message(error.message);
    }
});

// ANNONCE

$('#saveAnnouncement').addEventListener('click', async () => {
    try {
        await api('/api/admin/announcement', {
            method: 'PUT',
            body: JSON.stringify({
                announcement: $('#announcement').value
            })
        });

        message('Annonce enregistrée.', true);

    } catch (error) {
        message(error.message);
    }
});

$('#deleteAnnouncement').addEventListener('click', async () => {
    try {
        await api('/api/admin/announcement', {
            method: 'DELETE'
        });

        $('#announcement').value = '';

        message('Annonce supprimée.', true);

    } catch (error) {
        message(error.message);
    }
});

// SUPPRESSIONS ET MAINTENANCE

document.addEventListener('click', async event => {

    const maintenance = event.target.closest('[data-maint]');
    const deleteGame = event.target.closest('[data-delete-game]');
    const deleteAd = event.target.closest('[data-delete-ad]');

    try {

        if (maintenance) {
            await api(
                '/api/admin/games/' +
                maintenance.dataset.maint +
                '/maintenance',
                {
                    method: 'PATCH',
                    body: JSON.stringify({
                        maintenance:
                            maintenance.dataset.value === 'true'
                    })
                }
            );

            await loadGames();

            message('Statut modifié.', true);
        }

        if (deleteGame && confirm('Supprimer ce jeu ?')) {
            await api(
                '/api/admin/games/' +
                deleteGame.dataset.deleteGame,
                { method: 'DELETE' }
            );

            await loadGames();

            message('Jeu supprimé.', true);
        }

        if (deleteAd && confirm('Supprimer cette publicité ?')) {
            await api(
                '/api/admin/ads/' +
                deleteAd.dataset.deleteAd,
                { method: 'DELETE' }
            );

            await loadAds();

            message('Publicité supprimée.', true);
        }

    } catch (error) {
        message(error.message);
    }
});

check();
</script>

</body>
</html>`;

// ==========================================
// PAGES DU SITE
// ==========================================

// IMPORTANT : /admin utilise directement ADMIN_PAGE.
// Aucun fichier admin.html n'est nécessaire.

app.get('/admin', (req, res) => {
    res.status(200).type('html').send(ADMIN_PAGE);
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// Empêcher l'accès direct à certains fichiers internes.

app.use((req, res, next) => {
    const blocked = new Set([
        '/server.js',
        '/package.json',
        '/database.json'
    ]);

    if (
        blocked.has(req.path) ||
        req.path.startsWith('/data/')
    ) {
        return res.sendStatus(404);
    }

    next();
});

app.use(express.static(__dirname, {
    index: false,
    dotfiles: 'ignore'
}));

app.use((req, res) => {
    res.status(404).send('Page introuvable.');
});

// ==========================================
// MULTIJOUEUR
// ==========================================

const rooms = new Map();

const ALLOWED_GAMES = new Set([
    'boxing',
    'slide',
    'morpion'
]);

function makeCode() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

    let code;

    do {
        code = Array.from(
            { length: 4 },
            () => chars[crypto.randomInt(chars.length)]
        ).join('');
    } while (rooms.has(code));

    return code;
}

function cleanName(value, fallback) {
    if (typeof value !== 'string') {
        return fallback;
    }

    return value
        .trim()
        .replace(/[<>]/g, '')
        .slice(0, 16) || fallback;
}

function roomPayload(room) {
    return {
        game: room.game,
        players: room.players.map(player => player.name)
    };
}

function hasWinningLine(board) {
    const lines = [
        [0, 1, 2],
        [3, 4, 5],
        [6, 7, 8],
        [0, 3, 6],
        [1, 4, 7],
        [2, 5, 8],
        [0, 4, 8],
        [2, 4, 6]
    ];

    return lines.some(([a, b, c]) =>
        board[a] &&
        board[a] === board[b] &&
        board[a] === board[c]
    );
}

io.on('connection', socket => {

    // CRÉER UN SALON

    socket.on('create-room', (payload = {}) => {

        const game = payload.game;

        if (!ALLOWED_GAMES.has(game)) {
            return socket.emit('room-error', 'Jeu inconnu.');
        }

        const code = makeCode();

        const room = {
            code,
            game,
            players: [{
                id: socket.id,
                name: cleanName(payload.name, 'Joueur 1')
            }],
            board: Array(9).fill(null),
            turn: 0,
            scores: [0, 0],
            resetTimer: null
        };

        rooms.set(code, room);

        socket.join(code);
        socket.data.room = code;
        socket.data.playerIndex = 0;

        socket.emit('room-created', { code });
    });

    // REJOINDRE UN SALON

    socket.on('join-room', (payload = {}) => {

        const code = typeof payload.code === 'string'
            ? payload.code.trim().toUpperCase()
            : '';

        const room = rooms.get(code);

        if (!room) {
            return socket.emit(
                'room-error',
                'Code de salon introuvable.'
            );
        }

        if (room.players.length >= 2) {
            return socket.emit(
                'room-error',
                'Ce salon est déjà complet.'
            );
        }

        room.players.push({
            id: socket.id,
            name: cleanName(payload.name, 'Joueur 2')
        });

        socket.join(code);
        socket.data.room = code;
        socket.data.playerIndex = 1;

        socket.emit('room-joined', roomPayload(room));

        io.to(code)
            .except(socket.id)
            .emit('player-joined', roomPayload(room));
    });

    // COUP DE MORPION

    socket.on('morpion-move', (payload = {}) => {

        const room = rooms.get(socket.data.room);
        const index = payload.index;

        if (!room || room.game !== 'morpion' || room.resetTimer) {
            return;
        }

        if (
            !Number.isInteger(index) ||
            index < 0 ||
            index > 8
        ) {
            return;
        }

        const playerIndex = socket.data.playerIndex;

        if (
            playerIndex !== room.turn ||
            room.board[index] !== null
        ) {
            return;
        }

        room.board[index] = playerIndex === 0 ? 'X' : 'O';

        if (
            hasWinningLine(room.board) ||
            room.board.every(Boolean)
        ) {
            const won = hasWinningLine(room.board);

            if (won) {
                room.scores[playerIndex]++;
            }

            io.to(room.code).emit('morpion-result', {
                board: room.board,
                scores: room.scores,
                message: won
                    ? '🏆 ' + room.players[playerIndex].name +
                      ' remporte cette manche !'
                    : 'Match nul !'
            });

            room.resetTimer = setTimeout(() => {

                room.board = Array(9).fill(null);
                room.turn = 0;
                room.resetTimer = null;

                io.to(room.code).emit('morpion-update', {
                    board: room.board,
                    turn: room.turn,
                    scores: room.scores
                });

            }, won ? 1800 : 1500);

        } else {

            room.turn = 1 - room.turn;

            io.to(room.code).emit('morpion-update', {
                board: room.board,
                turn: room.turn,
                scores: room.scores
            });
        }
    });

    // DÉCONNEXION

    socket.on('disconnect', () => {

        const code = socket.data.room;
        const room = rooms.get(code);

        if (!room) return;

        if (room.resetTimer) {
            clearTimeout(room.resetTimer);
        }

        io.to(code).emit(
            'room-error',
            'Un joueur a quitté le salon. Reviens à l’accueil pour recommencer.'
        );

        rooms.delete(code);
    });

});

// ==========================================
// DÉMARRAGE
// ==========================================

server.listen(PORT, '0.0.0.0', () => {

    console.log('================================');
    console.log('ARCADE-ZONE EST EN LIGNE');
    console.log('Port : ' + PORT);
    console.log('Administration : /admin');
    console.log('Base de données : ' + DB_FILE);
    console.log('================================');

});
