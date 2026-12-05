
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const session = require('express-session');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ==========================================
// CONFIGURATION
// ==========================================

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'database.json');

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD || !SESSION_SECRET) {
    console.error('ERREUR : ADMIN_PASSWORD ou SESSION_SECRET manquant.');
    process.exit(1);
}

if (!fs.existsSync(PUBLIC_DIR)) {
    console.error('ERREUR : Le dossier public est introuvable.');
    process.exit(1);
}

if (!fs.existsSync(path.join(PUBLIC_DIR, 'index.html'))) {
    console.error('ERREUR : public/index.html est introuvable.');
    process.exit(1);
}

if (!fs.existsSync(path.join(PUBLIC_DIR, 'admin.html'))) {
    console.error('ERREUR : public/admin.html est introuvable.');
    process.exit(1);
}

app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: false }));

// ==========================================
// SESSIONS ADMINISTRATEUR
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

const defaultDatabase = {
    games: [],
    ads: [],
    announcement: ''
};

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadDatabase() {
    try {
        if (!fs.existsSync(DB_FILE)) {
            fs.writeFileSync(
                DB_FILE,
                JSON.stringify(defaultDatabase, null, 2)
            );
        }

        const data = JSON.parse(
            fs.readFileSync(DB_FILE, 'utf8')
        );

        return {
            games: Array.isArray(data.games) ? data.games : [],
            ads: Array.isArray(data.ads) ? data.ads : [],
            announcement:
                typeof data.announcement === 'string'
                    ? data.announcement
                    : ''
        };

    } catch (error) {
        console.error('Erreur de lecture de la base :', error);
        return { ...defaultDatabase };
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
// SÉCURITÉ DES ROUTES
// ==========================================

function checkOrigin(req, res, next) {
    const origin = req.get('origin');

    if (!origin) return next();

    try {
        const originHost = new URL(origin).host;

        if (originHost !== req.get('host')) {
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

function comparePassword(password) {
    const expected = crypto
        .createHash('sha256')
        .update(ADMIN_PASSWORD)
        .digest();

    const received = crypto
        .createHash('sha256')
        .update(password)
        .digest();

    return crypto.timingSafeEqual(expected, received);
}

// Limitation des tentatives de connexion

const loginAttempts = new Map();

function loginLimiter(req, res, next) {
    const entry = loginAttempts.get(req.ip);

    if (entry && entry.blockedUntil > Date.now()) {
        return res.status(429).json({
            error: 'Trop de tentatives. Réessaie dans 5 minutes.'
        });
    }

    if (entry && entry.blockedUntil <= Date.now()) {
        loginAttempts.delete(req.ip);
    }

    next();
}

// ==========================================
// ROUTES PUBLIQUES
// ==========================================

app.get('/health', (req, res) => {
    res.json({
        status: 'ok',
        service: 'Arcade-Zone'
    });
});

// Liste des jeux publiés

app.get('/api/games', (req, res) => {
    const games = database.games.filter(
        game => !game.maintenance
    );

    res.json({ games });
});

// Annonce du site

app.get('/api/announcement', (req, res) => {
    res.json({
        announcement: database.announcement
    });
});

// Publicité aléatoire

app.get('/api/ads/random', (req, res) => {
    if (database.ads.length === 0) {
        return res.json({ ad: null });
    }

    const randomIndex = crypto.randomInt(
        database.ads.length
    );

    res.json({
        ad: database.ads[randomIndex]
    });
});

// ==========================================
// CONNEXION ADMIN
// ==========================================

app.post(
    '/api/admin/login',
    checkOrigin,
    loginLimiter,
    (req, res) => {
        const password =
            typeof req.body.password === 'string'
                ? req.body.password
                : '';

        if (!comparePassword(password)) {
            const entry = loginAttempts.get(req.ip) || {
                count: 0,
                blockedUntil: 0
            };

            entry.count++;

            if (entry.count >= 5) {
                entry.count = 0;
                entry.blockedUntil =
                    Date.now() + 5 * 60 * 1000;
            }

            loginAttempts.set(req.ip, entry);

            return res.status(401).json({
                error: 'Mot de passe incorrect.'
            });
        }

        loginAttempts.delete(req.ip);

        req.session.regenerate(error => {
            if (error) {
                return res.status(500).json({
                    error: 'Erreur de session.'
                });
            }

            req.session.isAdmin = true;

            req.session.save(saveError => {
                if (saveError) {
                    return res.status(500).json({
                        error: 'Erreur de sauvegarde de session.'
                    });
                }

                res.json({ success: true });
            });
        });
    }
);

// Vérifier la connexion

app.get('/api/admin/check', (req, res) => {
    res.json({
        authenticated:
            req.session?.isAdmin === true
    });
});

// Déconnexion

app.post(
    '/api/admin/logout',
    checkOrigin,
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

// Récupérer tous les jeux

app.get(
    '/api/admin/games',
    requireAdmin,
    (req, res) => {
        res.json({
            games: database.games
        });
    }
);

// Ajouter un jeu

app.post(
    '/api/admin/games',
    checkOrigin,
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
            description:
                typeof body.description === 'string'
                    ? body.description.slice(0, 1000)
                    : '',
            category:
                typeof body.category === 'string'
                    ? body.category.slice(0, 60)
                    : 'Autre',
            cover:
                typeof body.cover === 'string'
                    ? body.cover.slice(0, 2000)
                    : '',
            html:
                typeof body.html === 'string'
                    ? body.html
                    : '',
            css:
                typeof body.css === 'string'
                    ? body.css
                    : '',
            js:
                typeof body.js === 'string'
                    ? body.js
                    : '',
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

// Modifier un jeu

app.put(
    '/api/admin/games/:id',
    checkOrigin,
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

        const fields = [
            'title',
            'description',
            'category',
            'cover',
            'html',
            'css',
            'js'
        ];

        for (const field of fields) {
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

// Activer / désactiver la maintenance

app.patch(
    '/api/admin/games/:id/maintenance',
    checkOrigin,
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
                error: 'Valeur invalide.'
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

// Supprimer un jeu

app.delete(
    '/api/admin/games/:id',
    checkOrigin,
    requireAdmin,
    (req, res) => {
        const previousLength = database.games.length;

        database.games = database.games.filter(
            game => game.id !== req.params.id
        );

        if (database.games.length === previousLength) {
            return res.status(404).json({
                error: 'Jeu introuvable.'
            });
        }

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// GESTION DE L'ANNONCE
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
    checkOrigin,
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
    checkOrigin,
    requireAdmin,
    (req, res) => {
        database.announcement = '';

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// GESTION DES PUBLICITÉS
// ==========================================

app.get(
    '/api/admin/ads',
    requireAdmin,
    (req, res) => {
        res.json({
            ads: database.ads
        });
    }
);

// Ajouter une publicité

app.post(
    '/api/admin/ads',
    checkOrigin,
    requireAdmin,
    (req, res) => {
        const body = req.body || {};

        if (
            typeof body.title !== 'string' ||
            !body.title.trim()
        ) {
            return res.status(400).json({
                error: 'Le titre est obligatoire.'
            });
        }

        const ad = {
            id: crypto.randomUUID(),
            title: body.title.trim().slice(0, 100),
            text:
                typeof body.text === 'string'
                    ? body.text.slice(0, 1000)
                    : '',
            image:
                typeof body.image === 'string'
                    ? body.image.slice(0, 2000)
                    : '',
            link:
                typeof body.link === 'string'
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

// Supprimer une publicité

app.delete(
    '/api/admin/ads/:id',
    checkOrigin,
    requireAdmin,
    (req, res) => {
        const previousLength = database.ads.length;

        database.ads = database.ads.filter(
            ad => ad.id !== req.params.id
        );

        if (database.ads.length === previousLength) {
            return res.status(404).json({
                error: 'Publicité introuvable.'
            });
        }

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// PAGES ET FICHIERS PUBLICS
// ==========================================

// Page d'accueil

app.get('/', (req, res) => {
    res.sendFile(
        path.join(PUBLIC_DIR, 'index.html')
    );
});

// Administration

app.get('/admin', (req, res) => {
    res.sendFile(
        path.join(PUBLIC_DIR, 'admin.html')
    );
});

// Servir les fichiers de public :
// CSS, JS, images, HTML et autres ressources.

app.use(express.static(PUBLIC_DIR, {
    index: false,
    dotfiles: 'ignore'
}));

// ==========================================
// ERREURS 404
// ==========================================

app.use((req, res) => {
    res.status(404).send('Page introuvable.');
});

// ==========================================
// MULTIJOUEUR
// ==========================================

const rooms = new Map();

const ALLOWED_GAMES = [
    'morpion',
    'boxing',
    'slide'
];

function generateRoomCode() {
    const characters =
        'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

    let code;

    do {
        code = '';

        for (let i = 0; i < 4; i++) {
            code += characters[
                crypto.randomInt(characters.length)
            ];
        }

    } while (rooms.has(code));

    return code;
}

function cleanPlayerName(name, fallback) {
    if (typeof name !== 'string') {
        return fallback;
    }

    return name
        .trim()
        .replace(/[<>]/g, '')
        .slice(0, 16) || fallback;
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

    return lines.some(([a, b, c]) => {
        return (
            board[a] &&
            board[a] === board[b] &&
            board[a] === board[c]
        );
    });
}

// ==========================================
// SOCKET.IO
// ==========================================

io.on('connection', socket => {

    // Créer un salon

    socket.on('create-room', (payload = {}) => {
        const game = payload.game;

        if (!ALLOWED_GAMES.includes(game)) {
            return socket.emit(
                'room-error',
                'Jeu inconnu.'
            );
        }

        const code = generateRoomCode();

        const room = {
            code,
            game,
            players: [
                {
                    id: socket.id,
                    name: cleanPlayerName(
                        payload.name,
                        'Joueur 1'
                    )
                }
            ],
            board: Array(9).fill(null),
            turn: 0,
            scores: [0, 0],
            resetTimer: null
        };

        rooms.set(code, room);

        socket.join(code);
        socket.data.room = code;
        socket.data.playerIndex = 0;

        socket.emit('room-created', {
            code
        });
    });

    // Rejoindre un salon

    socket.on('join-room', (payload = {}) => {
        const code =
            typeof payload.code === 'string'
                ? payload.code.trim().toUpperCase()
                : '';

        const room = rooms.get(code);

        if (!room) {
            return socket.emit(
                'room-error',
                'Code introuvable.'
            );
        }

        if (room.players.length >= 2) {
            return socket.emit(
                'room-error',
                'Salon complet.'
            );
        }

        const player = {
            id: socket.id,
            name: cleanPlayerName(
                payload.name,
                'Joueur 2'
            )
        };

        room.players.push(player);

        socket.join(code);
        socket.data.room = code;
        socket.data.playerIndex = 1;

        socket.emit('room-joined', {
            game: room.game,
            players: room.players.map(p => p.name)
        });

        io.to(code)
            .except(socket.id)
            .emit('player-joined', {
                game: room.game,
                players: room.players.map(p => p.name)
            });
    });

    // Jouer au morpion

    socket.on('morpion-move', (payload = {}) => {
        const room = rooms.get(socket.data.room);
        const index = payload.index;

        if (
            !room ||
            room.game !== 'morpion' ||
            room.resetTimer
        ) {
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

        room.board[index] =
            playerIndex === 0 ? 'X' : 'O';

        const won = hasWinningLine(room.board);
        const draw = room.board.every(Boolean);

        if (won || draw) {

            if (won) {
                room.scores[playerIndex]++;
            }

            io.to(room.code).emit('morpion-result', {
                board: room.board,
                scores: room.scores,
                message: won
                    ? '🏆 ' +
                      room.players[playerIndex].name +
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
            }, 1800);

        } else {
            room.turn = 1 - room.turn;

            io.to(room.code).emit('morpion-update', {
                board: room.board,
                turn: room.turn,
                scores: room.scores
            });
        }
    });

    // Déconnexion

    socket.on('disconnect', () => {
        const code = socket.data.room;
        const room = rooms.get(code);

        if (!room) return;

        if (room.resetTimer) {
            clearTimeout(room.resetTimer);
        }

        io.to(code).emit(
            'room-error',
            'Un joueur a quitté le salon.'
        );

        rooms.delete(code);
    });
});

// ==========================================
// DÉMARRAGE DU SERVEUR
// ==========================================

server.listen(PORT, '0.0.0.0', () => {
    console.log('===================================');
    console.log('       ARCADE-ZONE ONLINE');
    console.log('===================================');
    console.log('Port : ' + PORT);
    console.log('Accueil : /');
    console.log('Administration : /admin');
    console.log('Dossier public : ' + PUBLIC_DIR);
    console.log('Base de données : ' + DB_FILE);
    console.log('===================================');
});
