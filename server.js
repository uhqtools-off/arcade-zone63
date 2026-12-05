// ==========================================
// ARCADE-ZONE - SERVER.JS
// ==========================================

try {
    require("dotenv").config();
} catch (error) {}

const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "database.json");

const SESSION_SECRET = process.env.SESSION_SECRET;

if (isProduction && !SESSION_SECRET) {
    console.error("SESSION_SECRET manquant !");
    process.exit(1);
}

if (!fs.existsSync(PUBLIC_DIR)) {
    console.error("Le dossier public est introuvable !");
    process.exit(1);
}

if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
}

// ==========================================
// BASE DE DONNÉES
// ==========================================

const emptyDatabase = {
    games: [],
    ads: [],
    announcement: ""
};

function loadDatabase() {
    try {
        if (!fs.existsSync(DB_FILE)) {
            fs.writeFileSync(
                DB_FILE,
                JSON.stringify(emptyDatabase, null, 2)
            );
        }

        const data = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));

        return {
            games: Array.isArray(data.games) ? data.games : [],
            ads: Array.isArray(data.ads) ? data.ads : [],
            announcement:
                typeof data.announcement === "string"
                    ? data.announcement
                    : ""
        };

    } catch (error) {
        console.error("Erreur base de données :", error);
        return { ...emptyDatabase };
    }
}

let database = loadDatabase();

function saveDatabase() {
    const tempFile = DB_FILE + ".tmp";

    fs.writeFileSync(
        tempFile,
        JSON.stringify(database, null, 2)
    );

    fs.renameSync(tempFile, DB_FILE);
}

// ==========================================
// MIDDLEWARES
// ==========================================

app.disable("x-powered-by");

app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: false }));

app.use(session({
    name: "arcade.sid",
    secret: SESSION_SECRET || "arcade-zone-local-secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: isProduction,
        sameSite: "lax",
        maxAge: 1000 * 60 * 60 * 8
    }
}));

function sameOrigin(req, res, next) {
    const origin = req.get("origin");

    if (!origin) return next();

    try {
        if (new URL(origin).host !== req.get("host")) {
            return res.status(403).json({
                error: "Origine refusée."
            });
        }
    } catch {
        return res.status(403).json({
            error: "Origine invalide."
        });
    }

    next();
}

function requireAdmin(req, res, next) {
    if (req.session?.isAdmin === true) {
        return next();
    }

    return res.status(401).json({
        error: "Connexion administrateur requise."
    });
}

// ==========================================
// LIMITATION CONNEXION ADMIN
// ==========================================

const loginAttempts = new Map();

function loginRateLimit(req, res, next) {
    const ip = req.ip;
    const entry = loginAttempts.get(ip);

    if (entry && entry.blockedUntil > Date.now()) {
        return res.status(429).json({
            error: "Trop de tentatives. Réessaie dans quelques minutes."
        });
    }

    if (entry && entry.blockedUntil <= Date.now()) {
        loginAttempts.delete(ip);
    }

    next();
}

// ==========================================
// ROUTES PUBLIQUES
// ==========================================

app.get("/health", (req, res) => {
    res.json({ ok: true });
});

app.get("/api/games", (req, res) => {
    res.json({
        games: database.games.filter(game => !game.maintenance)
    });
});

app.get("/api/announcement", (req, res) => {
    res.json({
        announcement: database.announcement
    });
});

app.get("/api/ads/random", (req, res) => {
    if (database.ads.length === 0) {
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
    "/api/admin/login",
    sameOrigin,
    loginRateLimit,
    async (req, res) => {
        const password =
            typeof req.body.password === "string"
                ? req.body.password
                : "";

        const passwordHash = process.env.ADMIN_PASSWORD_HASH;

        if (!passwordHash) {
            return res.status(503).json({
                error: "ADMIN_PASSWORD_HASH non configuré."
            });
        }

        let valid = false;

        try {
            valid = await bcrypt.compare(password, passwordHash);
        } catch (error) {
            console.error(error);
        }

        if (!valid) {
            const ip = req.ip;

            const entry = loginAttempts.get(ip) || {
                count: 0,
                blockedUntil: 0
            };

            entry.count++;

            if (entry.count >= 5) {
                entry.count = 0;
                entry.blockedUntil = Date.now() + 5 * 60 * 1000;
            }

            loginAttempts.set(ip, entry);

            return res.status(401).json({
                error: "Mot de passe incorrect."
            });
        }

        loginAttempts.delete(req.ip);

        req.session.regenerate(error => {
            if (error) {
                return res.status(500).json({
                    error: "Erreur de session."
                });
            }

            req.session.isAdmin = true;

            req.session.save(error => {
                if (error) {
                    return res.status(500).json({
                        error: "Impossible de sauvegarder la session."
                    });
                }

                res.json({ success: true });
            });
        });
    }
);

app.get("/api/admin/check", (req, res) => {
    res.json({
        authenticated: req.session?.isAdmin === true
    });
});

app.post("/api/admin/logout", sameOrigin, (req, res) => {
    req.session.destroy(() => {
        res.clearCookie("arcade.sid");
        res.json({ success: true });
    });
});

// ==========================================
// ADMIN - JEUX
// ==========================================

app.get("/api/admin/games", requireAdmin, (req, res) => {
    res.json({ games: database.games });
});

app.post(
    "/api/admin/games",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const body = req.body || {};

        if (!body.title || typeof body.title !== "string") {
            return res.status(400).json({
                error: "Le nom du jeu est obligatoire."
            });
        }

        const game = {
            id: crypto.randomUUID(),
            title: body.title.trim().slice(0, 100),
            description: body.description || "",
            category: body.category || "Autre",
            cover: body.cover || "",
            html: body.html || "",
            css: body.css || "",
            js: body.js || "",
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
    "/api/admin/games/:id",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const game = database.games.find(
            item => item.id === req.params.id
        );

        if (!game) {
            return res.status(404).json({
                error: "Jeu introuvable."
            });
        }

        const fields = [
            "title",
            "description",
            "category",
            "cover",
            "html",
            "css",
            "js"
        ];

        for (const field of fields) {
            if (typeof req.body[field] === "string") {
                game[field] = req.body[field];
            }
        }

        if (typeof req.body.maintenance === "boolean") {
            game.maintenance = req.body.maintenance;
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
    "/api/admin/games/:id/maintenance",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const game = database.games.find(
            item => item.id === req.params.id
        );

        if (!game) {
            return res.status(404).json({
                error: "Jeu introuvable."
            });
        }

        if (typeof req.body.maintenance !== "boolean") {
            return res.status(400).json({
                error: "Valeur invalide."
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
    "/api/admin/games/:id",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const oldLength = database.games.length;

        database.games = database.games.filter(
            game => game.id !== req.params.id
        );

        if (oldLength === database.games.length) {
            return res.status(404).json({
                error: "Jeu introuvable."
            });
        }

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// ADMIN - ANNONCE
// ==========================================

app.put(
    "/api/admin/announcement",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        if (typeof req.body.announcement !== "string") {
            return res.status(400).json({
                error: "Annonce invalide."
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

// ==========================================
// ADMIN - PUBLICITÉS
// ==========================================

app.get("/api/admin/ads", requireAdmin, (req, res) => {
    res.json({ ads: database.ads });
});

app.post(
    "/api/admin/ads",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const body = req.body || {};

        if (!body.title || typeof body.title !== "string") {
            return res.status(400).json({
                error: "Le titre est obligatoire."
            });
        }

        const ad = {
            id: crypto.randomUUID(),
            title: body.title.trim().slice(0, 100),
            text: body.text || "",
            image: body.image || "",
            link: body.link || "",
            createdAt: new Date().toISOString()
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
    "/api/admin/ads/:id",
    sameOrigin,
    requireAdmin,
    (req, res) => {
        const oldLength = database.ads.length;

        database.ads = database.ads.filter(
            ad => ad.id !== req.params.id
        );

        if (oldLength === database.ads.length) {
            return res.status(404).json({
                error: "Publicité introuvable."
            });
        }

        saveDatabase();

        res.json({ success: true });
    }
);

// ==========================================
// PAGES DU SITE
// ==========================================

app.get("/", (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

app.get("/admin", (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, "admin.html"));
});

app.use(express.static(PUBLIC_DIR));

app.use((req, res) => {
    res.status(404).send("Page introuvable.");
});

// ==========================================
// MULTIJOUEUR - SALONS
// ==========================================

const rooms = new Map();

const ALLOWED_GAMES = new Set([
    "boxing",
    "slide",
    "morpion"
]);

function makeCode() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    let code;

    do {
        code = Array.from(
            { length: 4 },
            () => chars[crypto.randomInt(chars.length)]
        ).join("");
    } while (rooms.has(code));

    return code;
}

function cleanPlayerName(value, fallback) {
    if (typeof value !== "string") return fallback;

    const name = value
        .trim()
        .replace(/[<>]/g, "")
        .slice(0, 16);

    return name || fallback;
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

io.on("connection", socket => {

    // CRÉER UN SALON
    socket.on("create-room", (payload = {}) => {
        const game = payload.game;

        if (!ALLOWED_GAMES.has(game)) {
            return socket.emit("room-error", "Jeu inconnu.");
        }

        const code = makeCode();

        const room = {
            code,
            game,
            players: [{
                id: socket.id,
                name: cleanPlayerName(payload.name, "Joueur 1")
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

        socket.emit("room-created", { code });
    });

    // REJOINDRE UN SALON
    socket.on("join-room", (payload = {}) => {
        const code = typeof payload.code === "string"
            ? payload.code.trim().toUpperCase()
            : "";

        const room = rooms.get(code);

        if (!room) {
            return socket.emit("room-error", "Salon introuvable.");
        }

        if (room.players.length >= 2) {
            return socket.emit("room-error", "Salon complet.");
        }

        room.players.push({
            id: socket.id,
            name: cleanPlayerName(payload.name, "Joueur 2")
        });

        socket.join(code);
        socket.data.room = code;
        socket.data.playerIndex = 1;

        socket.emit("room-joined", roomPayload(room));

        io.to(code)
            .except(socket.id)
            .emit("player-joined", roomPayload(room));
    });

    // MORPION EN LIGNE
    socket.on("morpion-move", (payload = {}) => {
        const room = rooms.get(socket.data.room);
        const index = payload.index;

        if (!room || room.game !== "morpion") return;
        if (room.resetTimer) return;

        if (!Number.isInteger(index) || index < 0 || index > 8) {
            return;
        }

        const playerIndex = socket.data.playerIndex;

        if (playerIndex !== room.turn) return;
        if (room.board[index] !== null) return;

        room.board[index] = playerIndex === 0 ? "X" : "O";

        if (hasWinningLine(room.board)) {
            room.scores[playerIndex]++;

            io.to(room.code).emit("morpion-result", {
                board: room.board,
                scores: room.scores,
                message: `${room.players[playerIndex].name} remporte la manche !`
            });

            room.resetTimer = setTimeout(() => {
                room.board = Array(9).fill(null);
                room.turn = 0;
                room.resetTimer = null;

                io.to(room.code).emit("morpion-update", {
                    board: room.board,
                    turn: room.turn,
                    scores: room.scores
                });
            }, 1800);

        } else if (room.board.every(Boolean)) {
            io.to(room.code).emit("morpion-result", {
                board: room.board,
                scores: room.scores,
                message: "Match nul !"
            });

            room.resetTimer = setTimeout(() => {
                room.board = Array(9).fill(null);
                room.turn = 0;
                room.resetTimer = null;

                io.to(room.code).emit("morpion-update", {
                    board: room.board,
                    turn: room.turn,
                    scores: room.scores
                });
            }, 1500);

        } else {
            room.turn = 1 - room.turn;

            io.to(room.code).emit("morpion-update", {
                board: room.board,
                turn: room.turn,
                scores: room.scores
            });
        }
    });

    // DÉCONNEXION
    socket.on("disconnect", () => {
        const code = socket.data.room;
        const room = rooms.get(code);

        if (!room) return;

        if (room.resetTimer) {
            clearTimeout(room.resetTimer);
        }

        io.to(code).emit(
            "room-error",
            "Un joueur a quitté le salon."
        );

        rooms.delete(code);
    });
});

// ==========================================
// DÉMARRAGE
// ==========================================

server.listen(PORT, "0.0.0.0", () => {
    console.log(`Arcade-Zone lancé sur le port ${PORT}`);
    console.log(`Dossier public : ${PUBLIC_DIR}`);
    console.log(`Dossier données : ${DATA_DIR}`);
});
