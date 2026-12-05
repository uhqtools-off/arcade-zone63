
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);
const server = http.createServer(app);
const io = new Server(server);

app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// Configuration
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET;
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH;

// Stockage des données
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "database.json");

if (!SESSION_SECRET || !ADMIN_PASSWORD_HASH) {
    console.error("ERREUR : SESSION_SECRET et ADMIN_PASSWORD_HASH sont obligatoires.");
    process.exit(1);
}

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadDatabase() {
    try {
        if (fs.existsSync(DATA_FILE)) {
            return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
        }
    } catch (error) {
        console.error("Erreur lecture database :", error);
    }

    return {
        games: [],
        ads: [],
        announcement: ""
    };
}

let database = loadDatabase();

function saveDatabase() {
    const temporaryFile = DATA_FILE + ".tmp";
    fs.writeFileSync(temporaryFile, JSON.stringify(database, null, 2));
    fs.renameSync(temporaryFile, DATA_FILE);
}

// Sessions administrateur
app.use(session({
    name: "arcade_admin",
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 1000 * 60 * 60 * 4
    }
}));

// Limitation simple des tentatives de connexion
const loginAttempts = new Map();

function adminOnly(req, res, next) {
    if (!req.session || req.session.admin !== true) {
        return res.status(401).json({ error: "Connexion administrateur requise." });
    }
    next();
}

function checkOrigin(req, res, next) {
    const origin = req.get("origin");

    if (!origin) return next();

    try {
        const originHost = new URL(origin).host;
        if (originHost !== req.get("host")) {
            return res.status(403).json({ error: "Origine refusée." });
        }
    } catch {
        return res.status(403).json({ error: "Origine invalide." });
    }

    next();
}

function cleanText(value, max = 250) {
    return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function validHttpUrl(value) {
    if (!value) return true;
    try {
        const url = new URL(value);
        return url.protocol === "https:" || url.protocol === "http:";
    } catch {
        return false;
    }
}

// Page d'administration
app.get("/admin", (_req, res) => {
    res.sendFile(path.join(__dirname, "admin.html"));
});

// Connexion
app.post("/api/admin/login", checkOrigin, async (req, res) => {
    const ip = req.ip;
    const attempts = loginAttempts.get(ip) || { count: 0, until: 0 };

    if (Date.now() < attempts.until) {
        return res.status(429).json({ error: "Trop de tentatives. Réessaie dans quelques minutes." });
    }

    const password = req.body.password;

    if (typeof password !== "string" || password.length > 200) {
        return res.status(400).json({ error: "Mot de passe invalide." });
    }

    let valid = false;

    try {
        valid = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);
    } catch {
        console.error("Erreur de vérification du mot de passe admin.");
    }

    if (!valid) {
        attempts.count++;
        if (attempts.count >= 5) {
            attempts.count = 0;
            attempts.until = Date.now() + 5 * 60 * 1000;
        }
        loginAttempts.set(ip, attempts);
        return res.status(401).json({ error: "Mot de passe incorrect." });
    }

    loginAttempts.delete(ip);

    req.session.regenerate(error => {
        if (error) {
            return res.status(500).json({ error: "Impossible de créer la session." });
        }

        req.session.admin = true;
        res.json({ success: true });
    });
});

app.get("/api/admin/check", (req, res) => {
    res.json({ authenticated: req.session?.admin === true });
});

app.post("/api/admin/logout", checkOrigin, adminOnly, (req, res) => {
    req.session.destroy(() => {
        res.clearCookie("arcade_admin");
        res.json({ success: true });
    });
});

// Jeux publics
app.get("/api/games", (_req, res) => {
    const games = database.games
        .filter(game => !game.maintenance)
        .map(({ id, name, category, description, cover }) => ({
            id, name, category, description, cover
        }));

    res.json(games);
});

app.get("/api/games/:id", (req, res) => {
    const game = database.games.find(item => item.id === req.params.id);

    if (!game || game.maintenance) {
        return res.status(404).json({ error: "Jeu introuvable ou en maintenance." });
    }

    res.json(game);
});

// Gestion admin des jeux
app.get("/api/admin/games", adminOnly, (_req, res) => {
    res.json(database.games);
});

app.post("/api/admin/games", checkOrigin, adminOnly, (req, res) => {
    const { name, html, css, js, cover, category, description } = req.body;

    if (!cleanText(name, 60) || typeof html !== "string" || !html.trim()) {
        return res.status(400).json({ error: "Nom et code HTML obligatoires." });
    }

    if (html.length > 500000 || (css || "").length > 300000 || (js || "").length > 300000) {
        return res.status(413).json({ error: "Le code du jeu est trop volumineux." });
    }

    if (!validHttpUrl(cover)) {
        return res.status(400).json({ error: "URL de couverture invalide." });
    }

    const game = {
        id: crypto.randomUUID(),
        name: cleanText(name, 60),
        category: cleanText(category, 40) || "Autre",
        description: cleanText(description, 250),
        cover: cleanText(cover, 1000),
        html,
        css: typeof css === "string" ? css : "",
        js: typeof js === "string" ? js : "",
        maintenance: false,
        createdAt: new Date().toISOString()
    };

    database.games.push(game);
    saveDatabase();

    res.status(201).json({ success: true, game });
});

app.put("/api/admin/games/:id", checkOrigin, adminOnly, (req, res) => {
    const game = database.games.find(item => item.id === req.params.id);

    if (!game) return res.status(404).json({ error: "Jeu introuvable." });

    const { name, html, css, js, cover, category, description } = req.body;

    if (name !== undefined) game.name = cleanText(name, 60);
    if (category !== undefined) game.category = cleanText(category, 40);
    if (description !== undefined) game.description = cleanText(description, 250);

    if (cover !== undefined) {
        if (!validHttpUrl(cover)) {
            return res.status(400).json({ error: "URL de couverture invalide." });
        }
        game.cover = cleanText(cover, 1000);
    }

    if (html !== undefined) {
        if (typeof html !== "string" || !html.trim() || html.length > 500000) {
            return res.status(400).json({ error: "Code HTML invalide." });
        }
        game.html = html;
    }

    if (css !== undefined) {
        if (typeof css !== "string" || css.length > 300000) {
            return res.status(400).json({ error: "Code CSS invalide." });
        }
        game.css = css;
    }

    if (js !== undefined) {
        if (typeof js !== "string" || js.length > 300000) {
            return res.status(400).json({ error: "Code JavaScript invalide." });
        }
        game.js = js;
    }

    saveDatabase();
    res.json({ success: true });
});

app.delete("/api/admin/games/:id", checkOrigin, adminOnly, (req, res) => {
    const before = database.games.length;
    database.games = database.games.filter(game => game.id !== req.params.id);

    if (database.games.length === before) {
        return res.status(404).json({ error: "Jeu introuvable." });
    }

    saveDatabase();
    res.json({ success: true });
});

app.patch("/api/admin/games/:id/maintenance", checkOrigin, adminOnly, (req, res) => {
    const game = database.games.find(item => item.id === req.params.id);

    if (!game) return res.status(404).json({ error: "Jeu introuvable." });
    if (typeof req.body.maintenance !== "boolean") {
        return res.status(400).json({ error: "Valeur de maintenance invalide." });
    }

    game.maintenance = req.body.maintenance;
    saveDatabase();

    res.json({ success: true });
});

// Annonce
app.get("/api/announcement", (_req, res) => {
    res.json({ announcement: database.announcement });
});

app.put("/api/admin/announcement", checkOrigin, adminOnly, (req, res) => {
    if (typeof req.body.announcement !== "string") {
        return res.status(400).json({ error: "Annonce invalide." });
    }

    database.announcement = req.body.announcement.slice(0, 1000);
    saveDatabase();

    res.json({ success: true });
});

// Publicités
app.get("/api/admin/ads", adminOnly, (_req, res) => {
    res.json(database.ads);
});

app.post("/api/admin/ads", checkOrigin, adminOnly, (req, res) => {
    const { title, text, image, link } = req.body;

    if (!cleanText(title, 80)) {
        return res.status(400).json({ error: "Titre obligatoire." });
    }

    if (!validHttpUrl(image) || !validHttpUrl(link)) {
        return res.status(400).json({ error: "URL invalide." });
    }

    const ad = {
        id: crypto.randomUUID(),
        title: cleanText(title, 80),
        text: cleanText(text, 300),
        image: cleanText(image, 1000),
        link: cleanText(link, 1000)
    };

    database.ads.push(ad);
    saveDatabase();

    res.status(201).json({ success: true, ad });
});

app.delete("/api/admin/ads/:id", checkOrigin, adminOnly, (req, res) => {
    const before = database.ads.length;
    database.ads = database.ads.filter(ad => ad.id !== req.params.id);

    if (database.ads.length === before) {
        return res.status(404).json({ error: "Publicité introuvable." });
    }

    saveDatabase();
    res.json({ success: true });
});

// Une publicité aléatoire.
// Le compteur "tous les deux retours" sera géré côté navigateur.
app.get("/api/ads/random", (_req, res) => {
    if (!database.ads.length) return res.json(null);

    const ad = database.ads[Math.floor(Math.random() * database.ads.length)];
    res.json(ad);
});

// Salons multijoueurs existants
const rooms = new Map();

function makeCode() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let code;

    do {
        code = Array.from({ length: 4 }, () =>
            chars[Math.floor(Math.random() * chars.length)]
        ).join("");
    } while (rooms.has(code));

    return code;
}

function roomPayload(room) {
    return { game: room.game, players: room.players.map(p => p.name) };
}

function winning(board) {
    const lines = [
        [0,1,2], [3,4,5], [6,7,8],
        [0,3,6], [1,4,7], [2,5,8],
        [0,4,8], [2,4,6]
    ];

    return lines.some(([a,b,c]) =>
        board[a] && board[a] === board[b] && board[a] === board[c]
    );
}

io.on("connection", socket => {
    socket.on("create-room", ({ game, name } = {}) => {
        if (!["boxing", "slide", "morpion"].includes(game)) {
            return socket.emit("room-error", "Jeu inconnu.");
        }

        const code = makeCode();

        const room = {
            code,
            game,
            players: [{
                id: socket.id,
                name: cleanText(name, 16) || "Joueur 1"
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

    socket.on("join-room", ({ code, name } = {}) => {
        const room = rooms.get(String(code || "").toUpperCase());

        if (!room) return socket.emit("room-error", "Code de salon introuvable.");
        if (room.players.length >= 2) return socket.emit("room-error", "Ce salon est complet.");

        room.players.push({
            id: socket.id,
            name: cleanText(name, 16) || "Joueur 2"
        });

        socket.join(room.code);
        socket.data.room = room.code;
        socket.data.playerIndex = 1;

        socket.emit("room-joined", roomPayload(room));
        io.to(room.code).except(socket.id).emit("player-joined", roomPayload(room));
    });

    socket.on("morpion-move", ({ index } = {}) => {
        const room = rooms.get(socket.data.room);

        if (!room || room.game !== "morpion" || room.resetTimer ||
            !Number.isInteger(index) || index < 0 || index > 8) return;

        const player = socket.data.playerIndex;

        if (player !== room.turn || room.board[index]) return;

        room.board[index] = player === 0 ? "X" : "O";

        if (winning(room.board)) {
            room.scores[player]++;

            io.to(room.code).emit("morpion-result", {
                board: room.board,
                scores: room.scores,
                message: `🏆 ${room.players[player].name} remporte cette manche !`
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

    socket.on("disconnect", () => {
        const code = socket.data.room;
        const room = rooms.get(code);

        if (!room) return;

        io.to(code).emit(
            "room-error",
            "Un joueur a quitté le salon. Reviens à l’accueil pour recommencer."
        );

        if (room.resetTimer) clearTimeout(room.resetTimer);
        rooms.delete(code);
    });
});

app.get("/health", (_req, res) => res.json({ ok: true }));

app.use(express.static(__dirname));

server.listen(PORT, "0.0.0.0", () => {
    console.log(`Arcade-Zone lancé sur le port ${PORT}`);
});
