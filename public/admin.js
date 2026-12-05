
const $ = (id) => document.getElementById(id);

async function api(url, options = {}) {
    const response = await fetch(url, {
        credentials: "same-origin",
        ...options,
        headers: {
            "Content-Type": "application/json",
            ...(options.headers || {})
        }
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        throw new Error(data.error || data.message || "Une erreur est survenue.");
    }

    return data;
}

function message(id, text, success = false) {
    const element = $(id);
    element.textContent = text;
    element.className = success ? "success" : "error";
}

// Connexion
$("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();

    try {
        await api("/api/admin/login", {
            method: "POST",
            body: JSON.stringify({
                password: $("password").value
            })
        });

        $("password").value = "";
        await openDashboard();
    } catch (error) {
        message("loginError", error.message);
    }
});

// Vérification de la session
async function checkSession() {
    try {
        const result = await api("/api/admin/check");

        if (result.authenticated) {
            await openDashboard();
        }
    } catch {
        // L'utilisateur doit se connecter.
    }
}

async function openDashboard() {
    $("loginScreen").hidden = true;
    $("dashboard").hidden = false;

    await Promise.all([
        loadGames(),
        loadAnnouncement(),
        loadAds()
    ]);
}

// Déconnexion
$("logoutBtn").addEventListener("click", async () => {
    try {
        await api("/api/admin/logout", { method: "POST" });
        location.reload();
    } catch (error) {
        alert(error.message);
    }
});

// Navigation entre les onglets
document.querySelectorAll(".tab").forEach(button => {
    button.addEventListener("click", () => {
        document.querySelectorAll(".tab").forEach(tab => {
            tab.classList.remove("active");
        });

        document.querySelectorAll(".panel").forEach(panel => {
            panel.hidden = true;
        });

        button.classList.add("active");
        $(button.dataset.tab).hidden = false;
    });
});

// Jeux
async function loadGames() {
    const games = await api("/api/admin/games");
    const container = $("gamesList");

    container.replaceChildren();

    games.forEach(game => {
        const item = document.createElement("article");
        item.className = "item";

        const info = document.createElement("div");
        const title = document.createElement("strong");
        const description = document.createElement("p");

        title.textContent = game.name;
        description.textContent =
            `${game.category || "Autre"} • ${game.maintenance ? "En maintenance" : "En ligne"}`;

        info.append(title, description);

        const actions = document.createElement("div");
        actions.className = "item-actions";

        const edit = document.createElement("button");
        edit.textContent = "Modifier";
        edit.addEventListener("click", () => editGame(game));

        const maintenance = document.createElement("button");
        maintenance.textContent = game.maintenance ? "Remettre en ligne" : "Maintenance";
        maintenance.className = "secondary";
        maintenance.addEventListener("click", () => toggleMaintenance(game));

        const remove = document.createElement("button");
        remove.textContent = "Supprimer";
        remove.className = "danger";
        remove.addEventListener("click", () => deleteGame(game));

        actions.append(edit, maintenance, remove);
        item.append(info, actions);
        container.append(item);
    });
}

function editGame(game) {
    $("gameFormContainer").hidden = false;
    $("gameFormTitle").textContent = "Modifier le jeu";

    $("gameId").value = game.id;
    $("gameName").value = game.name || "";
    $("gameCategory").value = game.category || "Autre";
    $("gameDescription").value = game.description || "";
    $("gameCover").value = game.cover || "";
    $("gameHTML").value = game.html || "";
    $("gameCSS").value = game.css || "";
    $("gameJS").value = game.js || "";

    window.scrollTo({ top: 0, behavior: "smooth" });
}

$("newGameBtn").addEventListener("click", () => {
    $("gameForm").reset();
    $("gameId").value = "";
    $("gameFormTitle").textContent = "Nouveau jeu";
    $("gameFormContainer").hidden = false;
});

$("cancelGameBtn").addEventListener("click", () => {
    $("gameFormContainer").hidden = true;
});

$("gameForm").addEventListener("submit", async event => {
    event.preventDefault();

    const id = $("gameId").value;

    const game = {
        name: $("gameName").value.trim(),
        category: $("gameCategory").value,
        description: $("gameDescription").value.trim(),
        cover: $("gameCover").value.trim(),
        html: $("gameHTML").value,
        css: $("gameCSS").value,
        js: $("gameJS").value
    };

    try {
        await api(
            id ? `/api/admin/games/${encodeURIComponent(id)}` : "/api/admin/games",
            {
                method: id ? "PUT" : "POST",
                body: JSON.stringify(game)
            }
        );

        message("gameFormMessage", "Jeu enregistré !", true);
        $("gameForm").reset();
        $("gameId").value = "";
        await loadGames();
    } catch (error) {
        message("gameFormMessage", error.message);
    }
});

async function toggleMaintenance(game) {
    try {
        await api(`/api/admin/games/${encodeURIComponent(game.id)}/maintenance`, {
            method: "PATCH",
            body: JSON.stringify({ maintenance: !game.maintenance })
        });

        await loadGames();
    } catch (error) {
        alert(error.message);
    }
}

async function deleteGame(game) {
    if (!confirm(`Supprimer "${game.name}" ?`)) return;

    try {
        await api(`/api/admin/games/${encodeURIComponent(game.id)}`, {
            method: "DELETE"
        });

        await loadGames();
    } catch (error) {
        alert(error.message);
    }
}

// Annonce
async function loadAnnouncement() {
    const result = await api("/api/announcement");
    $("announcementText").value = result.announcement || "";
}

$("saveAnnouncementBtn").addEventListener("click", async () => {
    try {
        await api("/api/admin/announcement", {
            method: "PUT",
            body: JSON.stringify({
                announcement: $("announcementText").value
            })
        });

        message("announcementMessage", "Annonce publiée !", true);
    } catch (error) {
        message("announcementMessage", error.message);
    }
});

// Publicités
async function loadAds() {
    const ads = await api("/api/admin/ads");
    const container = $("adsList");

    container.replaceChildren();

    ads.forEach(ad => {
        const item = document.createElement("article");
        item.className = "item";

        const title = document.createElement("strong");
        title.textContent = ad.title;

        const remove = document.createElement("button");
        remove.textContent = "Supprimer";
        remove.className = "danger";

        remove.addEventListener("click", async () => {
            if (!confirm("Supprimer cette publicité ?")) return;

            try {
                await api(`/api/admin/ads/${encodeURIComponent(ad.id)}`, {
                    method: "DELETE"
                });

                await loadAds();
            } catch (error) {
                alert(error.message);
            }
        });

        const actions = document.createElement("div");
        actions.className = "item-actions";
        actions.append(remove);

        item.append(title, actions);
        container.append(item);
    });
}

$("adForm").addEventListener("submit", async event => {
    event.preventDefault();

    const ad = {
        title: $("adTitle").value.trim(),
        text: $("adText").value.trim(),
        image: $("adImage").value.trim(),
        link: $("adLink").value.trim()
    };

    try {
        await api("/api/admin/ads", {
            method: "POST",
            body: JSON.stringify(ad)
        });

        $("adForm").reset();
        await loadAds();
    } catch (error) {
        alert(error.message);
    }
});

checkSession();
