
const gameGrid = document.getElementById("gameGrid");
const searchInput = document.getElementById("searchInput");
const gameCount = document.getElementById("gameCount");
const gamesTitle = document.getElementById("gamesTitle");

let games = [];
let currentCategory = "all";
let favoritesOnly = false;

let favorites = JSON.parse(
    localStorage.getItem("arcadeFavorites") || "[]"
);

const categoryNames = {
    all: "Tous les jeux",
    action: "Action",
    sport: "Sport",
    strategie: "Stratégie",
    reflexion: "Réflexion"
};

const icons = {
    morpion: "⭕",
    boxing: "🥊",
    chess: "♟️"
};

async function loadGames() {
    try {
        const response = await fetch("/api/games");

        if (!response.ok) throw new Error("Erreur serveur");

        games = await response.json();

        renderGames();
    } catch (error) {
        gameGrid.innerHTML = `
            <div class="empty-state">
                Impossible de charger les jeux.
                Vérifie que le serveur est lancé.
            </div>
        `;
    }
}

function renderGames() {
    const search = searchInput.value.trim().toLowerCase();

    let filtered = games.filter(game => {
        const matchesSearch =
            game.name.toLowerCase().includes(search) ||
            (game.description || "").toLowerCase().includes(search);

        const matchesCategory =
            currentCategory === "all" ||
            game.category === currentCategory;

        const matchesFavorite =
            !favoritesOnly || favorites.includes(game.id);

        return matchesSearch &&
            matchesCategory &&
            matchesFavorite;
    });

    gamesTitle.textContent = favoritesOnly
        ? "Mes favoris"
        : categoryNames[currentCategory];

    gameCount.textContent = `${filtered.length} jeu(x)`;

    if (!filtered.length) {
        gameGrid.innerHTML = `
            <div class="empty-state">
                Aucun jeu trouvé.
            </div>
        `;
        return;
    }

    gameGrid.innerHTML = filtered.map(game => {
        const favorite = favorites.includes(game.id);

        const cover = game.cover
            ? `<img src="${escapeHTML(game.cover)}"
                   alt="${escapeHTML(game.name)}"
                   onerror="this.style.display='none'">`
            : `<span class="game-cover-placeholder">
                   ${icons[game.id] || "🎮"}
               </span>`;

        return `
            <article class="game-card"
                     onclick="openGame('${escapeHTML(game.id)}')">

                <button class="favorite-heart ${favorite ? "active" : ""}"
                        onclick="toggleFavorite(event, '${escapeHTML(game.id)}')"
                        aria-label="Ajouter aux favoris">
                    ${favorite ? "♥" : "♡"}
                </button>

                <div class="game-cover">
                    ${cover}
                </div>

                <div class="game-info">
                    <h3>${escapeHTML(game.name)}</h3>
                    <p>${escapeHTML(game.description || "")}</p>
                    <span class="game-category">
                        ${escapeHTML(categoryNames[game.category] || "Jeu")}
                    </span>
                </div>
            </article>
        `;
    }).join("");
}

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function openGame(id) {
    location.href = `/game.html?id=${encodeURIComponent(id)}`;
}

function toggleFavorite(event, id) {
    event.stopPropagation();

    if (favorites.includes(id)) {
        favorites = favorites.filter(item => item !== id);
    } else {
        favorites.push(id);
    }

    localStorage.setItem(
        "arcadeFavorites",
        JSON.stringify(favorites)
    );

    renderGames();
}

searchInput.addEventListener("input", renderGames);

document.querySelectorAll(".category").forEach(button => {
    button.addEventListener("click", () => {
        document.querySelectorAll(".category").forEach(item => {
            item.classList.remove("active");
        });

        button.classList.add("active");

        currentCategory = button.dataset.category;
        favoritesOnly = false;

        document.getElementById("favoritesButton").classList.remove("selected");

        renderGames();
    });
});

document.getElementById("favoritesButton")
    .addEventListener("click", () => {

        favoritesOnly = !favoritesOnly;

        document.getElementById("favoritesButton")
            .classList.toggle("selected", favoritesOnly);

        renderGames();
    });

// ANNOUNCEMENT

async function loadAnnouncement() {
    try {
        const response = await fetch("/api/announcement");
        const data = await response.json();

        const banner = document.getElementById("announcement");

        if (data.announcement) {
            document.getElementById("announcementText")
                .textContent = data.announcement;

            banner.classList.remove("hidden");
        } else {
            banner.classList.add("hidden");
        }
    } catch (error) {
        console.error("Erreur annonce :", error);
    }
}

// ADVERTISEMENT

async function showNextAd() {
    try {
        const response = await fetch("/api/ads/next");
        const data = await response.json();

        if (!data.ad) return;

        document.getElementById("adTitle").textContent =
            data.ad.title;

        document.getElementById("adContent").textContent =
            data.ad.content;

        const image = document.getElementById("adImage");

        if (data.ad.image) {
            image.src = data.ad.image;
            image.classList.remove("hidden");
        } else {
            image.classList.add("hidden");
            image.removeAttribute("src");
        }

        document.getElementById("adOverlay")
            .classList.remove("hidden");

    } catch (error) {
        console.error("Erreur publicité :", error);
    }
}

document.getElementById("closeAd")
    .addEventListener("click", () => {
        document.getElementById("adOverlay")
            .classList.add("hidden");
    });

// INITIALISATION

loadGames();
loadAnnouncement();

